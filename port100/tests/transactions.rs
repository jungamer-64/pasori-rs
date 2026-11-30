//! Host transaction boundary tests; scripted I/O only, no reader access.
use port100::{
    transport::{Failure, Link, Progress, TransactionError, Transport},
    wire,
};
use std::{cell::RefCell, collections::VecDeque, io, rc::Rc, time::Duration};

const RESPONSE: [u8; 10] = [0, 0, 0xff, 3, 0xfd, 0xd7, 0x21, 0x00, 0x08, 0];

#[derive(Debug, Default)]
struct State {
    now: Duration,
    writes: Vec<Duration>,
    reads: Vec<Duration>,
    recoveries: usize,
}

#[derive(Debug)]
struct Script {
    shared: Rc<RefCell<State>>,
    tick: Duration,
    write_delay: Duration,
    input: VecDeque<(Duration, Vec<u8>)>,
}

impl Script {
    fn new(
        tick: Duration,
        write_delay: Duration,
        input: VecDeque<(Duration, Vec<u8>)>,
    ) -> (Self, Rc<RefCell<State>>) {
        let shared = Rc::new(RefCell::new(State::default()));
        (
            Self {
                shared: shared.clone(),
                tick,
                write_delay,
                input,
            },
            shared,
        )
    }
}

impl Transport for Script {
    type Error = io::Error;
    fn monotonic_time(&self) -> Duration {
        let mut s = self.shared.borrow_mut();
        let now = s.now;
        s.now += self.tick;
        now
    }
    fn wait(&mut self, duration: Duration) {
        self.shared.borrow_mut().now += duration;
    }
    fn write(&mut self, bytes: &[u8], timeout: Duration) -> io::Result<usize> {
        let mut s = self.shared.borrow_mut();
        s.writes.push(timeout);
        s.now += self.write_delay;
        Ok(bytes.len())
    }
    fn read(&mut self, buffer: &mut [u8], timeout: Duration) -> io::Result<usize> {
        let mut s = self.shared.borrow_mut();
        s.reads.push(timeout);
        let Some((delay, bytes)) = self.input.pop_front() else {
            return Ok(0);
        };
        s.now += delay;
        let copied = buffer.len().min(bytes.len());
        buffer[..copied].copy_from_slice(&bytes[..copied]);
        Ok(bytes.len())
    }
    fn recover(&mut self) -> io::Result<()> {
        self.shared.borrow_mut().recoveries += 1;
        Ok(())
    }
}

#[test]
fn impossible_read_count_remains_structural_failure_even_when_late() {
    let mut mismatches = Vec::new();
    let timeout = Duration::from_secs(1);
    for after_ack in [false, true] {
        for late in [false, true] {
            for invalid in [false, true] {
                let mut input = VecDeque::new();
                if after_ack {
                    input.push_back((Duration::ZERO, wire::ACK.to_vec()));
                }
                let data = if invalid {
                    vec![0; wire::MAX_FRAME + 1]
                } else if after_ack {
                    RESPONSE.to_vec()
                } else {
                    [wire::ACK.as_slice(), RESPONSE.as_slice()].concat()
                };
                input.push_back((
                    if late {
                        timeout + Duration::from_millis(1)
                    } else {
                        Duration::ZERO
                    },
                    data,
                ));
                let (script, state) = Script::new(Duration::ZERO, Duration::ZERO, input);
                let mut link = Link::new(script);
                let result = link.command(0x20, &[], timeout);
                let expected_progress = if after_ack {
                    Progress::Acknowledged
                } else {
                    Progress::Sent
                };
                let good = if invalid {
                    matches!(&result, Err(TransactionError { progress, failure: Failure::ReceiveLength { capacity, reported } }) if *progress == expected_progress && *reported == *capacity + 1)
                } else if late {
                    matches!(&result, Err(TransactionError { progress, failure: Failure::Deadline }) if *progress == expected_progress)
                } else {
                    result.is_ok()
                };
                println!(
                    "after_ack={after_ack} late={late} invalid={invalid}: {result:?}; match={good}"
                );
                if !good {
                    mismatches.push((after_ack, late, invalid));
                }
                if invalid || late {
                    assert!(matches!(
                        link.command(0x20, &[], timeout),
                        Err(TransactionError {
                            progress: Progress::NotSent,
                            failure: Failure::RecoveryRequired
                        })
                    ));
                    assert_eq!(state.borrow().writes.len(), 1);
                }
            }
        }
    }
    assert!(mismatches.is_empty(), "{mismatches:?}");
}

#[test]
fn late_recovery_write_cannot_reopen_stream() {
    for us in [999_999, 1_000_000, 1_000_001] {
        let (script, state) =
            Script::new(Duration::ZERO, Duration::from_micros(us), VecDeque::new());
        let mut link = Link::new(script);
        let result = link.recover();
        if us < 1_000_000 {
            assert!(result.is_ok());
            assert_eq!(state.borrow().recoveries, 2);
        } else {
            assert!(matches!(
                result,
                Err(TransactionError {
                    progress: Progress::Sent,
                    failure: Failure::Deadline
                })
            ));
            assert_eq!(state.borrow().recoveries, 1);
            assert!(matches!(
                link.command(0x20, &[], Duration::from_secs(1)),
                Err(TransactionError {
                    progress: Progress::NotSent,
                    failure: Failure::RecoveryRequired
                })
            ));
        }
        assert_eq!(state.borrow().writes, [Duration::from_secs(1)]);
        assert!(state.borrow().reads.is_empty());
    }
}

#[test]
fn buffered_response_does_not_bypass_absolute_deadline() -> Result<(), TransactionError<io::Error>>
{
    // The mock advances the monotonic clock on each observation to expose
    // processing time between admitting bytes and consuming buffered frames.
    for delay in [0, 1, 2, 3] {
        let bytes = [wire::ACK.as_slice(), RESPONSE.as_slice()].concat();
        let (script, state) = Script::new(
            Duration::from_millis(1),
            Duration::ZERO,
            [(Duration::from_millis(delay), bytes)].into(),
        );
        let mut link = Link::new(script);
        let result = link.command(0x20, &[], Duration::from_millis(7));
        if delay == 0 {
            assert_eq!(result?.data, [0]);
        } else if delay == 1 {
            assert!(matches!(
                result,
                Err(TransactionError {
                    progress: Progress::Acknowledged,
                    failure: Failure::Deadline
                })
            ));
        } else {
            assert!(matches!(
                result,
                Err(TransactionError {
                    progress: Progress::Sent,
                    failure: Failure::Deadline
                })
            ));
        }
        if delay != 0 {
            assert!(matches!(
                link.command(0x20, &[], Duration::from_secs(1)),
                Err(TransactionError {
                    progress: Progress::NotSent,
                    failure: Failure::RecoveryRequired
                })
            ));
        }
        assert_eq!(state.borrow().writes.len(), 1);
        assert_eq!(state.borrow().reads.len(), 1);
    }
    Ok(())
}
