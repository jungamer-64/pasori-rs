//! Passive NFC-DEP activation, transfer, Release and recovery on Port-100.

use port100::reader::{BitRate, DepError, DepTargetEvent, Error, Reader, ResponseWait, TargetWait};
use reader_script::port100::{
    Answer, FELICA_PROTOCOL, Journal, Script, Step, command, in_comm_rf, initialization,
    initialization_with, tg_comm_rf,
};
use std::{cell::RefCell, error::Error as StdError, io, time::Duration};

const WAIT_MS: u16 = 330;
const DEP_SUFFIX: [u8; 6] = [0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6];
const DEP_IDENTITY: [u8; 10] = [1, 0xfe, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0, 0];
const DEP_POLL: [u8; 18] = [
    18, 1, 1, 0xfe, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff,
];
const DEP_ATR_REQ: [u8; 17] = [
    17, 0xd4, 0, 1, 0xfe, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0, 0, 0, 0, 0, 0,
];
const DEP_ATR_RES: [u8; 18] = [
    18, 0xd5, 1, 1, 0xfe, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0, 0, 0, 0, 0, 8, 0,
];
const DEP_TO_8_WAIT_UNITS: u16 = 774;

fn wait() -> Result<TargetWait, Box<dyn StdError>> {
    TargetWait::new(Duration::from_millis(u64::from(WAIT_MS))).ok_or_else(|| "target wait".into())
}

fn configure(rate: u8) -> [Step; 2] {
    [
        command(0x40, &[8, rate], &[0]),
        command(0x42, &[0, 1, 1, 1, 2, 7], &[0]),
    ]
}

#[test]
fn passive_dep_two_messages_and_release_have_distinct_authority() -> Result<(), Box<dyn StdError>> {
    let mut params = [0; 24];
    params[6..14].copy_from_slice(&DEP_IDENTITY[..8]);
    params[14..].fill(0xff);
    let request = [&[65, 0xd4, 6, 0][..], &[0xa1; 61]].concat();
    let response = [&[65, 0xd5, 7, 0][..], &[0xb2; 61]].concat();
    let wrong_pni = b"\x08\xd4\x06\x00Ping";
    let oversized = [&[66, 0xd4, 6, 1][..], &[0xa1; 62]].concat();
    let ping = b"\x08\xd4\x06\x01Ping";
    for (rate, mode) in [(BitRate::Kbps212, 0x0c), (BitRate::Kbps424, 0x0d)] {
        for (pp, next) in [(0, &ping[..]), (0x30, &wrong_pni[..]), (0x30, &oversized)] {
            let mut atr_req = DEP_ATR_REQ;
            atr_req[16] = pp;
            let reply =
                |activation, data: &[u8]| [&[mode, 0, activation, 0, 0, 0, 0][..], data].concat();
            let init = || initialization_with(&[0, 0, 0, 0, 0, 0, 0, 3], 1, [6, 0], 0x0111);
            let mut steps = init();
            steps.extend(configure(mode));
            steps.extend([
                tg_comm_rf(&params, 1, WAIT_MS, &[], &reply(3, &atr_req)),
                tg_comm_rf(&params, 0, WAIT_MS, &DEP_ATR_RES, &reply(0, &request)),
                tg_comm_rf(&params, 0, WAIT_MS, &response, &reply(0, next)),
            ]);
            if next == ping {
                steps.extend([
                    tg_comm_rf(
                        &params,
                        0,
                        WAIT_MS,
                        b"\x08\xd5\x07\x01Pong",
                        &reply(0, &[3, 0xd4, 0x0a]),
                    ),
                    tg_comm_rf(&params, 0, 0, &[3, 0xd5, 0x0b], &reply(0, &[])),
                ]);
            }
            steps.extend(init());
            let (script, journal) = Script::new(steps);
            let mut reader = Reader::new(script);
            reader.initialize()?;
            let mut target = reader.listen_passive_dep(rate, DEP_SUFFIX)?;
            assert!(matches!(
                target.release(),
                Err(DepError::SessionUnavailable)
            ));
            target.activate(wait()?)?;
            assert_eq!(target.receive()?, DepTargetEvent::Request(vec![0xa1; 61]));
            assert!(matches!(
                target.respond_and_wait(&[0xb2; 62], wait()?),
                Err(DepError::PayloadLength(62))
            ));
            target.respond_and_wait(&[0xb2; 61], wait()?)?;
            if next != ping {
                assert!(matches!(target.receive(), Err(DepError::UnexpectedFrame)));
                assert!(matches!(
                    target.respond_and_wait(b"Pong", wait()?),
                    Err(DepError::SessionUnavailable)
                ));
            } else {
                assert_eq!(target.receive()?, DepTargetEvent::Request(b"Ping".to_vec()));
                target.respond_and_wait(b"Pong", wait()?)?;
                assert_eq!(target.receive()?, DepTargetEvent::Release);
                target.release()?;
            }
            assert!(matches!(
                target.release(),
                Err(DepError::SessionUnavailable)
            ));
            assert!(matches!(
                target.receive(),
                Err(DepError::SessionUnavailable)
            ));
            target.finish()?;
            assert_eq!(journal.borrow().remaining, 0);
        }
    }
    Ok(())
}

#[test]
fn passive_dep_rejects_unqualified_firmware_before_target_io() -> Result<(), Box<dyn StdError>> {
    let (script, journal) = Script::new(initialization());
    let mut reader = Reader::new(script);
    reader.initialize()?;
    assert!(matches!(
        reader.listen_passive_dep(BitRate::Kbps212, [1; 6]),
        Err(DepError::UnsupportedFirmware)
    ));
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn passive_dep_initiator_uses_peer_wait_and_enforces_payload_limit() -> Result<(), Box<dyn StdError>>
{
    let request = [&[65, 0xd4, 6, 0][..], &[0xa1; 61]].concat();
    let response = [&[65, 0xd5, 7, 0][..], &[0xb2; 61]].concat();
    let wait = ResponseWait::new(Duration::from_millis(100)).ok_or("wait")?;
    for (rate, code) in [(BitRate::Kbps212, 1), (BitRate::Kbps424, 2)] {
        // ECMA-340 response waits rounded up to the reader's 100 µs unit.
        for (to, pp, response_units) in [
            (0, 0, Some(4)),
            (8, 0, Some(DEP_TO_8_WAIT_UNITS)),
            (12, 0x30, Some(12_373)),
            (14, 0, Some(49_491)),
            (15, 0, None),
            (0x18, 0, None),
            (8, 0x31, None),
        ] {
            let mut res = DEP_ATR_RES;
            res[16..18].copy_from_slice(&[to, pp]);
            let init = || initialization_with(&[0, 0, 0, 0, 0, 0, 0, 3], 1, [6, 0], 0x0111);
            let mut steps = init();
            steps.extend([
                command(0x00, &[1, code, 0x0f, code], &[0]),
                command(0x02, &FELICA_PROTOCOL, &[0]),
                in_comm_rf(1000, &[6, 0, 0xff, 0xff, 0, 0], 0, &DEP_POLL),
                in_comm_rf(1000, &DEP_ATR_REQ, 0, &res),
            ]);
            if let Some(units) = response_units {
                steps.extend([
                    in_comm_rf(units, &request, 0, &response),
                    in_comm_rf(units, &[3, 0xd4, 0x0a], 0, &[3, 0xd5, 0x0b]),
                ]);
            }
            steps.extend(init());
            let (script, journal) = Script::new(steps);
            let mut reader = Reader::new(script);
            reader.initialize()?;
            if response_units.is_none() {
                assert!(matches!(
                    reader.activate_passive_dep(rate, DEP_SUFFIX, wait, wait),
                    Err(DepError::UnexpectedFrame)
                ));
                reader.initialize()?;
            } else {
                let mut link = reader.activate_passive_dep(rate, DEP_SUFFIX, wait, wait)?;
                assert!(matches!(
                    link.exchange(&[0xa1; 62]),
                    Err(DepError::PayloadLength(62))
                ));
                assert_eq!(link.exchange(&[0xa1; 61])?, [0xb2; 61]);
                link.release()?;
                link.finish()?;
            }
            assert_eq!(journal.borrow().remaining, 0);
        }
    }
    Ok(())
}

#[test]
fn passive_dep_initiator_revokes_invalid_exchange_without_replay() -> Result<(), Box<dyn StdError>>
{
    let oversized = [&[66, 0xd5, 7, 1][..], &[0xb2; 62]].concat();
    let wait = ResponseWait::new(Duration::from_millis(100)).ok_or("wait")?;
    for (rate, code) in [(BitRate::Kbps212, 1), (BitRate::Kbps424, 2)] {
        for fault in 0..12 {
            let init = || initialization_with(&[0, 0, 0, 0, 0, 0, 0, 3], 1, [6, 0], 0x0111);
            let mut steps = init();
            let mut observed = DEP_POLL;
            if fault == 1 {
                observed[2] ^= 1;
            }
            steps.extend([
                command(0x00, &[1, code, 0x0f, code], &[0]),
                command(0x02, &FELICA_PROTOCOL, &[0]),
                in_comm_rf(1000, &[6, 0, 0xff, 0xff, 0, 0], 0, &observed),
            ]);
            if fault != 1 {
                steps.extend([
                    in_comm_rf(1000, &DEP_ATR_REQ, 0, &DEP_ATR_RES),
                    in_comm_rf(
                        DEP_TO_8_WAIT_UNITS,
                        b"\x09\xd4\x06\x00Hello",
                        0,
                        b"\x09\xd5\x07\x00World",
                    ),
                    in_comm_rf(
                        DEP_TO_8_WAIT_UNITS,
                        b"\x08\xd4\x06\x01Ping",
                        if fault == 10 { 0x80 } else { 0 },
                        match fault {
                            2 => b"\x08\xd5\x07\x00Pong",
                            4 => &oversized,
                            5 | 10 => &[],
                            _ => b"\x08\xd5\x07\x01Pong",
                        },
                    ),
                ]);
                if matches!(fault, 6..=9) {
                    steps.last_mut().ok_or("missing DEP exchange step")?.answer = match fault {
                        6 => Answer::LostAck,
                        7 => Answer::Silence,
                        8 => Answer::Late(Duration::from_secs(10), vec![0; 4]),
                        _ => Answer::ReadError(std::io::ErrorKind::NotConnected),
                    };
                }
                if !matches!(fault, 2 | 4..=10) {
                    steps.push(in_comm_rf(
                        DEP_TO_8_WAIT_UNITS,
                        &[3, 0xd4, 0x0a],
                        if fault == 11 { 0x80 } else { 0 },
                        if matches!(fault, 3 | 11) {
                            &[3, 0xd5, 0x0b][..0]
                        } else {
                            &[3, 0xd5, 0x0b]
                        },
                    ));
                }
            }
            steps.extend(init());
            // A completely new selection after finish, not a replay on the
            // revoked handle. Verify new PNI zero and a distinct message.
            steps.extend([
                command(0x00, &[1, code, 0x0f, code], &[0]),
                command(0x02, &FELICA_PROTOCOL, &[0]),
                in_comm_rf(1000, &[6, 0, 0xff, 0xff, 0, 0], 0, &DEP_POLL),
                in_comm_rf(1000, &DEP_ATR_REQ, 0, &DEP_ATR_RES),
                in_comm_rf(
                    DEP_TO_8_WAIT_UNITS,
                    b"\x09\xd4\x06\x00Again",
                    0,
                    b"\x09\xd5\x07\x00Fresh",
                ),
                in_comm_rf(DEP_TO_8_WAIT_UNITS, &[3, 0xd4, 0x0a], 0, &[3, 0xd5, 0x0b]),
            ]);
            steps.extend(init());
            let (script, journal) = Script::new(steps);
            let mut reader = Reader::new(script);
            reader.initialize()?;
            if fault == 1 {
                assert!(matches!(
                    reader.activate_passive_dep(rate, DEP_SUFFIX, wait, wait),
                    Err(DepError::UnexpectedFrame)
                ));
                assert!(matches!(
                    reader.activate_passive_dep(rate, DEP_SUFFIX, wait, wait),
                    Err(DepError::Reader(Error::NotInitialized))
                ));
                reader.initialize()?;
            } else {
                let mut link = reader.activate_passive_dep(rate, DEP_SUFFIX, wait, wait)?;
                assert_eq!(link.peer_identity(), DEP_IDENTITY);
                assert_eq!(link.exchange(b"Hello")?, b"World");
                if matches!(fault, 2 | 4) {
                    assert!(matches!(
                        link.exchange(b"Ping"),
                        Err(DepError::UnexpectedFrame)
                    ));
                } else if fault == 5 {
                    assert!(matches!(
                        link.exchange(b"Ping"),
                        Err(DepError::Reader(Error::Response(_)))
                    ));
                } else if fault == 10 {
                    assert!(matches!(
                        link.exchange(b"Ping"),
                        Err(DepError::Reader(Error::NoResponse))
                    ));
                } else if matches!(fault, 6..=9) {
                    let original = link.exchange(b"Ping").err().ok_or("expected DEP failure")?;
                    assert!(matches!(&original, DepError::Reader(Error::Transaction(_))));
                } else {
                    assert_eq!(link.exchange(b"Ping")?, b"Pong");
                    if fault == 3 {
                        assert!(matches!(
                            link.release(),
                            Err(DepError::Reader(Error::Response(_)))
                        ));
                    } else if fault == 11 {
                        assert!(matches!(
                            link.release(),
                            Err(DepError::Reader(Error::NoResponse))
                        ));
                    } else {
                        link.release()?;
                    }
                }
                assert!(matches!(link.release(), Err(DepError::SessionUnavailable)));
                assert!(matches!(
                    link.exchange(b"Ping"),
                    Err(DepError::SessionUnavailable)
                ));
                link.finish()?;
            }
            let mut fresh = reader.activate_passive_dep(rate, DEP_SUFFIX, wait, wait)?;
            assert_eq!(fresh.exchange(b"Again")?, b"Fresh");
            fresh.release()?;
            fresh.finish()?;
            assert_eq!(journal.borrow().remaining, 0);
        }
    }
    Ok(())
}

#[test]
fn passive_dep_target_faults_discard_pending_request_before_new_activation()
-> Result<(), Box<dyn StdError>> {
    let mut params = [0; 24];
    params[6..14].copy_from_slice(&DEP_IDENTITY[..8]);
    params[14..].fill(0xff);
    let init = || initialization_with(&[0, 0, 0, 0, 0, 0, 0, 3], 1, [6, 0], 0x0111);
    for (rate, mode) in [(BitRate::Kbps212, 0x0c), (BitRate::Kbps424, 0x0d)] {
        for fault in 0..5 {
            let reply =
                |activation, data: &[u8]| [&[mode, 0, activation, 0, 0, 0, 0][..], data].concat();
            let mut steps = init();
            steps.extend(configure(mode));
            steps.extend([
                tg_comm_rf(&params, 1, WAIT_MS, &[], &reply(3, &DEP_ATR_REQ)),
                tg_comm_rf(
                    &params,
                    0,
                    WAIT_MS,
                    &DEP_ATR_RES,
                    &reply(0, b"\x09\xd4\x06\x00Hello"),
                ),
                tg_comm_rf(
                    &params,
                    0,
                    WAIT_MS,
                    b"\x09\xd5\x07\x00World",
                    &reply(0, b"\x08\xd4\x06\x01Ping"),
                ),
                tg_comm_rf(
                    &params,
                    0,
                    WAIT_MS,
                    b"\x08\xd5\x07\x01Pong",
                    &reply(0, &[3, 0xd4, 0x0a]),
                ),
            ]);
            steps.last_mut().ok_or("missing DEP response step")?.answer = match fault {
                0 => Answer::LostAck,
                1 => Answer::Silence,
                2 => Answer::Late(Duration::from_secs(10), vec![0; 7]),
                3 => Answer::ReadError(std::io::ErrorKind::NotConnected),
                _ => Answer::Data(vec![mode, 0, 0, 0x80, 0, 0, 0]),
            };
            steps.extend(init());
            steps.extend(configure(mode));
            steps.extend([
                tg_comm_rf(&params, 1, WAIT_MS, &[], &reply(3, &DEP_ATR_REQ)),
                tg_comm_rf(
                    &params,
                    0,
                    WAIT_MS,
                    &DEP_ATR_RES,
                    &reply(0, b"\x09\xd4\x06\x00Again"),
                ),
                tg_comm_rf(
                    &params,
                    0,
                    WAIT_MS,
                    b"\x09\xd5\x07\x00Fresh",
                    &reply(0, &[3, 0xd4, 0x0a]),
                ),
                tg_comm_rf(&params, 0, 0, &[3, 0xd5, 0x0b], &reply(0, &[])),
            ]);
            steps.extend(init());
            let (script, journal) = Script::new(steps);
            let mut reader = Reader::new(script);
            reader.initialize()?;
            let mut target = reader.listen_passive_dep(rate, DEP_SUFFIX)?;
            target.activate(wait()?)?;
            assert_eq!(
                target.receive()?,
                DepTargetEvent::Request(b"Hello".to_vec())
            );
            target.respond_and_wait(b"World", wait()?)?;
            assert_eq!(target.receive()?, DepTargetEvent::Request(b"Ping".to_vec()));
            let original = target
                .respond_and_wait(b"Pong", wait()?)
                .err()
                .ok_or("expected DEP response failure")?;
            assert!(matches!(&original, DepError::Reader(_)));
            assert!(matches!(
                target.receive(),
                Err(DepError::SessionUnavailable)
            ));
            assert!(matches!(
                target.respond_and_wait(b"Pong", wait()?),
                Err(DepError::SessionUnavailable)
            ));
            assert!(matches!(
                target.release(),
                Err(DepError::SessionUnavailable)
            ));
            target.finish()?;
            let mut fresh = reader.listen_passive_dep(rate, DEP_SUFFIX)?;
            fresh.activate(wait()?)?;
            assert_eq!(fresh.receive()?, DepTargetEvent::Request(b"Again".to_vec()));
            fresh.respond_and_wait(b"Fresh", wait()?)?;
            assert_eq!(fresh.receive()?, DepTargetEvent::Release);
            fresh.release()?;
            fresh.finish()?;
            assert_eq!(journal.borrow().remaining, 0);
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BeforeFinish {
    Active,
    Released,
    ReleaseFailed,
    ExchangeFailed,
}

const BEFORE_FINISH: [BeforeFinish; 4] = [
    BeforeFinish::Active,
    BeforeFinish::Released,
    BeforeFinish::ReleaseFailed,
    BeforeFinish::ExchangeFailed,
];

#[derive(Clone, Copy, Debug)]
enum FinishFault {
    RecoverBeforeCancel,
    RecoverAfterCancel,
    SelectRejected,
    MalformedVersion,
    StopRejected,
    StopLostAck,
    StopSilence,
    StopLate,
    StopReadError,
}

const FINISH_FAULTS: [FinishFault; 9] = [
    FinishFault::RecoverBeforeCancel,
    FinishFault::RecoverAfterCancel,
    FinishFault::SelectRejected,
    FinishFault::MalformedVersion,
    FinishFault::StopRejected,
    FinishFault::StopLostAck,
    FinishFault::StopSilence,
    FinishFault::StopLate,
    FinishFault::StopReadError,
];

fn qualified_dep_initialization() -> Vec<Step> {
    initialization_with(&[0, 0, 0, 0, 0, 0, 0, 3], 1, [6, 0], 0x0111)
}

fn failed_finish_steps(fault: FinishFault) -> Vec<Step> {
    let mut steps = qualified_dep_initialization();
    match fault {
        FinishFault::RecoverBeforeCancel | FinishFault::RecoverAfterCancel => steps.clear(),
        FinishFault::SelectRejected => {
            steps.truncate(2);
            steps[1].answer = Answer::Data(vec![1]);
        }
        FinishFault::MalformedVersion => {
            steps.truncate(3);
            steps[2].answer = Answer::Data(vec![6]);
        }
        _ => {
            steps[5].answer = match fault {
                FinishFault::StopRejected => Answer::Data(vec![1]),
                FinishFault::StopLostAck => Answer::LostAck,
                FinishFault::StopSilence => Answer::Silence,
                FinishFault::StopLate => Answer::Late(Duration::from_secs(10), vec![0]),
                FinishFault::StopReadError => Answer::ReadError(io::ErrorKind::NotConnected),
                _ => unreachable!(),
            };
        }
    }
    steps
}

fn script_finish_recovery(script: &mut Script, fault: FinishFault) {
    // The first two successful calls belong to the initial initialization.
    // The following calls belong to finish's cancellation, followed by a
    // deliberately failed, independently requested recovery. All later
    // recoveries use the fixture's successful default.
    let mut results = vec![Ok(()), Ok(())];
    let disconnected = Err(io::ErrorKind::NotConnected);
    match fault {
        FinishFault::RecoverBeforeCancel => results.push(disconnected),
        FinishFault::RecoverAfterCancel => results.extend([Ok(()), disconnected]),
        _ => results.extend([Ok(()), Ok(())]),
    }
    results.push(disconnected);
    script.recovery_results(results);
}

fn append_stop_and_initialization(steps: &mut Vec<Step>) {
    steps.extend([
        command(0x28, &[], &[0, 0, 0, 0, 0, 0, 0, 3]),
        command(0x2a, &[1], &[0]),
        command(0x06, &[0], &[0]),
    ]);
    steps.extend(qualified_dep_initialization());
}

fn assert_finish_fault(error: &Error<io::Error>, fault: FinishFault) {
    use port100::transport::{Failure, Progress};

    let matches_fault = match (fault, error) {
        (
            FinishFault::SelectRejected,
            Error::CommandStatus {
                command: 0x2a,
                status: 1,
            },
        )
        | (FinishFault::MalformedVersion, Error::Response("version length"))
        | (
            FinishFault::StopRejected,
            Error::CommandStatus {
                command: 0x06,
                status: 1,
            },
        ) => true,
        (fault, Error::Transaction(e)) => match fault {
            FinishFault::RecoverBeforeCancel => {
                e.progress == Progress::NotSent
                    && matches!(&e.failure, Failure::Io(e) if e.kind() == io::ErrorKind::NotConnected)
            }
            FinishFault::RecoverAfterCancel => {
                e.progress == Progress::Sent
                    && matches!(&e.failure, Failure::Io(e) if e.kind() == io::ErrorKind::NotConnected)
            }
            FinishFault::StopLostAck => {
                e.progress == Progress::Sent && matches!(e.failure, Failure::Deadline)
            }
            FinishFault::StopSilence | FinishFault::StopLate => {
                e.progress == Progress::Acknowledged && matches!(e.failure, Failure::Deadline)
            }
            FinishFault::StopReadError => {
                e.progress == Progress::Acknowledged
                    && matches!(&e.failure, Failure::Io(e) if e.kind() == io::ErrorKind::NotConnected)
            }
            _ => false,
        },
        _ => false,
    };
    assert!(matches_fault, "{fault:?}: {error:?}");
}

fn assert_previous_dep_result(prior: BeforeFinish, original: Option<&DepError<io::Error>>) {
    use port100::transport::{Failure, Progress};

    match prior {
        BeforeFinish::Active | BeforeFinish::Released => assert!(original.is_none()),
        BeforeFinish::ReleaseFailed => {
            assert!(matches!(original, Some(DepError::UnexpectedFrame)));
        }
        BeforeFinish::ExchangeFailed => assert!(matches!(
            original,
            Some(DepError::Reader(Error::Transaction(e)))
                if e.progress == Progress::Sent && matches!(e.failure, Failure::Deadline)
        )),
    }
}

fn assert_dep_uninitialized(
    reader: &mut Reader<Script>,
    journal: &RefCell<Journal>,
    rate: BitRate,
) {
    let before = journal_counts(journal);
    let wait = ResponseWait::new(Duration::from_millis(100));
    assert!(matches!(reader.rf_off(), Err(Error::NotInitialized)));
    assert!(matches!(
        reader.listen_passive_dep(rate, DEP_SUFFIX),
        Err(DepError::Reader(Error::NotInitialized))
    ));
    if let Some(wait) = wait {
        assert!(matches!(
            reader.activate_passive_dep(rate, DEP_SUFFIX, wait, wait),
            Err(DepError::Reader(Error::NotInitialized))
        ));
    } else {
        panic!("100 ms wait must be valid");
    }
    assert_eq!(journal_counts(journal), before);
}

fn journal_counts(journal: &RefCell<Journal>) -> (usize, usize, usize, usize) {
    let journal = journal.borrow();
    (
        journal.commands.len(),
        journal.remaining,
        journal.recoveries,
        journal.cancels,
    )
}

fn assert_failed_finish_journal(
    journal: &RefCell<Journal>,
    before: (usize, usize, usize, usize),
    finish_count: usize,
    fault: FinishFault,
) {
    let (recoveries, cancels) = match fault {
        FinishFault::RecoverBeforeCancel => (1, 0),
        _ => (2, 1),
    };
    assert_eq!(
        journal_counts(journal),
        (
            before.0 + finish_count,
            before.1 - finish_count,
            before.2 + recoveries,
            before.3 + cancels,
        ),
        "{fault:?}"
    );
}

fn recover_after_failed_finish(
    reader: &mut Reader<Script>,
    journal: &RefCell<Journal>,
    rate: BitRate,
) -> Result<Error<io::Error>, Box<dyn StdError>> {
    use port100::transport::{Failure, Progress};

    assert_dep_uninitialized(reader, journal, rate);
    let before = journal_counts(journal);
    let failed = reader
        .recover_rf_off()
        .err()
        .ok_or("expected explicit recovery failure")?;
    assert!(matches!(
        &failed, Error::Transaction(e) if e.progress == Progress::NotSent
            && matches!(&e.failure, Failure::Io(e) if e.kind() == io::ErrorKind::NotConnected)
    ));
    assert_eq!(
        journal_counts(journal),
        (before.0, before.1, before.2 + 1, before.3)
    );
    assert_dep_uninitialized(reader, journal, rate);
    let before = journal_counts(journal);
    reader.recover_rf_off()?;
    assert_eq!(
        journal_counts(journal),
        (before.0 + 3, before.1 - 3, before.2 + 2, before.3 + 1)
    );
    assert_dep_uninitialized(reader, journal, rate);
    let before = journal_counts(journal);
    reader.initialize()?;
    assert_eq!(
        journal_counts(journal),
        (before.0 + 6, before.1 - 6, before.2 + 2, before.3 + 1)
    );
    Ok(failed)
}

#[test]
fn passive_dep_initiator_failed_finish_requires_independent_recovery_and_new_selection()
-> Result<(), Box<dyn StdError>> {
    let wait = ResponseWait::new(Duration::from_millis(100)).ok_or("wait")?;
    for (rate, code) in [(BitRate::Kbps212, 1), (BitRate::Kbps424, 2)] {
        let selection = || {
            [
                command(0x00, &[1, code, 0x0f, code], &[0]),
                command(0x02, &FELICA_PROTOCOL, &[0]),
                in_comm_rf(1000, &[6, 0, 0xff, 0xff, 0, 0], 0, &DEP_POLL),
                in_comm_rf(1000, &DEP_ATR_REQ, 0, &DEP_ATR_RES),
            ]
        };
        for prior in BEFORE_FINISH {
            for fault in FINISH_FAULTS {
                let mut steps = qualified_dep_initialization();
                steps.extend(selection());
                steps.push(in_comm_rf(
                    DEP_TO_8_WAIT_UNITS,
                    b"\x09\xd4\x06\x00Hello",
                    0,
                    b"\x09\xd5\x07\x00World",
                ));
                if prior != BeforeFinish::Active {
                    let mut ping = in_comm_rf(
                        DEP_TO_8_WAIT_UNITS,
                        b"\x08\xd4\x06\x01Ping",
                        0,
                        b"\x08\xd5\x07\x01Pong",
                    );
                    if prior == BeforeFinish::ExchangeFailed {
                        ping.answer = Answer::LostAck;
                    }
                    steps.push(ping);
                }
                if matches!(prior, BeforeFinish::Released | BeforeFinish::ReleaseFailed) {
                    steps.push(in_comm_rf(
                        DEP_TO_8_WAIT_UNITS,
                        &[3, 0xd4, 0x0a],
                        0,
                        if prior == BeforeFinish::Released {
                            &[3, 0xd5, 0x0b]
                        } else {
                            &[3, 0xd5, 0x0a]
                        },
                    ));
                }
                let finish_steps = failed_finish_steps(fault);
                let finish_count = finish_steps.len();
                steps.extend(finish_steps);
                append_stop_and_initialization(&mut steps);
                steps.extend(selection());
                steps.extend([
                    in_comm_rf(
                        DEP_TO_8_WAIT_UNITS,
                        b"\x09\xd4\x06\x00Again",
                        0,
                        b"\x09\xd5\x07\x00Fresh",
                    ),
                    in_comm_rf(DEP_TO_8_WAIT_UNITS, &[3, 0xd4, 0x0a], 0, &[3, 0xd5, 0x0b]),
                ]);
                steps.extend(qualified_dep_initialization());
                let (mut script, journal) = Script::new(steps);
                script_finish_recovery(&mut script, fault);
                let mut reader = Reader::new(script);
                reader.initialize()?;
                let mut link = reader.activate_passive_dep(rate, DEP_SUFFIX, wait, wait)?;
                assert_eq!(link.exchange(b"Hello")?, b"World");
                let original = match prior {
                    BeforeFinish::Active => None,
                    BeforeFinish::ExchangeFailed => {
                        Some(link.exchange(b"Ping").err().ok_or("exchange failure")?)
                    }
                    BeforeFinish::Released | BeforeFinish::ReleaseFailed => {
                        assert_eq!(link.exchange(b"Ping")?, b"Pong");
                        let result = link.release();
                        if prior == BeforeFinish::Released {
                            result?;
                            None
                        } else {
                            Some(result.err().ok_or("release failure")?)
                        }
                    }
                };
                assert_previous_dep_result(prior, original.as_ref());
                if prior != BeforeFinish::Active {
                    let before = journal_counts(&journal);
                    assert!(matches!(
                        link.exchange(b"Ping"),
                        Err(DepError::SessionUnavailable)
                    ));
                    assert!(matches!(link.release(), Err(DepError::SessionUnavailable)));
                    assert_eq!(journal_counts(&journal), before);
                }
                let before = journal_counts(&journal);
                let finish = link.finish().err().ok_or("expected finish failure")?;
                assert_finish_fault(&finish, fault);
                assert_failed_finish_journal(&journal, before, finish_count, fault);
                let recovery_error = recover_after_failed_finish(&mut reader, &journal, rate)?;
                let mut fresh = reader.activate_passive_dep(rate, DEP_SUFFIX, wait, wait)?;
                assert_eq!(fresh.exchange(b"Again")?, b"Fresh");
                fresh.release()?;
                fresh.finish()?;
                assert_eq!(
                    journal.borrow().remaining,
                    0,
                    "{rate:?}/{prior:?}/{fault:?}"
                );
                assert_previous_dep_result(prior, original.as_ref());
                assert_finish_fault(&finish, fault);
                assert_finish_fault(&recovery_error, FinishFault::RecoverBeforeCancel);
            }
        }
    }
    Ok(())
}

#[test]
fn passive_dep_target_failed_finish_requires_independent_recovery_and_new_activation()
-> Result<(), Box<dyn StdError>> {
    let mut params = [0; 24];
    params[6..14].copy_from_slice(&DEP_IDENTITY[..8]);
    params[14..].fill(0xff);
    let wait = wait()?;
    for (rate, mode) in [(BitRate::Kbps212, 0x0c), (BitRate::Kbps424, 0x0d)] {
        let reply =
            |activation, data: &[u8]| [&[mode, 0, activation, 0, 0, 0, 0][..], data].concat();
        let activation = |first: &[u8]| {
            [
                tg_comm_rf(&params, 1, WAIT_MS, &[], &reply(3, &DEP_ATR_REQ)),
                tg_comm_rf(&params, 0, WAIT_MS, &DEP_ATR_RES, &reply(0, first)),
            ]
        };
        for prior in BEFORE_FINISH {
            for fault in FINISH_FAULTS {
                let mut steps = qualified_dep_initialization();
                steps.extend(configure(mode));
                steps.extend(activation(b"\x09\xd4\x06\x00Hello"));
                steps.push(tg_comm_rf(
                    &params,
                    0,
                    WAIT_MS,
                    b"\x09\xd5\x07\x00World",
                    &reply(0, b"\x08\xd4\x06\x01Ping"),
                ));
                if prior != BeforeFinish::Active {
                    let mut pong = tg_comm_rf(
                        &params,
                        0,
                        WAIT_MS,
                        b"\x08\xd5\x07\x01Pong",
                        &reply(0, &[3, 0xd4, 0x0a]),
                    );
                    if prior == BeforeFinish::ExchangeFailed {
                        pong.answer = Answer::LostAck;
                    }
                    steps.push(pong);
                }
                if matches!(prior, BeforeFinish::Released | BeforeFinish::ReleaseFailed) {
                    let data: &[u8] = if prior == BeforeFinish::Released {
                        &[]
                    } else {
                        &[0x99]
                    };
                    steps.push(tg_comm_rf(&params, 0, 0, &[3, 0xd5, 0x0b], &reply(0, data)));
                }
                let finish_steps = failed_finish_steps(fault);
                let finish_count = finish_steps.len();
                steps.extend(finish_steps);
                append_stop_and_initialization(&mut steps);
                steps.extend(configure(mode));
                steps.extend(activation(b"\x09\xd4\x06\x00Again"));
                steps.extend([
                    tg_comm_rf(
                        &params,
                        0,
                        WAIT_MS,
                        b"\x09\xd5\x07\x00Fresh",
                        &reply(0, &[3, 0xd4, 0x0a]),
                    ),
                    tg_comm_rf(&params, 0, 0, &[3, 0xd5, 0x0b], &reply(0, &[])),
                ]);
                steps.extend(qualified_dep_initialization());
                let (mut script, journal) = Script::new(steps);
                script_finish_recovery(&mut script, fault);
                let mut reader = Reader::new(script);
                reader.initialize()?;
                let mut target = reader.listen_passive_dep(rate, DEP_SUFFIX)?;
                target.activate(wait)?;
                assert_eq!(
                    target.receive()?,
                    DepTargetEvent::Request(b"Hello".to_vec())
                );
                target.respond_and_wait(b"World", wait)?;
                let original = match prior {
                    BeforeFinish::Active => None,
                    BeforeFinish::ExchangeFailed => {
                        assert_eq!(target.receive()?, DepTargetEvent::Request(b"Ping".to_vec()));
                        Some(
                            target
                                .respond_and_wait(b"Pong", wait)
                                .err()
                                .ok_or("exchange failure")?,
                        )
                    }
                    BeforeFinish::Released | BeforeFinish::ReleaseFailed => {
                        assert_eq!(target.receive()?, DepTargetEvent::Request(b"Ping".to_vec()));
                        target.respond_and_wait(b"Pong", wait)?;
                        assert_eq!(target.receive()?, DepTargetEvent::Release);
                        let result = target.release();
                        if prior == BeforeFinish::Released {
                            result?;
                            None
                        } else {
                            Some(result.err().ok_or("release failure")?)
                        }
                    }
                };
                assert_previous_dep_result(prior, original.as_ref());
                if prior != BeforeFinish::Active {
                    let before = journal_counts(&journal);
                    assert!(matches!(
                        target.activate(wait),
                        Err(DepError::SessionUnavailable)
                    ));
                    assert!(matches!(
                        target.receive(),
                        Err(DepError::SessionUnavailable)
                    ));
                    assert!(matches!(
                        target.respond_and_wait(b"Pong", wait),
                        Err(DepError::SessionUnavailable)
                    ));
                    assert!(matches!(
                        target.release(),
                        Err(DepError::SessionUnavailable)
                    ));
                    assert_eq!(journal_counts(&journal), before);
                }
                let before = journal_counts(&journal);
                let finish = target.finish().err().ok_or("expected finish failure")?;
                assert_finish_fault(&finish, fault);
                assert_failed_finish_journal(&journal, before, finish_count, fault);
                let recovery_error = recover_after_failed_finish(&mut reader, &journal, rate)?;
                let mut fresh = reader.listen_passive_dep(rate, DEP_SUFFIX)?;
                fresh.activate(wait)?;
                assert_eq!(fresh.receive()?, DepTargetEvent::Request(b"Again".to_vec()));
                fresh.respond_and_wait(b"Fresh", wait)?;
                assert_eq!(fresh.receive()?, DepTargetEvent::Release);
                fresh.release()?;
                fresh.finish()?;
                assert_eq!(
                    journal.borrow().remaining,
                    0,
                    "{rate:?}/{prior:?}/{fault:?}"
                );
                assert_previous_dep_result(prior, original.as_ref());
                assert_finish_fault(&finish, fault);
                assert_finish_fault(&recovery_error, FinishFault::RecoverBeforeCancel);
            }
        }
    }
    Ok(())
}
