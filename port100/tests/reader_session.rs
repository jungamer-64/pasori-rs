//! Reader-level wire scenarios with independent response construction.
//!
//! These model command/response contracts, not physical device operation.

use felica_packet::{Idm, PacketError, PollRequest, Selection};
use iso14443::WaitIndex;
use port100::{
    dep_frame::{PSL_REQUEST_NFC_A_106, PSL_RESPONSE_NFC_A_106},
    reader::{BitRate, DepError, Error, Reader, ReaderInfo, ResponseWait},
    transport::{Failure, Link, Progress},
};
use reader_script::port100::{
    Answer, FELICA_212, FELICA_PROTOCOL, FIRMWARE, IDENTITY, Journal, PARAMETERS, PD_DATA, Script,
    Step, TYPE_A_106, TYPE_A_PROTOCOL, WAIT_UNITS, command, felica_212_configuration, in_comm_rf,
    initialization, initialization_with, polling_reply, wait,
};
use std::{cell::RefCell, error::Error as _, io, rc::Rc, time::Duration};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const WILDCARD_POLLING: [u8; 6] = [6, 0, 0xff, 0xff, 0, 0];
const RECEIVE_TIMEOUT: u32 = 0x80;

fn wildcard() -> Result<PollRequest, Box<dyn std::error::Error>> {
    Ok(PollRequest::new(0xffff, 0, 0)?)
}

fn card_wait() -> Result<ResponseWait, Box<dyn std::error::Error>> {
    Ok(wait().ok_or("wait")?)
}

/// An initialized reader and the journal of its script.
type Session = (Reader<Script>, Rc<RefCell<Journal>>);

fn initialized(extra: Vec<Step>) -> Result<Session, Box<dyn std::error::Error>> {
    let mut steps = initialization();
    steps.extend(extra);
    let (transport, journal) = Script::new(steps);
    let mut reader = Reader::new(transport);
    reader.initialize()?;
    Ok((reader, journal))
}

fn polling(status: u32, received: &[u8]) -> Step {
    in_comm_rf(WAIT_UNITS, &WILDCARD_POLLING, status, received)
}

fn read_request() -> Vec<u8> {
    let mut packet = vec![16, 6];
    packet.extend_from_slice(&IDENTITY);
    packet.extend_from_slice(&[1, 0x0b, 0, 1, 0x80, 0]);
    packet
}

fn read_reply() -> Vec<u8> {
    let mut packet = vec![29, 7];
    packet.extend_from_slice(&IDENTITY);
    packet.extend_from_slice(&[0, 0, 1]);
    packet.extend_from_slice(&[0x5a; 16]);
    packet
}

fn steps(parts: impl IntoIterator<Item = Vec<Step>>) -> Vec<Step> {
    parts.into_iter().flatten().collect()
}

const DEP_SUFFIX: [u8; 6] = [0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6];

fn dep_identity() -> [u8; 10] {
    [
        1,
        0xfe,
        DEP_SUFFIX[0],
        DEP_SUFFIX[1],
        DEP_SUFFIX[2],
        DEP_SUFFIX[3],
        DEP_SUFFIX[4],
        DEP_SUFFIX[5],
        0,
        0,
    ]
}

fn dep_poll_reply() -> Vec<u8> {
    let mut reply = vec![18, 1];
    reply.extend_from_slice(&dep_identity()[..8]);
    reply.extend_from_slice(&[0xff; 8]);
    reply
}

fn dep_atr_request() -> Vec<u8> {
    let mut request = vec![17, 0xd4, 0];
    request.extend_from_slice(&dep_identity());
    request.extend_from_slice(&[0, 0, 0, 0]);
    request
}

fn dep_atr_reply() -> Vec<u8> {
    let mut reply = vec![18, 0xd5, 1];
    reply.extend_from_slice(&dep_identity());
    reply.extend_from_slice(&[0, 0, 0, 8, 0x30]);
    reply
}

fn dep_106_prefix(psl: Step) -> Vec<Step> {
    let types = [0, 0, 0, 0, 0, 0, 0, 3];
    steps([
        initialization_with(&types, 1, [6, 0], 0x0111),
        felica_212_configuration(),
        vec![
            in_comm_rf(WAIT_UNITS, &WILDCARD_POLLING, 0, &dep_poll_reply()),
            in_comm_rf(WAIT_UNITS, &dep_atr_request(), 0, &dep_atr_reply()),
            psl,
        ],
    ])
}

fn dep_wait_units() -> Result<u16, Box<dyn std::error::Error>> {
    let duration = WaitIndex::new(8)
        .ok_or("invalid DEP wait index")?
        .duration();
    Ok(u16::try_from(duration.as_nanos().div_ceil(100_000))?)
}

#[test]
fn initialization_cancels_selects_the_command_type_and_switches_the_field_off() -> TestResult {
    let (transport, journal) = Script::new(initialization());
    let mut reader = Reader::new(transport);
    assert_eq!(
        reader.initialize()?,
        ReaderInfo {
            command_type: 1,
            firmware: FIRMWARE,
            firmware_option_60: 0,
            pd_data: PD_DATA,
        }
    );
    let journal = journal.borrow();
    assert_eq!(journal.remaining, 0);
    assert_eq!(journal.cancels, 1);
    assert_eq!(journal.recoveries, 2);
    Ok(())
}

#[test]
fn rejected_rf_off_revokes_readiness_until_explicit_recovery_and_initialization() -> TestResult {
    // Both responses have valid host framing but do not confirm RF-off.
    for response in [&[1][..], &[0, 0][..]] {
        let types = [0, 0, 0, 0, 0, 0, 0, 3];
        let mut extra = vec![command(0x06, &[0], response)];
        extra.extend([
            command(0x28, &[], &types),
            command(0x2a, &[1], &[0]),
            command(0x06, &[0], &[0]),
        ]);
        extra.extend(initialization());
        extra.extend(felica_212_configuration());
        extra.push(polling(RECEIVE_TIMEOUT, &[]));
        let (mut reader, journal) = initialized(extra)?;
        let original = reader.rf_off().err().ok_or("stop must fail")?;
        if response.len() == 1 {
            assert!(matches!(
                original,
                Error::CommandStatus {
                    command: 0x06,
                    status: 1
                }
            ));
        } else {
            assert!(matches!(original, Error::Response("status length")));
        }
        let count = journal.borrow().commands.len();
        assert!(matches!(reader.rf_off(), Err(Error::NotInitialized)));
        assert!(matches!(
            reader.poll_felica(BitRate::Kbps212, wildcard()?, card_wait()?),
            Err(Error::NotInitialized)
        ));
        assert_eq!(journal.borrow().commands.len(), count);
        reader.recover_rf_off()?;
        let count = journal.borrow().commands.len();
        assert!(matches!(
            reader.poll_felica(BitRate::Kbps212, wildcard()?, card_wait()?),
            Err(Error::NotInitialized)
        ));
        assert_eq!(journal.borrow().commands.len(), count);
        reader.initialize()?;
        assert!(
            reader
                .poll_felica(BitRate::Kbps212, wildcard()?, card_wait()?)?
                .is_none()
        );
        assert_eq!(journal.borrow().remaining, 0);
    }
    Ok(())
}

#[test]
fn recover_rf_off_after_failed_initialization_negotiates_and_requires_reinitialization()
-> TestResult {
    let types = [0, 0, 0, 0, 0, 0, 0, 3];
    let mut steps = initialization();
    steps.truncate(3);
    steps[2].answer = Answer::Silence;
    steps.extend([
        command(0x28, &[], &types),
        command(0x2a, &[1], &[0]),
        command(0x06, &[0], &[0]),
    ]);
    steps.extend(initialization());
    let (transport, journal) = Script::new(steps);
    let mut reader = Reader::new(transport);
    assert!(reader.initialize().is_err());
    assert!(matches!(reader.rf_off(), Err(Error::NotInitialized)));
    reader.recover_rf_off()?;
    assert!(matches!(
        reader.poll_felica(BitRate::Kbps212, wildcard()?, card_wait()?),
        Err(Error::NotInitialized)
    ));
    assert_eq!(
        &journal.borrow().commands[3..6],
        &[(0x28, vec![]), (0x2a, vec![1]), (0x06, vec![0])]
    );
    reader.initialize()?;
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn lost_or_late_response_requires_recovery_and_never_replays_rf_request() -> TestResult {
    for answer in [
        Answer::ReadError(io::ErrorKind::NotConnected),
        Answer::ReadError(io::ErrorKind::UnexpectedEof),
        Answer::Late(Duration::from_secs(5), vec![0; 4]),
    ] {
        let mut poll = polling(RECEIVE_TIMEOUT, &[]);
        poll.answer = answer;
        let mut steps = initialization();
        steps.extend(felica_212_configuration());
        steps.push(poll);
        steps.extend([
            command(0x28, &[], &[0, 0, 0, 0, 0, 0, 0, 3]),
            command(0x2a, &[1], &[0]),
            command(0x06, &[0], &[0]),
        ]);
        steps.extend(initialization());
        let (mut transport, journal) = Script::new(steps);
        transport.recovery_results([
            Ok(()),
            Ok(()),
            Err(io::ErrorKind::NotConnected),
            Ok(()),
            Ok(()),
        ]);
        let mut reader = Reader::new(transport);
        reader.initialize()?;
        assert!(
            reader
                .poll_felica(BitRate::Kbps212, wildcard()?, card_wait()?)
                .is_err()
        );
        let count = journal.borrow().commands.len();
        assert!(reader.recover_rf_off().is_err());
        assert_eq!(journal.borrow().commands.len(), count);
        assert!(matches!(
            reader.poll_felica(BitRate::Kbps212, wildcard()?, card_wait()?),
            Err(Error::NotInitialized)
        ));
        assert_eq!(journal.borrow().commands.len(), count);
        reader.recover_rf_off()?;
        assert_eq!(
            &journal.borrow().commands[count..],
            &[(0x28, vec![]), (0x2a, vec![1]), (0x06, vec![0])]
        );
        reader.initialize()?;
        assert_eq!(journal.borrow().remaining, 0);
    }
    Ok(())
}

#[test]
fn recover_rf_off_rejects_failed_negotiation_and_nonzero_stop_status() -> TestResult {
    let types = [0, 0, 0, 0, 0, 0, 0, 3];
    for (steps, code) in [
        (
            vec![command(0x28, &[], &types), command(0x2a, &[1], &[1])],
            0x2a,
        ),
        (
            vec![
                command(0x28, &[], &types),
                command(0x2a, &[1], &[0]),
                command(0x06, &[0], &[1]),
            ],
            0x06,
        ),
    ] {
        let (transport, journal) = Script::new(steps);
        let mut reader = Reader::new(transport);
        assert!(
            matches!(reader.recover_rf_off(), Err(Error::CommandStatus { command, status: 1 }) if command == code)
        );
        assert!(matches!(reader.rf_off(), Err(Error::NotInitialized)));
        assert_eq!(journal.borrow().remaining, 0);
    }
    Ok(())
}

#[test]
fn selects_the_highest_reported_command_type_up_to_two() -> TestResult {
    for (bitmap, selected) in [(0x07, 2), (0x00, 0), (0x20, 0), (0x24, 2)] {
        let types = [0, 0, 0, 0, 0, 0, 0, bitmap];
        let (transport, journal) =
            Script::new(initialization_with(&types, selected, [0, 0], FIRMWARE));
        let mut reader = Reader::new(transport);
        assert_eq!(reader.initialize()?.command_type, selected);
        assert_eq!(journal.borrow().remaining, 0);
    }
    Ok(())
}

#[test]
fn a_rejected_command_type_leaves_the_reader_uninitialized() -> TestResult {
    let steps = vec![
        command(0x28, &[], &[0, 0, 0, 0, 0, 0, 0, 0x03]),
        command(0x2a, &[1], &[1]),
    ];
    let (transport, journal) = Script::new(steps);
    let mut reader = Reader::new(transport);
    assert!(matches!(
        reader.initialize(),
        Err(Error::CommandStatus {
            command: 0x2a,
            status: 1
        })
    ));
    assert!(matches!(
        reader.poll_felica(BitRate::Kbps212, wildcard()?, card_wait()?),
        Err(Error::NotInitialized)
    ));
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn accepts_normal_response_frames() -> TestResult {
    let mut steps = initialization();
    steps[1].answer = Answer::NormalData(vec![0]);
    let (transport, journal) = Script::new(steps);
    Reader::new(transport).initialize()?;
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn polls_and_exchanges_packets_at_the_polling_wait() -> TestResult {
    let (mut reader, journal) = initialized(steps([
        felica_212_configuration(),
        vec![
            polling(0, &polling_reply()),
            in_comm_rf(WAIT_UNITS, &read_request(), 0, &read_reply()),
            polling(0, &polling_reply()),
        ],
    ]))?;
    let mut card = reader
        .poll_felica(BitRate::Kbps212, wildcard()?, card_wait()?)?
        .ok_or("card absent")?;
    assert_eq!(card.poll_response().idm, Idm::new(IDENTITY));
    assert_eq!(card.poll_response().pmm, PARAMETERS);
    assert_eq!(card.poll_request(), wildcard()?);
    assert_eq!(card.exchange_packet(&read_request())?, read_reply());
    // Settings in effect are not sent again.
    reader
        .poll_felica(BitRate::Kbps212, wildcard()?, card_wait()?)?
        .ok_or("card absent")?;
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn older_firmware_receives_its_protocol_settings() -> TestResult {
    let older = [
        0x00, 0x18, 0x01, 0x01, 0x02, 0x01, 0x03, 0x00, 0x04, 0x00, 0x05, 0x00, 0x06, 0x00, 0x07,
        0x08, 0x08, 0x00, 0x09, 0x00, 0x0a, 0x00, 0x0b, 0x00, 0x0c, 0x00, 0x0d, 0x00, 0x0e, 0x04,
        0x0f, 0x00, 0x10, 0x00, 0x11, 0x00,
    ];
    let types = [0, 0, 0, 0, 0, 0, 0, 0x03];
    let (transport, journal) = Script::new(steps([
        initialization_with(&types, 1, [5, 0], 0x0200),
        vec![
            command(0x00, &FELICA_212, &[0]),
            command(0x02, &older, &[0]),
            polling(RECEIVE_TIMEOUT, &[]),
        ],
    ]));
    let mut reader = Reader::new(transport);
    reader.initialize()?;
    assert!(
        reader
            .poll_felica(BitRate::Kbps212, wildcard()?, card_wait()?)?
            .is_none()
    );
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn a_missing_card_reply_revokes_selection_but_not_the_reader() -> TestResult {
    let (mut reader, journal) = initialized(steps([
        felica_212_configuration(),
        vec![
            polling(RECEIVE_TIMEOUT, &[]),
            polling(0, &polling_reply()),
            in_comm_rf(WAIT_UNITS, &read_request(), RECEIVE_TIMEOUT, &[]),
            command(0x06, &[0], &[0]),
        ],
        felica_212_configuration(),
        vec![
            polling(0, &polling_reply()),
            in_comm_rf(WAIT_UNITS, &read_request(), 0, &read_reply()),
        ],
    ]))?;
    assert!(
        reader
            .poll_felica(BitRate::Kbps212, wildcard()?, card_wait()?)?
            .is_none()
    );
    let mut card = reader
        .poll_felica(BitRate::Kbps212, wildcard()?, card_wait()?)?
        .ok_or("card absent")?;
    assert!(matches!(
        card.exchange_packet(&read_request()),
        Err(Error::NoResponse)
    ));
    let count = journal.borrow().commands.len();
    assert!(matches!(
        card.exchange_packet(&read_request()),
        Err(Error::FieldReset)
    ));
    assert_eq!(journal.borrow().commands.len(), count);
    let mut fresh = reader
        .poll_felica(BitRate::Kbps212, wildcard()?, card_wait()?)?
        .ok_or("fresh card absent")?;
    assert_eq!(fresh.exchange_packet(&read_request())?, read_reply());
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn selected_felica_failure_recovery_and_fresh_exchange_at_both_rates() -> TestResult {
    for (rate, code) in [(BitRate::Kbps212, 1), (BitRate::Kbps424, 2)] {
        for fault in 0..7 {
            let settings = || {
                vec![
                    command(0x00, &[1, code, 0x0f, code], &[0]),
                    command(0x02, &FELICA_PROTOCOL, &[0]),
                ]
            };
            let mut fresh_request = read_request();
            *fresh_request.last_mut().ok_or("empty request fixture")? = 1;
            let mut fresh_reply = read_reply();
            *fresh_reply.last_mut().ok_or("empty reply fixture")? = 0x5b;
            let mut failed = in_comm_rf(WAIT_UNITS, &fresh_request, 0, &fresh_reply);
            failed.answer = match fault {
                0 => Answer::LostAck,
                1 => Answer::Silence,
                2 => Answer::Late(Duration::from_secs(5), vec![0; 4]),
                3 => Answer::ReadError(io::ErrorKind::NotConnected),
                4 => Answer::Data(vec![0x80, 0, 0, 0]),
                5 => Answer::Data([&[0, 0, 0, 0, 7][..], &fresh_reply].concat()),
                _ => Answer::Data(vec![0, 0, 0, 0, 8, 5, 7]),
            };
            let mut steps = initialization();
            steps.extend(settings());
            steps.extend([
                polling(0, &polling_reply()),
                in_comm_rf(WAIT_UNITS, &read_request(), 0, &read_reply()),
                failed,
            ]);
            steps.extend([
                command(0x28, &[], &[0, 0, 0, 0, 0, 0, 0, 3]),
                command(0x2a, &[1], &[0]),
                command(0x06, &[0], &[0]),
            ]);
            steps.extend(initialization());
            steps.extend(settings());
            steps.extend([
                polling(0, &polling_reply()),
                in_comm_rf(WAIT_UNITS, &fresh_request, 0, &fresh_reply),
                command(0x06, &[0], &[0]),
            ]);
            let (mut transport, journal) = Script::new(steps);
            transport.recovery_results([Ok(()), Ok(()), Err(io::ErrorKind::NotConnected)]);
            let mut reader = Reader::new(transport);
            reader.initialize()?;
            let original;
            {
                let mut card = reader
                    .poll_felica(rate, wildcard()?, card_wait()?)?
                    .ok_or("first poll")?;
                assert_eq!(card.exchange_packet(&read_request())?, read_reply());
                original = card
                    .exchange_packet(&fresh_request)
                    .err()
                    .ok_or("expected FeliCa exchange failure")?;
                match fault {
                    0 => assert!(
                        matches!(&original, Error::Transaction(e) if e.progress == Progress::Sent && matches!(e.failure, Failure::Deadline))
                    ),
                    1 | 2 => assert!(
                        matches!(&original, Error::Transaction(e) if e.progress == Progress::Acknowledged && matches!(e.failure, Failure::Deadline))
                    ),
                    3 => assert!(
                        matches!(&original, Error::Transaction(e) if matches!(&e.failure, Failure::Io(error) if error.kind()==io::ErrorKind::NotConnected))
                    ),
                    4 => assert!(matches!(&original, Error::NoResponse)),
                    5 => assert!(matches!(&original, Error::CardReplyBitCount(7))),
                    _ => assert!(matches!(&original, Error::FelicaResponse(_))),
                }
                let count = journal.borrow().commands.len();
                assert!(matches!(
                    card.exchange_packet(&fresh_request),
                    Err(Error::FieldReset)
                ));
                assert_eq!(journal.borrow().commands.len(), count);
            }
            let saved = format!("{original:?}");
            let count = journal.borrow().commands.len();
            assert!(reader.recover_rf_off().is_err());
            assert_eq!(journal.borrow().commands.len(), count);
            assert!(matches!(
                reader.poll_felica(rate, wildcard()?, card_wait()?),
                Err(Error::NotInitialized)
            ));
            reader.recover_rf_off()?;
            assert!(matches!(
                reader.poll_felica(rate, wildcard()?, card_wait()?),
                Err(Error::NotInitialized)
            ));
            reader.initialize()?;
            let mut fresh = reader
                .poll_felica(rate, wildcard()?, card_wait()?)?
                .ok_or("new selection")?;
            assert_eq!(fresh.exchange_packet(&fresh_request)?, fresh_reply);
            reader.rf_off()?;
            assert_eq!(format!("{original:?}"), saved);
            assert_eq!(journal.borrow().remaining, 0);
        }
    }
    Ok(())
}

#[test]
fn an_rf_failure_cycles_the_field_and_resends_the_settings() -> TestResult {
    let (mut reader, journal) = initialized(steps([
        felica_212_configuration(),
        vec![polling(0x04, &[]), command(0x06, &[0], &[0])],
        felica_212_configuration(),
        vec![polling(0, &polling_reply())],
    ]))?;
    assert!(matches!(
        reader.poll_felica(BitRate::Kbps212, wildcard()?, card_wait()?),
        Err(Error::RfStatus(0x04))
    ));
    reader
        .poll_felica(BitRate::Kbps212, wildcard()?, card_wait()?)?
        .ok_or("card absent")?;
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn a_declared_card_state_cycles_the_field_before_the_next_polling() -> TestResult {
    let (mut reader, journal) = initialized(steps([
        felica_212_configuration(),
        vec![polling(0, &polling_reply()), command(0x06, &[0], &[0])],
        felica_212_configuration(),
        vec![polling(0, &polling_reply())],
    ]))?;
    reader
        .poll_felica(BitRate::Kbps212, wildcard()?, card_wait()?)?
        .ok_or("card absent")?
        .require_field_cycle();
    reader
        .poll_felica(BitRate::Kbps212, wildcard()?, card_wait()?)?
        .ok_or("card absent")?;
    let journal = journal.borrow();
    assert_eq!(journal.remaining, 0);
    let times = &journal.command_times;
    let off = times.len() - 4;
    assert!(times[off + 1] - times[off] >= Duration::from_millis(5));
    Ok(())
}

#[test]
fn a_malformed_polling_reply_requires_a_field_cycle() -> TestResult {
    let mut malformed = polling_reply();
    malformed[1] = 3;
    let (mut reader, journal) = initialized(steps([
        felica_212_configuration(),
        vec![polling(0, &malformed), command(0x06, &[0], &[0])],
        felica_212_configuration(),
        vec![polling(0, &polling_reply())],
    ]))?;
    assert!(matches!(
        reader.poll_felica(BitRate::Kbps212, wildcard()?, card_wait()?),
        Err(Error::FelicaResponse(PacketError::ResponseCode {
            expected: 1,
            actual: 3
        }))
    ));
    assert!(
        reader
            .poll_felica(BitRate::Kbps212, wildcard()?, card_wait()?)?
            .is_some()
    );
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn only_exact_receive_timeout_is_polling_absence_at_both_rates() -> TestResult {
    for (rate, code) in [(BitRate::Kbps212, 1), (BitRate::Kbps424, 2)] {
        let settings = || {
            vec![
                command(0x00, &[1, code, 0x0f, code], &[0]),
                command(0x02, &FELICA_PROTOCOL, &[0]),
            ]
        };
        for (body, reason) in [
            (vec![0, 0, 0, 0], "InCommRF success without received data"),
            (
                vec![0, 0, 0, 0, 0],
                "InCommRF success without received data",
            ),
            (
                vec![0, 0, 0, 0, 8],
                "InCommRF success without received data",
            ),
            (
                vec![0x80, 0, 0, 0, 0],
                "InCommRF receive timeout with trailing bytes",
            ),
            (
                [&[0x80, 0, 0, 0, 8][..], &polling_reply()].concat(),
                "InCommRF receive timeout with trailing bytes",
            ),
            (vec![0x80, 0, 0], "InCommRF length"),
        ] {
            let mut malformed = polling(0, &[]);
            malformed.answer = Answer::Data(body);
            let (mut reader, journal) = initialized(steps([
                settings(),
                vec![malformed, command(0x06, &[0], &[0])],
                settings(),
                vec![polling(RECEIVE_TIMEOUT, &[]), polling(0, &polling_reply())],
            ]))?;
            assert!(
                matches!(reader.poll_felica(rate, wildcard()?, card_wait()?), Err(Error::Response(actual)) if actual == reason)
            );
            // A separately requested new selection cycles the field. Only
            // the complete exact timeout permits a further same-field poll.
            assert!(
                reader
                    .poll_felica(rate, wildcard()?, card_wait()?)?
                    .is_none()
            );
            assert!(
                reader
                    .poll_felica(rate, wildcard()?, card_wait()?)?
                    .is_some()
            );
            assert_eq!(journal.borrow().remaining, 0);
        }
    }
    Ok(())
}

#[test]
fn a_rate_change_resends_the_settings() -> TestResult {
    let (mut reader, journal) = initialized(steps([
        felica_212_configuration(),
        vec![
            polling(RECEIVE_TIMEOUT, &[]),
            command(0x00, &[0x01, 0x02, 0x0f, 0x02], &[0]),
            command(0x02, &FELICA_PROTOCOL, &[0]),
            polling(RECEIVE_TIMEOUT, &[]),
        ],
    ]))?;
    assert!(
        reader
            .poll_felica(BitRate::Kbps212, wildcard()?, card_wait()?)?
            .is_none()
    );
    assert!(
        reader
            .poll_felica(BitRate::Kbps424, wildcard()?, card_wait()?)?
            .is_none()
    );
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn a_rejected_setting_leaves_the_field_to_be_cycled() -> TestResult {
    let (mut reader, journal) = initialized(steps([
        vec![command(0x00, &FELICA_212, &[1]), command(0x06, &[0], &[0])],
        felica_212_configuration(),
        vec![polling(RECEIVE_TIMEOUT, &[])],
    ]))?;
    assert!(matches!(
        reader.poll_felica(BitRate::Kbps212, wildcard()?, card_wait()?),
        Err(Error::CommandStatus {
            command: 0x00,
            status: 1
        })
    ));
    assert!(
        reader
            .poll_felica(BitRate::Kbps212, wildcard()?, card_wait()?)?
            .is_none()
    );
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn malformed_ordinary_setting_requires_explicit_recovery_and_initialization() -> TestResult {
    // A well-framed but malformed setting response does not establish the
    // state of the reader. A known single-byte rejection remains a different
    // case, covered by a_rejected_setting_leaves_the_field_to_be_cycled.
    let types = [0, 0, 0, 0, 0, 0, 0, 3];
    for (rate, code) in [(BitRate::Kbps212, 1), (BitRate::Kbps424, 2)] {
        let settings = || {
            vec![
                command(0x00, &[1, code, 0x0f, code], &[0]),
                command(0x02, &FELICA_PROTOCOL, &[0]),
            ]
        };
        for setting in 0..2 {
            for malformed in [&[][..], &[0, 0][..]] {
                for explicit_recovery in [false, true] {
                    let mut extra = settings();
                    extra.truncate(setting + 1);
                    extra[setting].answer = Answer::Data(malformed.to_vec());
                    if explicit_recovery {
                        extra.extend([
                            command(0x28, &[], &types),
                            command(0x2a, &[1], &[0]),
                            command(0x06, &[0], &[0]),
                        ]);
                        extra.extend(initialization());
                    } else {
                        // Decoy path: an implicit field cycle and re-poll
                        // would appear successful on the old implementation.
                        extra.push(command(0x06, &[0], &[0]));
                    }
                    extra.extend(settings());
                    extra.push(polling(0, &polling_reply()));
                    extra.push(in_comm_rf(WAIT_UNITS, &read_request(), 0, &read_reply()));
                    extra.push(command(0x06, &[0], &[0]));
                    let (mut reader, journal) = initialized(extra)?;
                    let original = reader
                        .poll_felica(rate, wildcard()?, card_wait()?)
                        .err()
                        .ok_or("malformed setting accepted")?;
                    assert!(matches!(original, Error::Response("status length")));
                    let count = journal.borrow().commands.len();
                    if !explicit_recovery {
                        assert!(
                            matches!(
                                reader.poll_felica(rate, wildcard()?, card_wait()?),
                                Err(Error::NotInitialized)
                            ),
                            "malformed setting {setting} at {rate:?} allowed a subsequent selection"
                        );
                        assert_eq!(journal.borrow().commands.len(), count);
                        assert!(journal.borrow().remaining > 0);
                    } else {
                        assert!(matches!(reader.rf_off(), Err(Error::NotInitialized)));
                        assert_eq!(journal.borrow().commands.len(), count);
                        reader.recover_rf_off()?;
                        let count = journal.borrow().commands.len();
                        assert!(matches!(
                            reader.poll_felica(rate, wildcard()?, card_wait()?),
                            Err(Error::NotInitialized)
                        ));
                        assert_eq!(journal.borrow().commands.len(), count);
                        reader.initialize()?;
                        {
                            let mut card = reader
                                .poll_felica(rate, wildcard()?, card_wait()?)?
                                .ok_or("fresh selection absent")?;
                            assert_eq!(card.exchange_packet(&read_request())?, read_reply());
                        }
                        reader.rf_off()?;
                        assert!(matches!(original, Error::Response("status length")));
                        assert_eq!(journal.borrow().remaining, 0);
                    }
                }
            }
        }
    }
    Ok(())
}

#[test]
fn a_silent_reader_requires_initialization_after_the_rf_wait_and_margin() -> TestResult {
    let (mut reader, journal) = initialized(steps([
        felica_212_configuration(),
        vec![Step {
            command: 0x04,
            args: [&WAIT_UNITS.to_le_bytes()[..], &WILDCARD_POLLING].concat(),
            answer: Answer::Silence,
        }],
        initialization(),
    ]))?;
    let Err(Error::Transaction(error)) =
        reader.poll_felica(BitRate::Kbps212, wildcard()?, card_wait()?)
    else {
        return Err("a silent reader was accepted".into());
    };
    assert_eq!(error.progress, Progress::Acknowledged);
    assert!(matches!(error.failure, Failure::<io::Error>::Deadline));
    assert!(matches!(
        reader.poll_felica(BitRate::Kbps212, wildcard()?, card_wait()?),
        Err(Error::NotInitialized)
    ));
    let cancels = journal.borrow().cancels;
    reader.initialize()?;
    let journal = journal.borrow();
    assert_eq!(journal.cancels, cancels + 1);
    assert_eq!(journal.remaining, 0);
    let times = &journal.command_times;
    let polled = times.len() - 7;
    assert_eq!(
        times[polled + 1] - times[polled],
        Duration::from_millis(1100 + 10)
    );
    Ok(())
}

#[test]
fn a_reader_error_requires_initialization() -> TestResult {
    let (mut reader, journal) = initialized(steps([
        felica_212_configuration(),
        vec![Step {
            command: 0x04,
            args: [&WAIT_UNITS.to_le_bytes()[..], &WILDCARD_POLLING].concat(),
            answer: Answer::ReaderError,
        }],
    ]))?;
    let Err(Error::Transaction(error)) =
        reader.poll_felica(BitRate::Kbps212, wildcard()?, card_wait()?)
    else {
        return Err("reader error frame accepted".into());
    };
    assert_eq!(error.progress, Progress::Acknowledged);
    assert!(matches!(error.failure, Failure::<io::Error>::ReaderError));
    assert!(error.source().is_none());
    assert!(matches!(
        reader.poll_felica(BitRate::Kbps212, wildcard()?, card_wait()?),
        Err(Error::NotInitialized)
    ));
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn the_link_rejects_commands_without_an_ordinary_response() -> TestResult {
    let (transport, journal) = Script::new(Vec::new());
    let mut link = Link::new(transport);
    for command in [0x12, 0xff] {
        let Err(error) = link.command(command, &[], Duration::from_secs(1)) else {
            return Err(format!("command {command:02X} was sent").into());
        };
        assert_eq!(error.progress, Progress::NotSent);
        assert!(matches!(error.failure, Failure::UnsupportedCommand(c) if c == command));
    }
    assert!(journal.borrow().commands.is_empty());
    Ok(())
}

#[test]
fn rejects_malformed_packets_before_sending() -> TestResult {
    let (mut reader, journal) = initialized(steps([
        felica_212_configuration(),
        vec![polling(0, &polling_reply())],
    ]))?;
    let mut card = reader
        .poll_felica(BitRate::Kbps212, wildcard()?, card_wait()?)?
        .ok_or("card absent")?;
    assert!(matches!(
        card.exchange_packet(&[3, 0]),
        Err(Error::FelicaRequest(PacketError::Length { .. }))
    ));
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn dep_initial_setup_failure_revokes_reader_before_ordinary_operations() -> TestResult {
    let types = [0, 0, 0, 0, 0, 0, 0, 3];
    for (rate, code, psl) in [
        (BitRate::Kbps212, 1, false),
        (BitRate::Kbps424, 2, false),
        (BitRate::Kbps212, 1, true),
    ] {
        for setting in [0x00, 0x02] {
            for fault in 0..5 {
                let mut script = initialization_with(&types, 1, [6, 0], 0x0111);
                let rf = [1, code, 0x0f, code];
                let args: &[u8] = if setting == 0x00 {
                    &rf
                } else {
                    &FELICA_PROTOCOL
                };
                if setting == 0x02 {
                    script.push(command(0x00, &rf, &[0]));
                }
                let mut rejected = command(setting, args, &[1]);
                rejected.answer = match fault {
                    0 => Answer::Data(vec![1]),
                    1 => Answer::Data(vec![0, 0]),
                    2 => Answer::LostAck,
                    3 => Answer::ReadError(io::ErrorKind::NotConnected),
                    _ => Answer::Late(Duration::from_secs(10), vec![0]),
                };
                script.push(rejected);
                let (transport, journal) = Script::new(script);
                let mut reader = Reader::new(transport);
                reader.initialize()?;
                let error = if psl {
                    reader.activate_passive_dep_nfc_a106(
                        DEP_SUFFIX,
                        card_wait()?,
                        card_wait()?,
                        card_wait()?,
                    )
                } else {
                    reader.activate_passive_dep(rate, DEP_SUFFIX, card_wait()?, card_wait()?)
                }
                .err()
                .ok_or("setup unexpectedly accepted")?;
                match fault {
                    0 => assert!(
                        matches!(&error, DepError::Reader(Error::CommandStatus { command, status: 1 }) if *command == setting)
                    ),
                    1 => assert!(matches!(
                        &error,
                        DepError::Reader(Error::Response("status length"))
                    )),
                    2 => assert!(
                        matches!(&error, DepError::Reader(Error::Transaction(e)) if e.progress == Progress::Sent && matches!(e.failure, Failure::Deadline))
                    ),
                    3 => assert!(
                        matches!(&error, DepError::Reader(Error::Transaction(e)) if e.progress == Progress::Acknowledged && matches!(e.failure, Failure::Io(_)))
                    ),
                    _ => assert!(
                        matches!(&error, DepError::Reader(Error::Transaction(e)) if e.progress == Progress::Acknowledged && matches!(e.failure, Failure::Deadline))
                    ),
                }
                let count = journal.borrow().commands.len();
                assert!(
                    matches!(reader.rf_off(), Err(Error::NotInitialized)),
                    "profile {rate:?}/PSL={psl} setting={setting:02x} fault={fault}: ordinary stop must refuse locally"
                );
                assert!(matches!(
                    reader.poll_felica(rate, wildcard()?, card_wait()?),
                    Err(Error::NotInitialized)
                ));
                assert!(matches!(
                    reader.activate_passive_dep(rate, DEP_SUFFIX, card_wait()?, card_wait()?),
                    Err(DepError::Reader(Error::NotInitialized))
                ));
                assert_eq!(journal.borrow().commands.len(), count);
                assert_eq!(journal.borrow().remaining, 0);
            }
        }
    }
    Ok(())
}

#[test]
fn dep_initial_setup_and_recovery_failure_require_a_new_initialized_session() -> TestResult {
    let types = [0, 0, 0, 0, 0, 0, 0, 3];
    let init = || initialization_with(&types, 1, [6, 0], 0x0111);
    let units = dep_wait_units()?;
    for (rate, code) in [(BitRate::Kbps212, 1), (BitRate::Kbps424, 2)] {
        let rf = [1, code, 0x0f, code];
        let mut script = init();
        script.extend([
            command(0x00, &rf, &[0]),
            command(0x02, &FELICA_PROTOCOL, &[1]),
        ]);
        // The first explicit recovery fails before cancellation; the second
        // has its own correlated stop response but cannot publish readiness.
        script.extend([
            command(0x28, &[], &types),
            command(0x2a, &[1], &[0]),
            command(0x06, &[0], &[0]),
        ]);
        script.extend(init());
        script.extend([
            command(0x00, &rf, &[0]),
            command(0x02, &FELICA_PROTOCOL, &[0]),
            in_comm_rf(WAIT_UNITS, &WILDCARD_POLLING, 0, &dep_poll_reply()),
            in_comm_rf(WAIT_UNITS, &dep_atr_request(), 0, &dep_atr_reply()),
            in_comm_rf(
                units,
                &[8, 0xd4, 6, 0, b'N', b'e', b'x', b't'],
                0,
                &[8, 0xd5, 7, 0, b'B', b'a', b'c', b'k'],
            ),
            in_comm_rf(
                units,
                &[8, 0xd4, 6, 1, b'D', b'o', b'n', b'e'],
                0,
                &[8, 0xd5, 7, 1, b'G', b'o', b'o', b'd'],
            ),
            in_comm_rf(units, &[3, 0xd4, 0x0a], 0, &[3, 0xd5, 0x0b]),
        ]);
        script.extend(init());
        let (mut transport, journal) = Script::new(script);
        transport.recovery_results([Ok(()), Ok(()), Err(io::ErrorKind::NotConnected)]);
        let mut reader = Reader::new(transport);
        reader.initialize()?;
        let original = reader
            .activate_passive_dep(rate, DEP_SUFFIX, card_wait()?, card_wait()?)
            .err()
            .ok_or("setup must fail")?;
        assert!(matches!(
            &original,
            DepError::Reader(Error::CommandStatus {
                command: 0x02,
                status: 1
            })
        ));
        let count = journal.borrow().commands.len();
        assert!(matches!(reader.rf_off(), Err(Error::NotInitialized)));
        let recovery = reader.recover_rf_off().err().ok_or("recovery must fail")?;
        assert!(
            matches!(recovery, Error::Transaction(e) if e.progress == Progress::NotSent && matches!(e.failure, Failure::Io(_)))
        );
        assert_eq!(journal.borrow().commands.len(), count);
        assert!(matches!(
            reader.activate_passive_dep(rate, DEP_SUFFIX, card_wait()?, card_wait()?),
            Err(DepError::Reader(Error::NotInitialized))
        ));
        reader.recover_rf_off()?;
        let count = journal.borrow().commands.len();
        assert!(matches!(
            reader.activate_passive_dep(rate, DEP_SUFFIX, card_wait()?, card_wait()?),
            Err(DepError::Reader(Error::NotInitialized))
        ));
        assert_eq!(journal.borrow().commands.len(), count);
        reader.initialize()?;
        let mut fresh =
            reader.activate_passive_dep(rate, DEP_SUFFIX, card_wait()?, card_wait()?)?;
        assert_eq!(fresh.exchange(b"Next")?, b"Back");
        assert_eq!(fresh.exchange(b"Done")?, b"Good");
        fresh.release()?;
        fresh.finish()?;
        assert!(matches!(
            &original,
            DepError::Reader(Error::CommandStatus {
                command: 0x02,
                status: 1
            })
        ));
        let j = journal.borrow();
        assert_eq!(j.remaining, 0);
        assert_eq!(
            j.commands
                .iter()
                .filter(
                    |(cc, args)| *cc == 0x04 && args.get(2..) == Some(WILDCARD_POLLING.as_slice())
                )
                .count(),
            1
        );
    }
    Ok(())
}

#[test]
fn passive_dep_nfc_a106_uses_psl_then_switches_rf_without_a_field_cycle() -> TestResult {
    let wait_units = dep_wait_units()?;
    let request_hello = [0xf0, 9, 0xd4, 6, 0, b'H', b'e', b'l', b'l', b'o'];
    let response_world = [0xf0, 9, 0xd5, 7, 0, b'W', b'o', b'r', b'l', b'd'];
    let request_ping = [0xf0, 8, 0xd4, 6, 1, b'P', b'i', b'n', b'g'];
    let response_pong = [0xf0, 8, 0xd5, 7, 1, b'P', b'o', b'n', b'g'];
    let mut script = dep_106_prefix(in_comm_rf(
        WAIT_UNITS,
        &PSL_REQUEST_NFC_A_106,
        0,
        &PSL_RESPONSE_NFC_A_106,
    ));
    script.extend([
        command(0x00, &TYPE_A_106, &[0]),
        command(0x02, &TYPE_A_PROTOCOL, &[0]),
        in_comm_rf(wait_units, &request_hello, 0, &response_world),
        in_comm_rf(wait_units, &request_ping, 0, &response_pong),
        in_comm_rf(
            wait_units,
            &[0xf0, 3, 0xd4, 0x0a],
            0,
            &[0xf0, 3, 0xd5, 0x0b],
        ),
    ]);
    let types = [0, 0, 0, 0, 0, 0, 0, 3];
    script.extend(initialization_with(&types, 1, [6, 0], 0x0111));

    let (transport, journal) = Script::new(script);
    let mut reader = Reader::new(transport);
    reader.initialize()?;
    let mut link = reader.activate_passive_dep_nfc_a106(
        DEP_SUFFIX,
        card_wait()?,
        card_wait()?,
        card_wait()?,
    )?;
    assert_eq!(link.peer_identity(), dep_identity());
    assert_eq!(link.exchange(b"Hello")?, b"World");
    assert_eq!(link.exchange(b"Ping")?, b"Pong");
    link.release()?;
    link.finish()?;

    let journal = journal.borrow();
    assert_eq!(journal.remaining, 0);
    let psl_index = journal
        .commands
        .iter()
        .position(|(command, args)| {
            *command == 0x04 && args.get(2..) == Some(PSL_REQUEST_NFC_A_106.as_slice())
        })
        .ok_or("PSL_REQ was not sent")?;
    assert_eq!(journal.commands[psl_index + 1], (0x00, TYPE_A_106.to_vec()));
    assert_eq!(
        journal.commands[psl_index + 2],
        (0x02, TYPE_A_PROTOCOL.to_vec())
    );
    assert_eq!(journal.commands[psl_index + 3].0, 0x04);
    assert_eq!(journal.commands[psl_index + 3].1[2..], request_hello);
    assert_eq!(journal.commands[psl_index + 4].1[2..], request_ping);
    assert_eq!(
        journal.commands[psl_index + 5].1[2..],
        [0xf0, 3, 0xd4, 0x0a]
    );
    assert!(
        !journal.commands[psl_index + 1..psl_index + 3]
            .iter()
            .any(|(command, _)| *command == 0x06)
    );
    Ok(())
}

#[test]
fn passive_dep_nfc_a106_rejects_psl_timeout_and_mismatched_response_without_replay() -> TestResult {
    for (psl, expected) in [
        (
            in_comm_rf(WAIT_UNITS, &PSL_REQUEST_NFC_A_106, RECEIVE_TIMEOUT, &[]),
            0,
        ),
        (
            in_comm_rf(WAIT_UNITS, &PSL_REQUEST_NFC_A_106, 0, &[0xd5, 0x05, 0x00]),
            1,
        ),
        (
            in_comm_rf(
                WAIT_UNITS,
                &PSL_REQUEST_NFC_A_106,
                0,
                &[0x04, 0xd5, 0x05, 0x01],
            ),
            1,
        ),
        (
            in_comm_rf(
                WAIT_UNITS,
                &PSL_REQUEST_NFC_A_106,
                0,
                &[0x05, 0xd5, 0x05, 0x00, 0],
            ),
            1,
        ),
    ] {
        let (transport, journal) = Script::new(dep_106_prefix(psl));
        let mut reader = Reader::new(transport);
        reader.initialize()?;
        let result = reader.activate_passive_dep_nfc_a106(
            DEP_SUFFIX,
            card_wait()?,
            card_wait()?,
            card_wait()?,
        );
        if expected == 0 {
            assert!(matches!(result, Err(DepError::Reader(Error::NoResponse))));
        } else {
            assert!(matches!(result, Err(DepError::UnexpectedFrame)));
        }
        let command_count = journal.borrow().commands.len();
        assert!(matches!(
            reader.poll_felica(BitRate::Kbps212, wildcard()?, card_wait()?),
            Err(Error::NotInitialized)
        ));
        assert_eq!(journal.borrow().commands.len(), command_count);
        assert_eq!(journal.borrow().remaining, 0);
    }
    Ok(())
}

#[test]
fn passive_dep_nfc_a106_settings_failure_keeps_the_reader_uninitialized() -> TestResult {
    let mut script = dep_106_prefix(in_comm_rf(
        WAIT_UNITS,
        &PSL_REQUEST_NFC_A_106,
        0,
        &PSL_RESPONSE_NFC_A_106,
    ));
    script.push(command(0x00, &TYPE_A_106, &[1]));
    let (transport, journal) = Script::new(script);
    let mut reader = Reader::new(transport);
    reader.initialize()?;
    assert!(matches!(
        reader.activate_passive_dep_nfc_a106(DEP_SUFFIX, card_wait()?, card_wait()?, card_wait()?),
        Err(DepError::Reader(Error::CommandStatus {
            command: 0x00,
            status: 1
        }))
    ));
    let command_count = journal.borrow().commands.len();
    assert!(matches!(
        reader.poll_felica(BitRate::Kbps212, wildcard()?, card_wait()?),
        Err(Error::NotInitialized)
    ));
    assert_eq!(journal.borrow().commands.len(), command_count);
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn passive_dep_nfc_a106_exchange_failure_revokes_the_link_without_replay() -> TestResult {
    let mut script = dep_106_prefix(in_comm_rf(
        WAIT_UNITS,
        &PSL_REQUEST_NFC_A_106,
        0,
        &PSL_RESPONSE_NFC_A_106,
    ));
    script.extend([
        command(0x00, &TYPE_A_106, &[0]),
        command(0x02, &TYPE_A_PROTOCOL, &[0]),
        in_comm_rf(
            dep_wait_units()?,
            &[0xf0, 9, 0xd4, 6, 0, b'H', b'e', b'l', b'l', b'o'],
            RECEIVE_TIMEOUT,
            &[],
        ),
    ]);
    let types = [0, 0, 0, 0, 0, 0, 0, 3];
    script.extend(initialization_with(&types, 1, [6, 0], 0x0111));
    let (transport, journal) = Script::new(script);
    let mut reader = Reader::new(transport);
    reader.initialize()?;
    let mut link = reader.activate_passive_dep_nfc_a106(
        DEP_SUFFIX,
        card_wait()?,
        card_wait()?,
        card_wait()?,
    )?;
    assert!(matches!(
        link.exchange(b"Hello"),
        Err(DepError::Reader(Error::NoResponse))
    ));
    assert!(matches!(
        link.exchange(b"Hello"),
        Err(DepError::SessionUnavailable)
    ));
    link.finish()?;
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn passive_dep_nfc_a106_failed_release_requires_recovery_and_fresh_pni() -> TestResult {
    let types = [0, 0, 0, 0, 0, 0, 0, 3];
    let units = dep_wait_units()?;
    let prefix = || {
        dep_106_prefix(in_comm_rf(
            WAIT_UNITS,
            &PSL_REQUEST_NFC_A_106,
            0,
            &PSL_RESPONSE_NFC_A_106,
        ))
    };
    let settings = || {
        [
            command(0x00, &TYPE_A_106, &[0]),
            command(0x02, &TYPE_A_PROTOCOL, &[0]),
        ]
    };
    let release_request = [0xf0, 3, 0xd4, 0x0a];
    let release_response = [0xf0, 3, 0xd5, 0x0b];
    for fault in 0..3 {
        let mut script = prefix();
        script.extend(settings());
        script.extend([
            in_comm_rf(
                units,
                &[0xf0, 9, 0xd4, 6, 0, b'H', b'e', b'l', b'l', b'o'],
                0,
                &[0xf0, 9, 0xd5, 7, 0, b'W', b'o', b'r', b'l', b'd'],
            ),
            in_comm_rf(
                units,
                &[0xf0, 8, 0xd4, 6, 1, b'P', b'i', b'n', b'g'],
                0,
                &[0xf0, 8, 0xd5, 7, 1, b'P', b'o', b'n', b'g'],
            ),
        ]);
        let mut failed_release = in_comm_rf(units, &release_request, 0, &[0xf0, 3, 0xd5, 0x09]);
        match fault {
            0 => failed_release.answer = Answer::LostAck,
            1 => failed_release.answer = Answer::Silence,
            _ => {}
        }
        script.push(failed_release);
        let mut failed_finish = initialization_with(&types, 1, [6, 0], 0x0111);
        let last = failed_finish
            .last_mut()
            .ok_or("initialization stop missing")?;
        assert_eq!(last.command, 0x06);
        last.answer = Answer::Data(vec![1]);
        script.extend(failed_finish);
        // Separate bounded stop-only recovery. It must not restore readiness.
        script.extend([
            command(0x28, &[], &types),
            command(0x2a, &[1], &[0]),
            command(0x06, &[0], &[0]),
        ]);
        script.extend(prefix());
        script.extend(settings());
        // Different synthetic data and PNI zero, on the same Reader/transport.
        script.extend([
            in_comm_rf(
                units,
                &[0xf0, 8, 0xd4, 6, 0, b'N', b'e', b'x', b't'],
                0,
                &[0xf0, 8, 0xd5, 7, 0, b'B', b'a', b'c', b'k'],
            ),
            in_comm_rf(
                units,
                &[0xf0, 8, 0xd4, 6, 1, b'D', b'o', b'n', b'e'],
                0,
                &[0xf0, 8, 0xd5, 7, 1, b'G', b'o', b'o', b'd'],
            ),
            in_comm_rf(units, &release_request, 0, &release_response),
        ]);
        script.extend(initialization_with(&types, 1, [6, 0], 0x0111));
        let (transport, journal) = Script::new(script);
        let mut reader = Reader::new(transport);
        reader.initialize()?;
        let mut old = reader.activate_passive_dep_nfc_a106(
            DEP_SUFFIX,
            card_wait()?,
            card_wait()?,
            card_wait()?,
        )?;
        assert_eq!(old.exchange(b"Hello")?, b"World");
        assert_eq!(old.exchange(b"Ping")?, b"Pong");
        let original = old.release().err().ok_or("Release must fail")?;
        match fault {
            0 => assert!(
                matches!(&original, DepError::Reader(Error::Transaction(e)) if e.progress == Progress::Sent && matches!(e.failure, Failure::Deadline))
            ),
            1 => assert!(
                matches!(&original, DepError::Reader(Error::Transaction(e)) if e.progress == Progress::Acknowledged && matches!(e.failure, Failure::Deadline))
            ),
            _ => assert!(matches!(&original, DepError::UnexpectedFrame)),
        }
        let count = journal.borrow().commands.len();
        assert!(matches!(old.release(), Err(DepError::SessionUnavailable)));
        assert!(matches!(
            old.exchange(b"Never"),
            Err(DepError::SessionUnavailable)
        ));
        assert_eq!(journal.borrow().commands.len(), count);
        let cleanup = old.finish().err().ok_or("finish must fail")?;
        assert!(matches!(
            cleanup,
            Error::CommandStatus {
                command: 0x06,
                status: 1
            }
        ));
        let count = journal.borrow().commands.len();
        assert!(matches!(
            reader.activate_passive_dep_nfc_a106(
                DEP_SUFFIX,
                card_wait()?,
                card_wait()?,
                card_wait()?
            ),
            Err(DepError::Reader(Error::NotInitialized))
        ));
        assert_eq!(journal.borrow().commands.len(), count);
        reader.recover_rf_off()?;
        let count = journal.borrow().commands.len();
        assert!(matches!(
            reader.activate_passive_dep_nfc_a106(
                DEP_SUFFIX,
                card_wait()?,
                card_wait()?,
                card_wait()?
            ),
            Err(DepError::Reader(Error::NotInitialized))
        ));
        assert_eq!(journal.borrow().commands.len(), count);
        reader.initialize()?;
        let mut fresh = reader.activate_passive_dep_nfc_a106(
            DEP_SUFFIX,
            card_wait()?,
            card_wait()?,
            card_wait()?,
        )?;
        assert_eq!(fresh.exchange(b"Next")?, b"Back");
        assert_eq!(fresh.exchange(b"Done")?, b"Good");
        fresh.release()?;
        fresh.finish()?;
        let j = journal.borrow();
        assert_eq!(j.remaining, 0);
        assert_eq!(
            j.commands
                .iter()
                .filter(
                    |(cc, args)| *cc == 0x04 && args.get(2..) == Some(release_request.as_slice())
                )
                .count(),
            2
        );
        assert_eq!(
            j.commands
                .iter()
                .filter(|(cc, args)| *cc == 0x04
                    && args.get(2..) == Some(PSL_REQUEST_NFC_A_106.as_slice()))
                .count(),
            2
        );
    }
    Ok(())
}

#[test]
fn passive_dep_nfc_a106_rejects_unqualified_firmware_before_rf_setup() -> TestResult {
    let types = [0, 0, 0, 0, 0, 0, 0, 3];
    for (firmware, option_60) in [(0x0112, [6, 0]), (0x0111, [5, 0])] {
        let (transport, journal) = Script::new(initialization_with(&types, 1, option_60, firmware));
        let mut reader = Reader::new(transport);
        reader.initialize()?;
        let initialized_commands = journal.borrow().commands.len();

        assert!(matches!(
            reader.activate_passive_dep_nfc_a106(
                DEP_SUFFIX,
                card_wait()?,
                card_wait()?,
                card_wait()?
            ),
            Err(DepError::UnsupportedFirmware)
        ));
        assert_eq!(journal.borrow().commands.len(), initialized_commands);
        assert_eq!(journal.borrow().remaining, 0);
    }
    Ok(())
}
