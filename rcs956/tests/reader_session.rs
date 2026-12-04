//! Reader-level wire scenarios with independent response construction.
//!
//! These model command/response contracts, not physical device operation.

use felica_packet::{CandidateError, Idm, PollRequest, Selection as _};
use iso14443::nfca::Selection as _;
use rcs956::{
    felica::BitRate,
    mifare,
    nfcb::{PollOptions, RfProfile},
    reader::{
        ApduCause, ApduError, ConfigurationError, DepActivation, DepError, DepMode, DepRate,
        DepRates, DepTransferCause, Error as ReaderError, FelicaListen, FelicaRole,
        MAX_DEP_MESSAGE_BYTES, Reader, RfOffVerificationError, RfTimeout, TargetExchangeError,
        TypeBSelection,
    },
    transport::{Failure, Progress, TransactionError},
};
use reader_script::rcs956::{
    Answer, Request, Script, Step, ab_config_image, ab_mode, bank_addresses, command, config_image,
    idle_receiver, initialization, mode_configuration, poll_request, poll_response, timeout,
    type_a_response, type_b_response,
};
use std::{error::Error, time::Duration};

#[test]
fn multiple_felica_candidates_exchange_at_the_selected_idm() -> Result<(), Box<dyn Error>> {
    let first = [1, 2, 3, 4, 5, 6, 7, 8];
    let second = [2, 3, 4, 5, 6, 7, 8, 9];
    let response = [
        &[2, 1, 18, 1][..],
        &first,
        &[0x11; 8],
        &[2, 20, 1],
        &second,
        &[0x22; 8],
        &[0x88, 0xb4],
    ]
    .concat();
    let mut steps = initialization(&config_image());
    steps.extend(mode_configuration());
    steps.extend([
        idle_receiver(),
        command(0x4a, &[2, 1, 0, 0xff, 0xff, 1, 3], &response),
        command(
            0xa0,
            &[0xc8, 0, 10, 4, 2, 3, 4, 5, 6, 7, 8, 9],
            &[0, 11, 5, 2, 3, 4, 5, 6, 7, 8, 9, 0],
        ),
    ]);
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    reader.initialize()?;
    let request = PollRequest::new(0xffff, 1, 3)?;
    let poll = reader
        .poll_felica_candidates(BitRate::Kbps212, request, timeout()?)?
        .ok_or("no candidates")?;
    let [left, right] = poll.candidates() else {
        return Err("expected exactly two candidates".into());
    };
    assert_eq!(
        (left.target, left.response.idm, left.response.request_data),
        (1, Idm::new(first), None)
    );
    assert_eq!(
        (
            right.target,
            right.response.idm,
            right.response.request_data
        ),
        (2, Idm::new(second), Some([0x88, 0xb4]))
    );
    let mut card = poll.select(1)?;
    assert_eq!(card.poll_request(), request);
    assert_eq!(card.poll_response().idm, Idm::new(second));
    assert_eq!(
        card.exchange_packet(&[10, 4, 2, 3, 4, 5, 6, 7, 8, 9])?,
        [11, 5, 2, 3, 4, 5, 6, 7, 8, 9, 0]
    );
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn malformed_or_ambiguous_felica_candidates_cannot_be_selected() -> Result<(), Box<dyn Error>> {
    let packet = [18, 1, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0];
    let duplicate_idm = [&[2, 1][..], &packet, &[2], &packet].concat();
    let duplicate_number = [&[2, 1][..], &packet, &[1], &packet].concat();
    let truncated = [&[2, 1][..], &packet, &[2, 20, 1]].concat();
    let trailing = [&[1, 1][..], &packet, &[0]].concat();
    for (response, malformed) in [
        (duplicate_number, true),
        (truncated, true),
        (trailing, true),
        (duplicate_idm, false),
    ] {
        let mut steps = initialization(&config_image());
        steps.extend(mode_configuration());
        steps.extend([
            idle_receiver(),
            command(0x4a, &[2, 1, 0, 0xff, 0xff, 1, 3], &response),
        ]);
        let (script, journal) = Script::new(steps);
        let mut reader = Reader::new(script);
        reader.initialize()?;
        let outcome = reader.poll_felica_candidates(
            BitRate::Kbps212,
            PollRequest::new(0xffff, 1, 3)?,
            timeout()?,
        );
        if malformed {
            assert!(matches!(outcome, Err(ReaderError::Response(_))));
        } else {
            assert!(matches!(
                outcome?.ok_or("duplicate responses absent")?.select(1),
                Err(ReaderError::PollingCandidate(CandidateError::DuplicateIdm(
                    _
                )))
            ));
        }
        assert_eq!(journal.borrow().remaining, 0);
    }
    Ok(())
}

#[test]
fn initialization_commits_reset_and_loads_four_distinct_banks() -> Result<(), Box<dyn Error>> {
    let expected = config_image();
    let (script, journal) = Script::new(initialization(&expected));
    let mut reader = Reader::new(script);
    let info = reader.initialize()?;
    assert_eq!(info.firmware, [0x32, 1, 6, 7]);
    assert_eq!(info.flags, 0x1c);
    assert_eq!(info.configuration.model().word(), 0x0131);
    assert_eq!(info.configuration.bytes(), &expected);
    assert_eq!(journal.borrow().recoveries, 2);
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn recover_rf_off_after_partial_initialization_requires_reset_and_never_replays()
-> Result<(), Box<dyn Error>> {
    let mut steps = initialization(&config_image());
    steps.truncate(4);
    steps[3].answer = Answer::LostAfterAck;
    let mut recovery = initialization(&config_image());
    recovery.truncate(3);
    recovery.push(command(0x32, &[1, 0], &[]));
    steps.extend(recovery);
    steps.extend(initialization(&config_image()));
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    assert!(reader.initialize().is_err());
    assert!(matches!(reader.rf_off(), Err(ReaderError::NotInitialized)));
    reader.recover_rf_off()?;
    assert!(matches!(
        reader.poll_felica(BitRate::Kbps212, poll_request()?, timeout()?),
        Err(ReaderError::NotInitialized)
    ));
    assert_eq!(
        &journal.borrow().requests[4..8],
        &[
            Request::HostAck,
            Request::Command(0x18, vec![1]),
            Request::HostAck,
            Request::Command(0x32, vec![1, 0])
        ]
    );
    reader.initialize()?;
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn recover_rf_off_never_sends_stop_if_reset_fails() -> Result<(), Box<dyn Error>> {
    let mut steps = initialization(&config_image());
    steps.truncate(2);
    steps[1].answer = Answer::LostAfterAck;
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    assert!(reader.recover_rf_off().is_err());
    assert!(matches!(reader.rf_off(), Err(ReaderError::NotInitialized)));
    assert_eq!(journal.borrow().requests.len(), 2);
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn recover_rf_off_requires_empty_stop_response() -> Result<(), Box<dyn Error>> {
    let mut steps = initialization(&config_image());
    steps.truncate(3);
    steps.push(command(0x32, &[1, 0], &[1]));
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    assert!(matches!(
        reader.recover_rf_off(),
        Err(ReaderError::Response("RF off response length"))
    ));
    assert!(matches!(reader.rf_off(), Err(ReaderError::NotInitialized)));
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

fn checked_stop_steps(status: &[u8]) -> Vec<Step> {
    let mut steps = initialization(&config_image());
    steps.truncate(3);
    steps.push(command(0x32, &[1, 0], &[]));
    steps.push(command(0x04, &[], status));
    steps
}

#[test]
fn checked_stop_preserves_first_status_without_masking_or_retry() -> Result<(), Box<dyn Error>> {
    for status in [
        &[0; 5][..],
        &[0x29, 0, 0, 0, 0],
        &[0x31, 0, 0, 0, 0],
        &[0, 1, 0, 0, 0],
        &[0, 0, 0, 0, 4],
        &[0; 4],
        &[0; 6],
    ] {
        let (script, journal) = Script::new(checked_stop_steps(status));
        let mut reader = Reader::new(script);
        let result = reader.recover_rf_off_checked();
        if status == [0; 5] {
            result?;
        } else {
            assert!(
                matches!(result, Err(RfOffVerificationError::NotIdle(bytes)) if bytes == status)
            );
        }
        assert!(matches!(
            reader.poll_felica(BitRate::Kbps212, poll_request()?, timeout()?),
            Err(ReaderError::NotInitialized)
        ));
        assert_eq!(journal.borrow().requests.len(), 5);
        assert_eq!(journal.borrow().remaining, 0);
    }
    Ok(())
}

#[test]
fn checked_stop_distinguishes_stop_failure_from_status_failure() {
    for index in [1, 3, 4] {
        let mut steps = checked_stop_steps(&[0; 5]);
        steps.truncate(index + 1);
        steps[index].answer = Answer::LostAfterAck;
        let (script, journal) = Script::new(steps);
        let mut reader = Reader::new(script);
        let result = reader.recover_rf_off_checked();
        if index == 4 {
            assert!(matches!(
                result,
                Err(RfOffVerificationError::Status(ReaderError::Transaction(
                    TransactionError {
                        progress: Progress::Acknowledged,
                        ..
                    }
                )))
            ));
        } else {
            assert!(matches!(result, Err(RfOffVerificationError::Stop(_))));
        }
        assert!(matches!(reader.rf_off(), Err(ReaderError::NotInitialized)));
        assert_eq!(journal.borrow().requests.len(), index + 1);
        assert_eq!(journal.borrow().remaining, 0);
    }
}

#[test]
fn checked_stop_second_explicit_recovery_does_not_change_first_failure()
-> Result<(), Box<dyn Error>> {
    let mut steps = checked_stop_steps(&[0x29, 0, 0, 0, 0]);
    steps.extend(checked_stop_steps(&[0; 5]));
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    let first = reader.recover_rf_off_checked();
    assert!(
        matches!(&first, Err(RfOffVerificationError::NotIdle(bytes)) if bytes == &[0x29, 0, 0, 0, 0])
    );
    assert_eq!(journal.borrow().requests.len(), 5);
    reader.recover_rf_off_checked()?;
    assert!(first.is_err());
    assert_eq!(journal.borrow().requests.len(), 10);
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn selected_felica_failure_stop_reinitialize_and_fresh_packet_at_both_rates()
-> Result<(), Box<dyn Error>> {
    use std::io;
    for (rate, selector) in [(BitRate::Kbps212, 1), (BitRate::Kbps424, 2)] {
        for fault in 0..11 {
            let config = config_image();
            let mut steps = initialization(&config);
            let poll = || {
                let mut steps = mode_configuration();
                steps.extend([
                    idle_receiver(),
                    command(0x4a, &[1, selector, 0, 0x12, 0x34, 1, 0], &poll_response()),
                ]);
                steps
            };
            steps.extend(poll());
            steps.push(command(0xa0, &[0xc8, 0, 3, 0x04, 0x11], &[0, 3, 5, 0x22]));
            let mut failed = command(0xa0, &[0xc8, 0, 3, 0x04, 0x33], &[0, 3, 5, 0x44]);
            failed.answer = match fault {
                0 => Answer::LostAck,
                1 => Answer::SilenceAfterAck,
                2 => Answer::Late(Duration::from_secs(5), vec![0, 3, 5, 0x44]),
                3 => Answer::ReadError(io::ErrorKind::NotConnected),
                4 => Answer::Data(vec![1]),
                5 => Answer::Data(vec![0x31]),
                6 => Answer::Data(vec![0, 5, 5]),
                7 => Answer::Data(vec![0x40, 3, 5, 0x44]),
                8 => Answer::Data(vec![0x80, 3, 5, 0x44]),
                9 => Answer::Data(vec![1, 3, 5, 0x44]),
                _ => Answer::Data(vec![0x41]),
            };
            steps.push(failed);
            steps.extend(checked_stop_steps(&[0; 5]));
            steps.extend(initialization(&config));
            steps.extend(poll());
            steps.extend([
                command(0xa0, &[0xc8, 0, 3, 0x04, 0x55], &[0, 3, 5, 0x66]),
                command(0x32, &[1, 0], &[]),
            ]);
            let (mut script, journal) = Script::new(steps);
            script.recovery_results([Ok(()), Ok(()), Err(io::ErrorKind::NotConnected)]);
            let mut reader = Reader::new(script);
            reader.initialize()?;
            let original;
            {
                let mut card = reader
                    .poll_felica(rate, poll_request()?, timeout()?)?
                    .ok_or("first poll")?;
                assert_eq!(card.exchange_packet(&[3, 4, 0x11])?, [3, 5, 0x22]);
                original = card
                    .exchange_packet(&[3, 4, 0x33])
                    .err()
                    .ok_or("expected FeliCa exchange failure")?;
                match fault {
                    0 => assert!(
                        matches!(&original, ReaderError::Transaction(e) if e.progress == Progress::Sent && matches!(e.failure, Failure::Deadline))
                    ),
                    1 | 2 => assert!(
                        matches!(&original, ReaderError::Transaction(e) if e.progress == Progress::Acknowledged && matches!(e.failure, Failure::Deadline))
                    ),
                    3 => assert!(
                        matches!(&original, ReaderError::Transaction(e) if matches!(&e.failure, Failure::Io(error) if error.kind()==io::ErrorKind::NotConnected))
                    ),
                    4 => assert!(matches!(&original, ReaderError::RfStatus(1))),
                    5 => assert!(matches!(&original, ReaderError::RfStatus(0x31))),
                    6 => assert!(matches!(&original, ReaderError::FelicaResponse(_))),
                    7 => assert!(matches!(&original, ReaderError::RfStatus(0x40))),
                    8 => assert!(matches!(&original, ReaderError::RfStatus(0x80))),
                    9 => assert!(matches!(&original, ReaderError::RfStatus(1))),
                    _ => assert!(matches!(&original, ReaderError::RfStatus(0x41))),
                }
                let count = journal.borrow().requests.len();
                assert!(matches!(
                    card.exchange_packet(&[3, 4, 0x33]),
                    Err(ReaderError::NotInitialized)
                ));
                let mut link = card.into_link();
                assert!(matches!(
                    link.send_receive(&[3, 4, 0x33], timeout()?),
                    Err(ReaderError::NotInitialized)
                ));
                assert_eq!(journal.borrow().requests.len(), count);
            }
            let saved = format!("{original:?}");
            let count = journal.borrow().requests.len();
            let failed_stop = reader
                .recover_rf_off_checked()
                .err()
                .ok_or("expected stop failure")?;
            assert!(!failed_stop.stop_response_confirmed());
            assert!(failed_stop.first_status().is_none());
            assert_eq!(journal.borrow().requests.len(), count);
            assert!(matches!(
                reader.poll_felica(rate, poll_request()?, timeout()?),
                Err(ReaderError::NotInitialized)
            ));
            reader.recover_rf_off_checked()?;
            assert!(matches!(
                reader.poll_felica(rate, poll_request()?, timeout()?),
                Err(ReaderError::NotInitialized)
            ));
            reader.initialize()?;
            let mut fresh = reader
                .poll_felica(rate, poll_request()?, timeout()?)?
                .ok_or("new selection")?;
            assert_eq!(fresh.exchange_packet(&[3, 4, 0x55])?, [3, 5, 0x66]);
            reader.rf_off()?;
            assert_eq!(format!("{original:?}"), saved);
            assert_eq!(journal.borrow().remaining, 0);
        }
    }
    Ok(())
}

#[test]
fn partial_configuration_failure_keeps_reader_uninitialized() -> Result<(), Box<dyn Error>> {
    let config = config_image();
    let mut steps = initialization(&config);
    let bank = steps
        .iter()
        .position(|s| s.request == Request::Command(6, bank_addresses(1)))
        .ok_or("missing bank 1")?;
    steps.truncate(bank + 1);
    steps[bank].answer = Answer::LostAfterAck;
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    let result = reader.initialize();
    assert!(matches!(
        result,
        Err(ReaderError::Transaction(TransactionError {
            progress: Progress::Acknowledged,
            ..
        }))
    ));
    let sent = journal.borrow().requests.len();
    assert!(matches!(
        reader.poll_felica(BitRate::Kbps212, poll_request()?, timeout()?),
        Err(ReaderError::NotInitialized)
    ));
    assert!(matches!(reader.rf_off(), Err(ReaderError::NotInitialized)));
    assert_eq!(journal.borrow().requests.len(), sent);
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn short_configuration_bank_is_rejected_without_publishing_readiness() -> Result<(), Box<dyn Error>>
{
    let config = config_image();
    let mut steps = initialization(&config);
    let bank = steps
        .iter()
        .position(|s| s.request == Request::Command(6, bank_addresses(0)))
        .ok_or("missing bank 0")?;
    steps.truncate(bank + 1);
    steps[bank].answer = Answer::Data(config[..63].to_vec());
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    assert!(matches!(
        reader.initialize(),
        Err(ReaderError::Response("configuration bank length"))
    ));
    assert!(matches!(
        reader.poll_felica(BitRate::Kbps212, poll_request()?, timeout()?),
        Err(ReaderError::NotInitialized)
    ));
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn invalid_configuration_checksum_is_not_published() -> Result<(), Box<dyn Error>> {
    let mut config = config_image();
    config[0x40] ^= 1;
    let mut steps = initialization(&config);
    let bank = steps
        .iter()
        .position(|s| s.request == Request::Command(6, bank_addresses(3)))
        .ok_or("missing bank 3")?;
    steps.truncate(bank + 1);
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    assert!(matches!(
        reader.initialize(),
        Err(ReaderError::Configuration(ConfigurationError::Checksum {
            offset: 0x40
        }))
    ));
    assert!(matches!(
        reader.poll_felica(BitRate::Kbps212, poll_request()?, timeout()?),
        Err(ReaderError::NotInitialized)
    ));
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn rejected_rf_retry_setting_is_not_published() -> Result<(), Box<dyn Error>> {
    let mut steps = initialization(&config_image());
    let retry = steps
        .iter()
        .position(|s| s.request == Request::Command(0x32, vec![4, 0]))
        .ok_or("missing RF retry setting")?;
    steps.truncate(retry + 1);
    steps[retry].answer = Answer::Data(vec![0]);
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    assert!(matches!(
        reader.initialize(),
        Err(ReaderError::Response("RF retry response length"))
    ));
    assert!(matches!(
        reader.poll_felica(BitRate::Kbps212, poll_request()?, timeout()?),
        Err(ReaderError::NotInitialized)
    ));
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn malformed_rf_configuration_never_publishes_mode_or_sends_polling() -> Result<(), Box<dyn Error>>
{
    let config = config_image();
    for (rate, selector) in [(BitRate::Kbps212, 1), (BitRate::Kbps424, 2)] {
        let poll = || {
            let mut steps = mode_configuration();
            steps.extend([
                idle_receiver(),
                command(0x4a, &[1, selector, 0, 0x12, 0x34, 1, 0], &poll_response()),
                command(0xa0, &[0xc8, 0, 3, 4, 0x55], &[0, 3, 5, 0x66]),
                command(0x32, &[1, 0], &[]),
            ]);
            steps
        };
        for index in 1..=3 {
            for body in [&[0][..], &[0x31, 0][..]] {
                // The full suffix is a deliberate decoy: old code ignored the
                // malformed setting and could proceed to successful selection.
                // The recovery variant permits only explicit cleanup and a new
                // selection after the failed setting, never the old suffix.
                for recovery in [false, true] {
                    let mut steps = initialization(&config);
                    let expected_count = steps.len() + index + 1;
                    let mut setup = poll();
                    setup[index].answer = Answer::Data(body.to_vec());
                    if recovery {
                        setup.truncate(index + 1);
                    }
                    steps.extend(setup);
                    if recovery {
                        steps.extend(checked_stop_steps(&[0; 5]));
                        steps.extend(initialization(&config));
                        steps.extend(poll());
                    }
                    let (script, journal) = Script::new(steps);
                    let mut reader = Reader::new(script);
                    reader.initialize()?;
                    let original = match reader.poll_felica(rate, poll_request()?, timeout()?) {
                        Err(error) => error,
                        Ok(_) => panic!("malformed setting {index} {body:?} published selection"),
                    };
                    assert!(matches!(
                        &original,
                        ReaderError::Response("RF configuration response length")
                    ));
                    assert_eq!(journal.borrow().requests.len(), expected_count);
                    assert!(matches!(
                        reader.poll_felica(rate, poll_request()?, timeout()?),
                        Err(ReaderError::NotInitialized)
                    ));
                    assert!(matches!(reader.rf_off(), Err(ReaderError::NotInitialized)));
                    assert_eq!(journal.borrow().requests.len(), expected_count);
                    if recovery {
                        reader.recover_rf_off_checked()?;
                        let stopped_count = journal.borrow().requests.len();
                        assert!(matches!(
                            reader.poll_felica(rate, poll_request()?, timeout()?),
                            Err(ReaderError::NotInitialized)
                        ));
                        assert_eq!(journal.borrow().requests.len(), stopped_count);
                        reader.initialize()?;
                        let mut fresh = reader
                            .poll_felica(rate, poll_request()?, timeout()?)?
                            .ok_or("fresh selection")?;
                        assert_eq!(fresh.exchange_packet(&[3, 4, 0x55])?, [3, 5, 0x66]);
                        reader.rf_off()?;
                        assert_eq!(journal.borrow().remaining, 0);
                    } else {
                        assert!(journal.borrow().remaining > 0);
                    }
                    assert!(matches!(
                        original,
                        ReaderError::Response("RF configuration response length")
                    ));
                }
            }
        }
    }
    Ok(())
}

#[test]
fn malformed_rf_configuration_timing_never_grants_card_exchange() -> Result<(), Box<dyn Error>> {
    let config = ab_config_image();
    let poll = || {
        let mut steps = ab_mode(false);
        steps[0] = command(0x1c, &[0x80, 0xc7, 0], &[]);
        steps.extend([idle_receiver(), command(0x4a, &[1, 0], &type_a_response(7))]);
        steps
    };
    let wait = RfTimeout::new(Duration::from_secs(2))?;
    let selector = [2, 0x0b, 0x0b, 0x10];
    let timer = [0x80, 0x8f, 1];
    for body in [&[0][..], &[0x31, 0][..]] {
        for recovery in [false, true] {
            let mut steps = initialization(&config);
            steps.extend(poll());
            steps.push(command(0x32, &selector, body));
            let expected_count = steps.len();
            if recovery {
                steps.extend(checked_stop_steps(&[0; 5]));
                steps.extend(initialization(&config));
                steps.extend(poll());
                steps.extend([
                    command(0x32, &selector, &[]),
                    command(0x1c, &timer, &[]),
                    command(0x40, &[7, 0xb0], &[0, 0x90, 0]),
                    command(0x32, &[1, 0], &[]),
                ]);
            } else {
                steps.extend([
                    command(0x1c, &timer, &[]),
                    command(0x40, &[7, 0xa4], &[0, 0x90, 0]),
                ]);
            }
            let (script, journal) = Script::new(steps);
            let mut reader = Reader::new(script);
            reader.initialize()?;
            let original = {
                let mut card = reader
                    .poll_type_a(wait)?
                    .ok_or("first selection")?
                    .into_raw();
                let error = card
                    .exchange(&[0xa4])
                    .err()
                    .ok_or("malformed timing setting granted card exchange")?;
                assert!(matches!(
                    &error,
                    TargetExchangeError::Preparation(ReaderError::Response(
                        "RF configuration response length"
                    ))
                ));
                assert_eq!(journal.borrow().requests.len(), expected_count);
                assert!(matches!(
                    card.exchange(&[0xa4]),
                    Err(TargetExchangeError::SessionInvalid)
                ));
                assert_eq!(journal.borrow().requests.len(), expected_count);
                error
            };
            assert!(matches!(reader.rf_off(), Err(ReaderError::NotInitialized)));
            assert_eq!(journal.borrow().requests.len(), expected_count);
            if recovery {
                reader.recover_rf_off_checked()?;
                let stopped_count = journal.borrow().requests.len();
                assert!(matches!(
                    reader.poll_type_a(wait),
                    Err(ReaderError::NotInitialized)
                ));
                assert_eq!(journal.borrow().requests.len(), stopped_count);
                reader.initialize()?;
                let mut fresh = reader
                    .poll_type_a(wait)?
                    .ok_or("fresh selection")?
                    .into_raw();
                assert_eq!(fresh.exchange(&[0xb0])?.data, [0x90, 0]);
                reader.rf_off()?;
                assert_eq!(journal.borrow().remaining, 0);
            } else {
                assert_eq!(journal.borrow().remaining, 2);
            }
            assert!(matches!(
                original,
                TargetExchangeError::Preparation(ReaderError::Response(
                    "RF configuration response length"
                ))
            ));
        }
    }
    Ok(())
}

#[test]
fn mode_register_failure_does_not_publish_a_configured_reader() -> Result<(), Box<dyn Error>> {
    let mut steps = initialization(&config_image());
    let mut settings = mode_configuration();
    settings[4].answer = Answer::Data(vec![1]);
    steps.extend(settings);
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    reader.initialize()?;
    assert!(matches!(
        reader.poll_felica(BitRate::Kbps212, poll_request()?, timeout()?),
        Err(ReaderError::RegisterStatus(1))
    ));
    let sent = journal.borrow().requests.len();
    assert!(matches!(
        reader.poll_felica(BitRate::Kbps212, poll_request()?, timeout()?),
        Err(ReaderError::NotInitialized)
    ));
    assert_eq!(journal.borrow().requests.len(), sent);
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn failed_timer_change_revokes_preceding_mode() -> Result<(), Box<dyn Error>> {
    let mut steps = initialization(&config_image());
    steps.extend(mode_configuration());
    steps.push(idle_receiver());
    steps.push(command(0x4a, &[1, 1, 0, 0x12, 0x34, 1, 0], &[0]));
    steps.push(Step {
        request: Request::Command(0x1c, vec![0x80, 0xc7, 0]),
        answer: Answer::LostAfterAck,
    });
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    reader.initialize()?;
    assert!(
        reader
            .poll_felica(BitRate::Kbps212, poll_request()?, timeout()?)?
            .is_none()
    );
    assert!(matches!(
        reader.poll_felica(
            BitRate::Kbps212,
            poll_request()?,
            RfTimeout::new(Duration::from_millis(1500))?
        ),
        Err(ReaderError::Transaction(_))
    ));
    let sent = journal.borrow().requests.len();
    assert!(matches!(
        reader.poll_felica(BitRate::Kbps212, poll_request()?, timeout()?),
        Err(ReaderError::NotInitialized)
    ));
    assert_eq!(journal.borrow().requests.len(), sent);
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn type_a_apdu_wait_follows_the_ats_frame_wait_not_the_exchange_timeout()
-> Result<(), Box<dyn Error>> {
    let mut steps = initialization(&ab_config_image());
    steps.extend(ab_mode(false));
    steps.push(idle_receiver());
    steps.push(command(
        0x4a,
        &[1, 0],
        &[1, 7, 4, 0, 0x20, 4, 1, 2, 3, 4, 3, 0x20, 0x40],
    ));
    // The reader runs ISO-DEP: 4 FWT (FWI 4) + 2 FWT (FWI 14) = 9.92 s, so
    // the 1C timer rounds up to 10 s and no 32/02 selector is programmed.
    steps.push(command(0x1c, &[0x80, 0xe7, 3], &[]));
    steps.push(command(0x40, &[7, 0, 0xa4, 4, 0], &[0, 0x90, 0]));
    steps.push(command(0x40, &[7, 0, 0xb0, 0, 0], &[0, 0x6a, 0x82]));
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    reader.initialize()?;
    let mut card = reader
        .poll_type_a(timeout()?)?
        .ok_or("expected NFC-A card")?;
    card.set_exchange_timeout(RfTimeout::new(Duration::from_millis(3280))?);
    assert_eq!(card.exchange_apdu(&[0, 0xa4, 4, 0])?, [0x90, 0]);
    assert_eq!(card.exchange_apdu(&[0, 0xb0, 0, 0])?, [0x6a, 0x82]);
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn raw_type_a_recovers_pending_fragments_before_sending_another_command()
-> Result<(), Box<dyn Error>> {
    let mut steps = initialization(&ab_config_image());
    steps.extend(ab_mode(false));
    steps.push(idle_receiver());
    steps.push(command(
        0x4a,
        &[1, 0],
        &[1, 7, 4, 0, 0x20, 4, 1, 2, 3, 4, 3, 0x20, 0x40],
    ));
    steps.push(command(0x32, &[2, 0x0b, 0x0b, 0x0b], &[]));
    steps.push(command(0x40, &[7, 0, 0xa4, 4, 0], &[0x40, 0x90, 0]));
    steps.push(command(0x40, &[7], &[0xc0, 0x11]));
    steps.push(command(0x40, &[7], &[0, 0x22]));
    steps.push(command(0x40, &[7, 0x30, 0], &[0x0d]));
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    reader.initialize()?;
    let card = reader
        .poll_type_a(timeout()?)?
        .ok_or("expected NFC-A card")?;
    assert_eq!(card.observation().uid(), &[1, 2, 3, 4]);
    assert_eq!(card.target(), 7);
    let mut card = card.into_raw();
    let before = journal.borrow().requests.len();
    assert!(matches!(
        card.exchange(&vec![0; 263]),
        Err(TargetExchangeError::InputLength {
            maximum: 262,
            actual: 263
        })
    ));
    assert!(card.receive_continuation()?.is_none());
    assert_eq!(journal.borrow().requests.len(), before);
    let reply = card.exchange(&[0, 0xa4, 4, 0])?;
    assert_eq!(reply.status, 0x40);
    assert_eq!(reply.data, [0x90, 0]);
    let before = journal.borrow().requests.len();
    assert!(matches!(
        card.exchange(&[0x30, 0]),
        Err(TargetExchangeError::ResponsePending)
    ));
    assert_eq!(journal.borrow().requests.len(), before);
    let reply = card
        .receive_continuation()?
        .ok_or("expected second fragment")?;
    assert_eq!(reply.status, 0xc0);
    assert_eq!(reply.data, [0x11]);
    assert!(matches!(
        card.exchange(&[0x30, 0]),
        Err(TargetExchangeError::ResponsePending)
    ));
    let reply = card
        .receive_continuation()?
        .ok_or("expected final fragment")?;
    assert_eq!(reply.status, 0);
    assert_eq!(reply.data, [0x22]);
    assert!(card.receive_continuation()?.is_none());
    assert!(matches!(
        card.exchange(&[0x30, 0]),
        Err(TargetExchangeError::Exchange(ReaderError::RfStatus(0x0d)))
    ));
    let before = journal.borrow().requests.len();
    assert!(matches!(
        card.exchange(&[0x30, 0]),
        Err(TargetExchangeError::SessionInvalid)
    ));
    assert_eq!(journal.borrow().requests.len(), before);
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn incomplete_raw_type_a_response_requires_reader_recovery() -> Result<(), Box<dyn Error>> {
    for read_continuation in [false, true] {
        let mut steps = initialization(&ab_config_image());
        steps.extend(ab_mode(false));
        steps.extend([
            idle_receiver(),
            command(0x4a, &[1, 0], &type_a_response(7)),
            command(0x32, &[2, 0x0b, 0x0b, 0x0b], &[]),
            command(0x40, &[7, 0xa4], &[0x40, 0x11]),
        ]);
        if read_continuation {
            steps.push(command(0x40, &[7], &[1]));
        }
        steps.extend(initialization(&ab_config_image()));
        steps.extend(ab_mode(false));
        steps.push(idle_receiver());
        steps.push(command(0x4a, &[1, 0], &[0]));
        let (script, journal) = Script::new(steps);
        let mut reader = Reader::new(script);
        reader.initialize()?;
        {
            let mut card = reader
                .poll_type_a(timeout()?)?
                .ok_or("expected NFC-A card")?
                .into_raw();
            assert_eq!(card.exchange(&[0xa4])?.status, 0x40);
            if read_continuation {
                assert!(matches!(
                    card.receive_continuation(),
                    Err(TargetExchangeError::Exchange(ReaderError::RfStatus(1)))
                ));
                assert!(matches!(
                    card.exchange(&[0xa4]),
                    Err(TargetExchangeError::SessionInvalid)
                ));
            }
        }
        let before = journal.borrow().requests.len();
        assert!(matches!(reader.rf_off(), Err(ReaderError::NotInitialized)));
        assert!(matches!(
            reader.poll_type_a(timeout()?),
            Err(ReaderError::NotInitialized)
        ));
        assert_eq!(journal.borrow().requests.len(), before);
        reader.initialize()?;
        assert!(reader.poll_type_a(timeout()?)?.is_none());
        assert_eq!(journal.borrow().remaining, 0);
    }
    Ok(())
}

#[test]
fn raw_type_a_stops_collecting_at_the_fragment_limit() -> Result<(), Box<dyn Error>> {
    let mut steps = initialization(&ab_config_image());
    steps.extend(ab_mode(false));
    steps.extend([
        idle_receiver(),
        command(0x4a, &[1, 0], &type_a_response(7)),
        command(0x32, &[2, 0x0b, 0x0b, 0x0b], &[]),
        command(0x40, &[7, 0xa4], &[0x40]),
    ]);
    steps.extend((1..256).map(|_| command(0x40, &[7], &[0x40])));
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    reader.initialize()?;
    let mut raw = reader
        .poll_type_a(timeout()?)?
        .ok_or("expected NFC-A card")?
        .into_raw();
    raw.exchange(&[0xa4])?;
    for _ in 1..256 {
        assert_eq!(
            raw.receive_continuation()?
                .ok_or("expected fragment")?
                .status,
            0x40
        );
    }
    assert!(matches!(
        raw.receive_continuation(),
        Err(TargetExchangeError::FragmentLimit)
    ));
    assert!(matches!(
        raw.exchange(&[0xa4]),
        Err(TargetExchangeError::SessionInvalid)
    ));
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn failed_field_cycle_does_not_grant_a_new_typed_selection() -> Result<(), Box<dyn Error>> {
    let mut steps = initialization(&ab_config_image());
    steps.extend(ab_mode(false));
    steps.extend([
        idle_receiver(),
        command(0x4a, &[1, 0], &type_a_response(7)),
        command(0x32, &[2, 0x0b, 0x0b, 0x0b], &[]),
        command(0x40, &[7, 0xa4], &[0]),
        command(0x32, &[1, 0], &[1]),
    ]);
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    reader.initialize()?;
    reader
        .poll_type_a(timeout()?)?
        .ok_or("expected NFC-A card")?
        .into_raw()
        .exchange(&[0xa4])?;
    assert!(matches!(
        reader.poll_type_a(timeout()?),
        Err(ReaderError::Response("RF off response length"))
    ));
    let before = journal.borrow().requests.len();
    assert!(matches!(
        reader.poll_type_a(timeout()?),
        Err(ReaderError::NotInitialized)
    ));
    assert_eq!(journal.borrow().requests.len(), before);
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn protocol_changes_reapply_rf_settings_and_absence_is_not_activation() -> Result<(), Box<dyn Error>>
{
    let mut steps = initialization(&ab_config_image());
    steps.extend(ab_mode(false));
    steps.push(idle_receiver());
    steps.push(command(0x4a, &[1, 0], &[0]));
    steps.extend(ab_mode(true));
    steps.push(idle_receiver());
    steps.push(command(0x4a, &[1, 3, 0, 1], &[0]));
    steps.extend(mode_configuration());
    steps.push(idle_receiver());
    steps.push(command(0x4a, &[1, 1, 0, 0x12, 0x34, 1, 0], &[0]));
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    reader.initialize()?;
    assert!(reader.poll_type_a(timeout()?)?.is_none());
    assert!(
        reader
            .poll_type_b(PollOptions::default(), timeout()?)?
            .is_none()
    );
    assert!(
        reader
            .poll_felica(BitRate::Kbps212, poll_request()?, timeout()?)?
            .is_none()
    );
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn type_b_activation_register_failure_revokes_readiness() -> Result<(), Box<dyn Error>> {
    let mut steps = initialization(&ab_config_image());
    steps.extend(ab_mode(true));
    steps.push(idle_receiver());
    steps.push(command(0x4a, &[1, 3, 0, 1], &type_b_response()));
    steps.push(command(8, &[0x63, 3, 0x8b], &[1]));
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    reader.initialize()?;
    assert!(matches!(
        reader.poll_type_b(PollOptions::default(), timeout()?),
        Err(ReaderError::RegisterStatus(1))
    ));
    let before = journal.borrow().requests.len();
    assert!(matches!(
        reader.poll_type_a(timeout()?),
        Err(ReaderError::NotInitialized)
    ));
    assert_eq!(journal.borrow().requests.len(), before);
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn alternate_type_b_profile_exchanges_a_proprietary_target_command() -> Result<(), Box<dyn Error>> {
    let mut response = type_b_response();
    response[12] = 0x50; // ATQB protocol type 0, FSCI5.
    let mut image = ab_config_image();
    image[0xcf..=0xd1].copy_from_slice(&[0xa1, 0xa2, 0xa3]);
    let mut steps = initialization(&image);
    steps.extend([
        command(0x1c, &[0x80, 0x63, 0], &[]),
        command(0x32, &[5, 0, 0, 4], &[]),
        command(0x32, &[0x81, 0x8f], &[]),
        command(
            0x32,
            &[0x0a, 0x41, 0xa1, 0x42, 0xa2, 0x43, 0xa3, 16, 17, 18, 19, 20],
            &[],
        ),
        command(0x32, &[0x0c, 0xa1, 0xa2, 0xa3], &[]),
        command(8, &[0x63, 0x0d, 0], &[0]),
        idle_receiver(),
        command(0x4a, &[1, 3, 0x12, 1], &response),
        command(8, &[0x63, 3, 0x8b], &[0]),
        command(0x32, &[2, 0x0b, 0x0b, 0x0b], &[]),
        command(0x40, &[9, 0x42, 0x43], &[0, 0xa5]),
    ]);
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    reader.initialize()?;
    let options = PollOptions {
        profile: RfProfile::Alternate,
        afi: 0x12,
    };
    let Some(TypeBSelection::Frame(mut card)) = reader.poll_type_b(options, timeout()?)? else {
        return Err("expected a frame selection".into());
    };
    assert!(matches!(
        card.exchange(&[0; 64]),
        Err(TargetExchangeError::InputLength {
            maximum: 63,
            actual: 64
        })
    ));
    assert_eq!(card.exchange(&[0x42, 0x43])?.data, [0xa5]);
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn type_b_frame_response_that_cannot_complete_revokes_the_selection() -> Result<(), Box<dyn Error>>
{
    let mut response = type_b_response();
    response[12] = 0x50; // ATQB protocol type 0, FSCI5.
    // A further fragment and an absent status both leave the reader's
    // continuation state unknown.
    for reply in [vec![0x40, 0xa5], vec![]] {
        let mut steps = initialization(&ab_config_image());
        steps.extend(ab_mode(true));
        steps.extend([
            idle_receiver(),
            command(0x4a, &[1, 3, 0, 1], &response),
            command(8, &[0x63, 3, 0x8b], &[0]),
            command(0x32, &[2, 0x0b, 0x0b, 0x0b], &[]),
            command(0x40, &[9, 0x42], &reply),
        ]);
        let (script, journal) = Script::new(steps);
        let mut reader = Reader::new(script);
        reader.initialize()?;
        let Some(TypeBSelection::Frame(mut card)) =
            reader.poll_type_b(PollOptions::default(), timeout()?)?
        else {
            return Err("expected a frame selection".into());
        };
        let first = card.exchange(&[0x42]);
        assert!(match reply.as_slice() {
            [0x40, ..] => matches!(first, Ok(ref r) if r.status == 0x40),
            _ => matches!(
                first,
                Err(TargetExchangeError::Exchange(ReaderError::Response(_)))
            ),
        });
        assert!(matches!(
            card.exchange(&[0x43]),
            Err(TargetExchangeError::SessionInvalid)
        ));
        assert_eq!(journal.borrow().remaining, 0);
    }
    Ok(())
}

#[test]
fn type_a_apdu_continuation_sends_no_second_application_command() -> Result<(), Box<dyn Error>> {
    let mut steps = initialization(&ab_config_image());
    steps.extend(ab_mode(false));
    steps.extend([
        idle_receiver(),
        command(0x4a, &[1, 0], &type_a_response(7)),
        command(0x1c, &[0x80, 0xe7, 3], &[]),
        command(0x40, &[7, 0xa4], &[0x40, 0x11]),
        command(0x40, &[7], &[0, 0x22, 0x90, 0]),
        command(0x40, &[7, 0xb0], &[0x40, 0x33]),
        command(0x40, &[7], &[1]),
    ]);
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    reader.initialize()?;
    let mut card = reader
        .poll_type_a(timeout()?)?
        .ok_or("expected NFC-A card")?;
    assert_eq!(card.exchange_apdu(&[0xa4])?, [0x11, 0x22, 0x90, 0]);
    let error = card
        .exchange_apdu(&[0xb0])
        .err()
        .ok_or("expected continuation failure")?;
    assert!(matches!(
        error.cause,
        ApduCause::Exchange(ReaderError::RfStatus(1))
    ));
    assert_eq!(error.partial_response, [0x33]);
    assert!(error.progress.delivered);
    assert_eq!(error.progress.fragments, 2);
    assert!(matches!(
        card.exchange_apdu(&[0xb0]),
        Err(ApduError {
            cause: ApduCause::SessionInvalid,
            ..
        })
    ));
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn type_a_apdu_response_overflow_reports_delivery_without_bytes() -> Result<(), Box<dyn Error>> {
    let mut steps = initialization(&ab_config_image());
    steps.extend(ab_mode(false));
    steps.extend([
        idle_receiver(),
        command(0x4a, &[1, 0], &type_a_response(7)),
        command(0x1c, &[0x80, 0xe7, 3], &[]),
        command(0x40, &[7, 0xb0], &[0x0e]),
    ]);
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    reader.initialize()?;
    let mut card = reader
        .poll_type_a(timeout()?)?
        .ok_or("expected NFC-A card")?;
    let error = card
        .exchange_apdu(&[0xb0])
        .err()
        .ok_or("expected response overflow")?;
    assert!(matches!(error.cause, ApduCause::ReaderResponseLimit));
    assert!(error.partial_response.is_empty());
    assert!(error.progress.delivered);
    assert_eq!(error.progress.fragments, 1);
    assert_eq!(error.progress.received_bytes, 0);
    assert!(matches!(
        card.exchange_apdu(&[0xb0]),
        Err(ApduError {
            cause: ApduCause::SessionInvalid,
            ..
        })
    ));
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn mifare_classic_authority_is_limited_to_the_authenticated_sector() -> Result<(), Box<dyn Error>> {
    let mut steps = initialization(&ab_config_image());
    steps.extend(ab_mode(false));
    let mut write = vec![7, 0xa0, 130];
    write.extend([0x5a; 16]);
    let mut read_response = vec![0];
    read_response.extend([0x44; 16]);
    steps.extend([
        idle_receiver(),
        command(0x4a, &[1, 0], &[1, 7, 4, 0, 0x18, 7, 1, 2, 3, 4, 5, 6, 7]),
        command(0x32, &[2, 0x0b, 0x0b, 0x0b], &[]),
        command(0x40, &[7, 0x61, 129, 1, 2, 3, 4, 5, 6, 4, 5, 6, 7], &[0]),
        command(0x40, &[7, 0x30, 143], &read_response),
        command(0x40, &write, &[0x0b]),
    ]);
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    reader.initialize()?;
    let mut card = reader
        .poll_type_a(timeout()?)?
        .ok_or("expected NFC-A card")?;
    let mut sector =
        card.authenticate_mifare_classic(129, mifare::KeyKind::B, &[1, 2, 3, 4, 5, 6])?;
    assert!(matches!(
        sector.read_block(144),
        Err(mifare::Error::Block(144))
    ));
    assert_eq!(sector.read_block(143)?, [0x44; 16]);
    assert!(matches!(
        sector.write_block(130, &[0x5a; 16]),
        Err(mifare::Error::Exchange(TargetExchangeError::Exchange(
            ReaderError::RfStatus(0x0b)
        )))
    ));
    assert!(matches!(
        sector.read_block(143),
        Err(mifare::Error::AuthenticationLost)
    ));
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn passive_dep_psl_106_target_profile_rejects_other_firmware_before_rf_setup()
-> Result<(), Box<dyn Error>> {
    for (model, firmware) in [
        (0x0221u16, [0x32, 1, 6, 7]), // Correct S360 model, wrong firmware.
        (0x0131, [0x33, 1, 0x30, 7]), // Correct firmware, wrong model.
    ] {
        let mut configuration = config_image();
        configuration[0xfd..=0xfe].copy_from_slice(&model.to_be_bytes());
        let mut steps = initialization(&configuration);
        steps[3].answer = Answer::Data(firmware.to_vec());
        let (script, journal) = Script::new(steps);
        let mut reader = Reader::new(script);
        assert!(matches!(
            reader.listen_passive_dep_nfc_f212_psl_nfc_a106(*b"123456", &[], timeout()?),
            Err(DepError::UnsupportedDevice {
                model: actual_model,
                firmware: actual_firmware
            }) if actual_model == model && actual_firmware == firmware
        ));
        assert_eq!(journal.borrow().remaining, 0);
        assert!(!journal.borrow().requests.iter().any(|request| {
            matches!(request, Request::Command(8, args) if args.starts_with(&[0x63, 0x0b]))
        }));
    }
    Ok(())
}

#[test]
fn passive_dep_psl_106_target_profile_rejects_non_212_initial_activation()
-> Result<(), Box<dyn Error>> {
    let mut configuration = ab_config_image();
    configuration[0xfd..=0xfe].copy_from_slice(&0x0221u16.to_be_bytes());
    for (mode, rate) in [(0, DepRate::Kbps106), (0x20, DepRate::Kbps424)] {
        let mut steps = passive_dep_fixture_with_config(configuration, mode);
        steps[3].answer = Answer::Data(vec![0x33, 0x01, 0x30, 0x07]);
        steps.pop(); // Reject before ATR_RES.
        let (script, journal) = Script::new(steps);
        let mut reader = Reader::new(script);
        assert!(matches!(
            reader.listen_passive_dep_nfc_f212_psl_nfc_a106(*b"123456", b"Ffm", timeout()?),
            Err(DepError::ActivationRate {
                expected: DepRate::Kbps212,
                actual
            }) if actual == rate
        ));
        assert!(matches!(reader.rf_off(), Err(ReaderError::NotInitialized)));
        assert_eq!(journal.borrow().remaining, 0);
        assert!(
            !journal
                .borrow()
                .requests
                .iter()
                .any(|request| { matches!(request, Request::Command(0x92, _)) })
        );
    }
    Ok(())
}

#[test]
fn passive_dep_psl_106_target_profile_accepts_212_initial_activation() -> Result<(), Box<dyn Error>>
{
    let mut configuration = ab_config_image();
    configuration[0xfd..=0xfe].copy_from_slice(&0x0221u16.to_be_bytes());
    let mut steps = passive_dep_fixture_with_config(configuration, 0x10);
    steps[3].answer = Answer::Data(vec![0x33, 0x01, 0x30, 0x07]);
    let mut cleanup = checked_stop_steps(&[]);
    cleanup.pop();
    steps.extend(cleanup);
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    let target = reader.listen_passive_dep_nfc_f212_psl_nfc_a106(*b"123456", b"Ffm", timeout()?)?;
    assert_eq!(target.initiator().rate, DepRate::Kbps212);
    target.finish_stop_only()?;
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn passive_dep_terminal_status_revokes_session_without_replaying() -> Result<(), Box<dyn Error>> {
    let configuration = ab_config_image();
    let mut steps = initialization(&configuration);
    steps.extend([
        command(8, &[0x63, 0x0b, 0x80], &[0]),
        command(0x32, &[0x82, 8, 2, 8], &[]),
        command(0x12, &[0x18], &[]),
        command(8, &[0x63, 1, 0x7b], &[0]),
        command(8, &[0x63, 2, 0xb0], &[0]),
        command(8, &[0x63, 3, 0xb0], &[0]),
        command(8, &[0x63, 0x0d, 8], &[0]),
        command(
            0x8c,
            &[
                2, 1, 1, 0x31, 0x32, 0x33, 0x40, 1, 0xfe, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1, 0xfe, 0x31, 0x32, 0x33,
                0x34, 0x35, 0x36, 0, 0,
            ],
            &[
                0x10, 19, 0xd4, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0, 0, 0, 2, 0x46, 0x66,
            ],
        ),
        command(0x92, &[0x46, 0x66, 0x6d], &[0]),
        command(0x86, &[], &[0, 0x11]),
        command(0x8e, &[0x22], &[0x31]),
    ]);
    steps.extend(initialization(&configuration));
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    let mut target = reader.listen_passive_dep(*b"123456", b"Ffm", timeout()?)?;
    {
        let mut request = target.receive(timeout()?)?;
        assert_eq!(request.payload(), [0x11]);
        assert!(matches!(
            request.respond(&[0x22]),
            Err(DepError::Transfer {
                attempted: 1,
                accepted: 0,
                cause: DepTransferCause::Status(0x31),
                ..
            })
        ));
        assert!(matches!(
            request.respond(&[0x22]),
            Err(DepError::SessionUnavailable)
        ));
    }
    assert!(matches!(
        target.receive(timeout()?),
        Err(DepError::SessionUnavailable)
    ));
    target.finish()?;
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn addressed_request_can_use_normal_response_after_final_response_rejection()
-> Result<(), Box<dyn Error>> {
    let mut steps = passive_dep_fixture(0x10);
    steps.extend([
        command(0x86, &[], &[0x80, 0x42, 0x11]),
        command(0x8e, &[0x42, 0x22], &[0]),
    ]);
    steps.extend(initialization(&ab_config_image()));
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    let mut target = reader.listen_passive_dep(*b"123456", b"Ffm", timeout()?)?;
    {
        let mut request = target.receive(timeout()?)?;
        assert_eq!(request.node_address(), Some(0x42));
        assert_eq!(request.payload(), [0x11]);
        assert!(matches!(
            request.respond_final(&[0x22]),
            Err(DepError::AddressedFinalResponse)
        ));
        request.respond(&[0x22])?;
    }
    target.finish()?;
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn passive_dep_final_response_distinguishes_release_and_revokes() -> Result<(), Box<dyn Error>> {
    use rcs956::reader::DepFinalResponse;
    for status in [&[0x29][..], &[0][..], &[0x31][..], &[0x29, 0][..]] {
        let configuration = ab_config_image();
        let mut steps = initialization(&configuration);
        steps.extend([
            command(8, &[0x63, 0x0b, 0x80], &[0]),
            command(0x32, &[0x82, 8, 2, 8], &[]),
            command(0x12, &[0x18], &[]),
            command(8, &[0x63, 1, 0x7b], &[0]),
            command(8, &[0x63, 2, 0xb0], &[0]),
            command(8, &[0x63, 3, 0xb0], &[0]),
            command(8, &[0x63, 0x0d, 8], &[0]),
            command(
                0x8c,
                &[
                    2, 1, 1, 0x31, 0x32, 0x33, 0x40, 1, 0xfe, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36,
                    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1, 0xfe, 0x31,
                    0x32, 0x33, 0x34, 0x35, 0x36, 0, 0,
                ],
                &[
                    0x10, 19, 0xd4, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0, 0, 0, 2, 0x46, 0x66,
                ],
            ),
            command(0x92, &[0x46, 0x66, 0x6d], &[0]),
            command(0x86, &[], &[0, 0x11]),
            command(0x8e, &[0x22], status),
        ]);
        steps.extend(initialization(&configuration));
        let (script, journal) = Script::new(steps);
        let mut reader = Reader::new(script);
        let mut target = reader.listen_passive_dep(*b"123456", b"Ffm", timeout()?)?;
        {
            let mut req = target.receive(timeout()?)?;
            assert!(matches!(
                req.respond_final(&[0; 253]),
                Err(DepError::FinalResponseLength(253))
            ));
            let result = req.respond_final(&[0x22]);
            match status {
                [0x29] => assert!(matches!(result, Ok(DepFinalResponse::PeerReleaseReported))),
                [0] => assert!(matches!(result, Ok(DepFinalResponse::NextRequestPending))),
                [0x31] => assert!(matches!(
                    result,
                    Err(DepError::Transfer {
                        cause: DepTransferCause::Status(0x31),
                        accepted: 0,
                        ..
                    })
                )),
                _ => assert!(matches!(
                    result,
                    Err(DepError::Transfer {
                        cause: DepTransferCause::Layout,
                        ..
                    })
                )),
            }
            assert!(matches!(
                req.respond_final(&[0x22]),
                Err(DepError::SessionUnavailable)
            ));
            assert!(matches!(
                req.respond(&[0x22]),
                Err(DepError::SessionUnavailable)
            ));
        }
        assert!(matches!(
            target.receive(timeout()?),
            Err(DepError::SessionUnavailable)
        ));
        target.finish()?;
        assert_eq!(journal.borrow().remaining, 0);
    }
    Ok(())
}

fn passive_dep_fixture(mode: u8) -> Vec<Step> {
    passive_dep_fixture_with_config(ab_config_image(), mode)
}

#[test]
fn dep_status_only_target_counts_only_validated_submissions() -> Result<(), Box<dyn Error>> {
    for mode in [0x10, 0x20] {
        for malformed in [&[0, 0xab][..], &[0x40], &[0x80]] {
            for (length, failing_index) in [(1, 0), (505, 0), (505, 1), (505, 2)] {
                let payload = vec![0x22; length];
                let mut steps = passive_dep_fixture(mode);
                steps.push(command(0x86, &[], &[0, 0x11]));
                for (index, chunk) in payload.chunks(252).enumerate().take(failing_index + 1) {
                    let code = if (index + 1) * 252 < length {
                        0x94
                    } else {
                        0x8e
                    };
                    let response = if index == failing_index {
                        malformed
                    } else {
                        &[0]
                    };
                    steps.push(command(code, chunk, response));
                }
                steps.extend(initialization(&ab_config_image()));
                steps.extend(checked_stop_steps(&[0x31, 0, 0, 0, 0]));
                steps.extend(checked_stop_steps(&[0; 5]));
                steps.extend(passive_dep_fixture(mode));
                steps.extend([command(0x86, &[], &[0, 0x55]), command(0x8e, &[0x66], &[0])]);
                steps.extend(initialization(&ab_config_image()));
                let (script, journal) = Script::new(steps);
                let mut reader = Reader::new(script);
                let mut target = reader.listen_passive_dep(*b"123456", b"Ffm", timeout()?)?;
                let original = {
                    let mut request = target.receive(timeout()?)?;
                    assert_eq!(request.payload(), [0x11]);
                    let error = request
                        .respond(&payload)
                        .err()
                        .ok_or("expected layout failure")?;
                    let count = journal.borrow().requests.len();
                    assert!(matches!(
                        request.respond(&payload),
                        Err(DepError::SessionUnavailable)
                    ));
                    assert_eq!(journal.borrow().requests.len(), count);
                    error
                };
                let count = journal.borrow().requests.len();
                assert!(matches!(
                    target.receive(timeout()?),
                    Err(DepError::SessionUnavailable)
                ));
                assert_eq!(journal.borrow().requests.len(), count);
                target.finish()?;
                let first = reader
                    .recover_rf_off_checked()
                    .err()
                    .ok_or("expected non-idle")?;
                assert_eq!(first.first_status(), Some(&[0x31, 0, 0, 0, 0][..]));
                reader.recover_rf_off_checked()?;
                let mut fresh = reader.listen_passive_dep(*b"123456", b"Ffm", timeout()?)?;
                {
                    let mut request = fresh.receive(timeout()?)?;
                    assert_eq!(request.payload(), [0x55]);
                    request.respond(&[0x66])?;
                }
                fresh.finish()?;
                assert_eq!(journal.borrow().remaining, 0);
                assert_eq!(first.first_status(), Some(&[0x31, 0, 0, 0, 0][..]));
                match original {
                    DepError::Transfer {
                        attempted,
                        accepted,
                        received,
                        cause: DepTransferCause::Layout,
                    } => {
                        assert_eq!(attempted, length.min((failing_index + 1) * 252));
                        assert_eq!(
                            accepted,
                            failing_index * 252,
                            "malformed target status {malformed:?}"
                        );
                        assert!(received.payload.is_empty());
                    }
                    other => panic!("unexpected error: {other:?}"),
                }
            }
        }
    }
    Ok(())
}

#[test]
fn dep_status_only_initiator_counts_only_validated_fragments() -> Result<(), Box<dyn Error>> {
    let configuration = ab_config_image();
    for (rate, code) in [(DepRate::Kbps212, 1), (DepRate::Kbps424, 2)] {
        let activation = DepActivation {
            mode: DepMode::Passive,
            rate,
            nfcid3: None,
            general_bytes: &[],
            node_address: None,
        };
        let activate = || {
            let mut steps = initialization(&configuration);
            steps.extend([
                command(0x12, &[0x1c], &[]),
                command(0x32, &[2, 0x0b, 0x0b, 0x0b], &[]),
                command(0x32, &[5, 0, 0, 0], &[]),
                command(
                    0x56,
                    &[0, code, 1, 0, 0xff, 0xff, 0, 0],
                    &[0, 1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0, 0, 0, 8, 0],
                ),
            ]);
            steps
        };
        for malformed in [&[0, 0xab][..], &[0x40], &[0x80]] {
            for failing_index in 0..2 {
                let mut steps = activate();
                let mut fragment = vec![0x41];
                fragment.extend([0x22; 252]);
                for index in 0..=failing_index {
                    steps.push(command(
                        0x40,
                        &fragment,
                        if index == failing_index {
                            malformed
                        } else {
                            &[0]
                        },
                    ));
                }
                steps.extend(initialization(&configuration));
                steps.extend(checked_stop_steps(&[0x31, 0, 0, 0, 0]));
                steps.extend(checked_stop_steps(&[0; 5]));
                steps.extend(activate());
                steps.extend([
                    command(0x40, &[1, 0x55], &[0, 0x66]),
                    command(0x52, &[1, 1], &[1, 0]),
                ]);
                steps.extend(initialization(&configuration));
                let (script, journal) = Script::new(steps);
                let mut reader = Reader::new(script);
                let mut link = reader.activate_dep(activation, timeout()?)?;
                let original = link
                    .exchange(&[0x22; 505])
                    .err()
                    .ok_or("expected layout failure")?;
                let count = journal.borrow().requests.len();
                assert!(matches!(
                    link.exchange(&[0x22; 505]),
                    Err(DepError::SessionUnavailable)
                ));
                assert!(matches!(link.release(), Err(DepError::SessionUnavailable)));
                assert_eq!(journal.borrow().requests.len(), count);
                link.finish()?;
                let first = reader
                    .recover_rf_off_checked()
                    .err()
                    .ok_or("expected non-idle")?;
                assert_eq!(first.first_status(), Some(&[0x31, 0, 0, 0, 0][..]));
                reader.recover_rf_off_checked()?;
                let mut fresh = reader.activate_dep(activation, timeout()?)?;
                assert_eq!(fresh.exchange(&[0x55])?.payload, [0x66]);
                fresh.release()?;
                fresh.finish()?;
                assert_eq!(journal.borrow().remaining, 0);
                assert_eq!(first.first_status(), Some(&[0x31, 0, 0, 0, 0][..]));
                match original {
                    DepError::Transfer {
                        attempted,
                        accepted,
                        received,
                        cause: DepTransferCause::Layout,
                    } => {
                        assert_eq!(attempted, (failing_index + 1) * 252);
                        assert_eq!(
                            accepted,
                            failing_index * 252,
                            "malformed initiator status {malformed:?}"
                        );
                        assert!(received.payload.is_empty());
                    }
                    other => panic!("unexpected error: {other:?}"),
                }
            }
        }
    }
    Ok(())
}

fn passive_dep_fixture_with_config(configuration: [u8; 256], mode: u8) -> Vec<Step> {
    let mut steps = initialization(&configuration);
    steps.extend([
        command(8, &[0x63, 0x0b, 0x80], &[0]),
        command(0x32, &[0x82, 8, 2, 8], &[]),
        command(0x12, &[0x18], &[]),
        command(8, &[0x63, 1, 0x7b], &[0]),
        command(8, &[0x63, 2, 0xb0], &[0]),
        command(8, &[0x63, 3, 0xb0], &[0]),
        command(8, &[0x63, 0x0d, 8], &[0]),
        command(
            0x8c,
            &[
                2, 1, 1, 0x31, 0x32, 0x33, 0x40, 1, 0xfe, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1, 0xfe, 0x31, 0x32, 0x33,
                0x34, 0x35, 0x36, 0, 0,
            ],
            &[
                mode, 19, 0xd4, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0, 0, 0, 2, 0x46, 0x66,
            ],
        ),
        command(0x92, b"Ffm", &[0]),
    ]);
    steps
}

/// The stop-only finish path neither consumes the first status nor admits
/// application reuse. The terminal report, cleanup result and both later
/// observations are independent. This is a scripted transport experiment.
#[test]
fn passive_dep_stop_only_finish_preserves_terminal_and_cleanup_faults() -> Result<(), Box<dyn Error>>
{
    use rcs956::reader::DepFinalResponse;
    for (rate, mode) in [(DepRate::Kbps212, 0x10), (DepRate::Kbps424, 0x20)] {
        for status in [0x29, 0x31] {
            for cleanup_fault in 0..4 {
                let mut steps = passive_dep_fixture(mode);
                steps.extend([
                    command(0x86, &[], &[0, 0x11]),
                    command(0x8e, &[0x22], &[status]),
                ]);
                let mut cleanup = checked_stop_steps(&[]);
                cleanup.pop(); // No status read in finish_stop_only.
                match cleanup_fault {
                    1 => {
                        cleanup.truncate(2);
                        cleanup[1].answer = Answer::LostAck;
                    }
                    2 => cleanup[3].answer = Answer::SilenceAfterAck,
                    3 => cleanup[3].answer = Answer::ReadError(std::io::ErrorKind::NotConnected),
                    _ => {}
                }
                steps.extend(cleanup);
                steps.extend(checked_stop_steps(&[status, 0, 0, 0, 0]));
                steps.extend(checked_stop_steps(&[0; 5]));
                steps.extend(passive_dep_fixture(mode));
                steps.extend([
                    command(0x86, &[], &[0, 0x55]),
                    command(0x8e, &[0x66], &[0]),
                    command(0x86, &[], &[0, 0x77]),
                    command(0x8e, &[0x88], &[0x29]),
                ]);
                let mut final_cleanup = checked_stop_steps(&[]);
                final_cleanup.pop();
                steps.extend(final_cleanup);
                let (script, journal) = Script::new(steps);
                let mut reader = Reader::new(script);
                let mut target = reader.listen_passive_dep(*b"123456", b"Ffm", timeout()?)?;
                let original = {
                    let mut request = target.receive(timeout()?)?;
                    let result = request.respond_final(&[0x22]);
                    assert!(matches!(
                        request.respond(&[0x22]),
                        Err(DepError::SessionUnavailable)
                    ));
                    result
                };
                assert!(matches!(
                    target.receive(timeout()?),
                    Err(DepError::SessionUnavailable)
                ));
                let cleanup = target.finish_stop_only();
                assert_eq!(cleanup.is_ok(), cleanup_fault == 0);
                let requests = journal.borrow().requests.len();
                assert!(matches!(reader.rf_off(), Err(ReaderError::NotInitialized)));
                assert_eq!(journal.borrow().requests.len(), requests);
                assert!(
                    !journal
                        .borrow()
                        .requests
                        .iter()
                        .any(|request| matches!(request, Request::Command(0x04, _)))
                );
                let first = reader
                    .recover_rf_off_checked()
                    .err()
                    .ok_or("expected retained status")?;
                assert_eq!(first.first_status(), Some(&[status, 0, 0, 0, 0][..]));
                reader.recover_rf_off_checked()?;
                assert_eq!(first.first_status(), Some(&[status, 0, 0, 0, 0][..]));
                if status == 0x29 {
                    assert!(matches!(
                        original,
                        Ok(DepFinalResponse::PeerReleaseReported)
                    ));
                } else {
                    assert!(matches!(
                        original,
                        Err(DepError::Transfer {
                            cause: DepTransferCause::Status(0x31),
                            ..
                        })
                    ));
                }
                let mut fresh = reader.listen_passive_dep(*b"123456", b"Ffm", timeout()?)?;
                assert_eq!(fresh.initiator().rate, rate);
                {
                    let mut request = fresh.receive(timeout()?)?;
                    assert_eq!(request.payload(), [0x55]);
                    request.respond(&[0x66])?;
                }
                {
                    let mut request = fresh.receive(timeout()?)?;
                    assert_eq!(request.payload(), [0x77]);
                    assert!(matches!(
                        request.respond_final(&[0x88])?,
                        DepFinalResponse::PeerReleaseReported
                    ));
                }
                fresh.finish_stop_only()?;
                assert_eq!(journal.borrow().remaining, 0);
            }
        }
    }
    Ok(())
}

/// Models the stage7 separation: local Release report, normal finish, first
/// status observation, and a later explicitly authorized fresh session.
/// The script models retained Err; it is not another firmware measurement.
#[test]
fn passive_dep_retained_error_and_transport_faults_require_fresh_session()
-> Result<(), Box<dyn Error>> {
    use rcs956::reader::DepFinalResponse;
    use std::io;
    let configuration = ab_config_image();
    for (rate, mode) in [(DepRate::Kbps212, 0x10), (DepRate::Kbps424, 0x20)] {
        let activate = || passive_dep_fixture(mode);
        for fault in 0..7 {
            let mut steps = activate();
            steps.extend([
                command(0x86, &[], &[0, 0x11]),
                command(0x8e, &[0x22], &[0]),
                command(0x86, &[], &[0, 0x33]),
                command(0x8e, &[0x44], &[0x29]),
            ]);
            steps.last_mut().ok_or("missing DEP response step")?.answer = match fault {
                0 => Answer::Data(vec![0x29]),
                1 => Answer::Data(vec![0x31]),
                2 => Answer::Data(vec![0]),
                3 => Answer::LostAck,
                4 => Answer::SilenceAfterAck,
                5 => Answer::Late(Duration::from_secs(10), vec![0x29]),
                _ => Answer::ReadError(io::ErrorKind::NotConnected),
            };
            steps.extend(initialization(&configuration));
            let retained = if fault == 0 { 0x29 } else { 0x31 };
            steps.extend(checked_stop_steps(&[retained, 0, 0, 0, 0]));
            steps.extend(checked_stop_steps(&[0; 5]));
            steps.extend(activate());
            steps.extend([
                command(0x86, &[], &[0, 0x55]),
                command(0x8e, &[0x66], &[0x29]),
            ]);
            steps.extend(initialization(&configuration));
            let (script, journal) = Script::new(steps);
            let mut reader = Reader::new(script);
            let mut target = reader.listen_passive_dep(*b"123456", b"Ffm", timeout()?)?;
            assert_eq!(target.initiator().rate, rate);
            {
                let mut request = target.receive(timeout()?)?;
                assert_eq!(request.payload(), [0x11]);
                request.respond(&[0x22])?;
            }
            let original = {
                let mut request = target.receive(timeout()?)?;
                assert_eq!(request.payload(), [0x33]);
                let result = request.respond_final(&[0x44]);
                assert!(matches!(
                    request.respond_final(&[0x44]),
                    Err(DepError::SessionUnavailable)
                ));
                result
            };
            match fault {
                0 => assert!(matches!(
                    &original,
                    Ok(DepFinalResponse::PeerReleaseReported)
                )),
                1 => assert!(matches!(
                    &original,
                    Err(DepError::Transfer {
                        cause: DepTransferCause::Status(0x31),
                        ..
                    })
                )),
                2 => assert!(matches!(
                    &original,
                    Ok(DepFinalResponse::NextRequestPending)
                )),
                _ => assert!(matches!(
                    &original,
                    Err(DepError::Transfer {
                        cause: DepTransferCause::Reader(_),
                        ..
                    })
                )),
            }
            assert!(matches!(
                target.receive(timeout()?),
                Err(DepError::SessionUnavailable)
            ));
            target.finish()?;
            let first = reader
                .recover_rf_off_checked()
                .err()
                .ok_or("expected retained status after stop")?;
            assert!(first.stop_response_confirmed());
            assert_eq!(first.first_status(), Some(&[retained, 0, 0, 0, 0][..]));
            // Explicit second stop is a separate result; never an implicit
            // retry or a basis for declaring the previous gate successful.
            reader.recover_rf_off_checked()?;
            assert_eq!(first.first_status(), Some(&[retained, 0, 0, 0, 0][..]));
            let mut fresh = reader.listen_passive_dep(*b"123456", b"Ffm", timeout()?)?;
            assert_eq!(fresh.initiator().rate, rate);
            {
                let mut request = fresh.receive(timeout()?)?;
                assert_eq!(request.payload(), [0x55]);
                assert!(matches!(
                    request.respond_final(&[0x66])?,
                    DepFinalResponse::PeerReleaseReported
                ));
            }
            fresh.finish()?;
            assert_eq!(journal.borrow().remaining, 0);
        }
    }
    Ok(())
}

#[test]
fn passive_dep_owns_activation_and_one_response_at_a_time() -> Result<(), Box<dyn Error>> {
    let configuration = ab_config_image();
    let mut steps = initialization(&configuration);
    steps.extend([
        command(8, &[0x63, 0x0b, 0x80], &[0]),
        command(0x32, &[0x82, 8, 2, 8], &[]),
        command(0x12, &[0x18], &[]),
        command(8, &[0x63, 1, 0x7b], &[0]),
        command(8, &[0x63, 2, 0xb0], &[0]),
        command(8, &[0x63, 3, 0xb0], &[0]),
        command(8, &[0x63, 0x0d, 8], &[0]),
        command(
            0x8c,
            &[
                2, 1, 1, 0x31, 0x32, 0x33, 0x40, 1, 0xfe, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1, 0xfe, 0x31, 0x32, 0x33,
                0x34, 0x35, 0x36, 0, 0,
            ],
            &[
                0x10, 19, 0xd4, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0, 0, 0, 2, 0x46, 0x66,
            ],
        ),
        command(0x92, &[0x46, 0x66, 0x6d], &[0]),
        command(0x86, &[], &[0xc0, 0x12, 0x11]),
        command(0x86, &[], &[0, 0x22]),
        command(0x94, &[0x12; 252], &[0]),
        command(0x8e, &[0x12; 2], &[0]),
        command(0x86, &[], &[0x40, 0x44]),
        command(0x86, &[], &[0x01]),
    ]);
    steps.extend(initialization(&configuration));
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    let mut target = reader.listen_passive_dep(*b"123456", b"Ffm", timeout()?)?;
    assert_eq!(target.initiator().rate, DepRate::Kbps212);
    assert_eq!(target.initiator().general_bytes, [0x46, 0x66]);
    {
        let mut request = target.receive(timeout()?)?;
        assert_eq!(request.payload(), [0x11, 0x22]);
        assert_eq!(request.node_address(), Some(0x12));
        assert!(matches!(
            request.respond(&[0; MAX_DEP_MESSAGE_BYTES + 1]),
            Err(DepError::MessageLength(_))
        ));
        request.respond(&[0x12; 253])?;
        assert!(matches!(
            request.respond(&[0x33]),
            Err(DepError::SessionUnavailable)
        ));
    }
    assert!(matches!(
        target.receive(timeout()?),
        Err(DepError::Transfer {
            attempted: 0, accepted: 0, received,
            cause: DepTransferCause::Status(1),
        }) if received.payload == [0x44]
    ));
    assert!(matches!(
        target.receive(timeout()?),
        Err(DepError::SessionUnavailable)
    ));
    target.finish()?;
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn stalled_receiver_is_restarted_before_activation() -> Result<(), Box<dyn Error>> {
    let mut steps = initialization(&config_image());
    steps.extend(mode_configuration());
    steps.extend([
        command(6, &[0x63, 0x37, 0x63, 0x31], &[0x08, 0x2c]),
        command(8, &[0x63, 0x31, 0x28, 0x63, 0x31, 0x20], &[0, 0]),
        command(0x4a, &[1, 1, 0, 0x12, 0x34, 1, 0], &[0]),
        idle_receiver(),
        command(0x4a, &[1, 1, 0, 0x12, 0x34, 1, 0], &[0]),
    ]);
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    reader.initialize()?;
    for _ in 0..2 {
        assert!(
            reader
                .poll_felica(BitRate::Kbps212, poll_request()?, timeout()?)?
                .is_none()
        );
    }
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn failed_receiver_restart_sends_no_activation() -> Result<(), Box<dyn Error>> {
    let mut steps = initialization(&ab_config_image());
    steps.extend(ab_mode(false));
    steps.extend([
        command(6, &[0x63, 0x37, 0x63, 0x31], &[0]),
        command(6, &[0x63, 0x37, 0x63, 0x31], &[0x08, 0]),
        command(8, &[0x63, 0x31, 0x08, 0x63, 0x31, 0], &[0, 5]),
    ]);
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    reader.initialize()?;
    // A malformed probe wrote nothing, so the configured mode stays usable.
    assert!(matches!(
        reader.poll_type1(timeout()?),
        Err(TargetExchangeError::Preparation(ReaderError::Response(_)))
    ));
    // A partially applied restart leaves the receiver state unknown.
    assert!(matches!(
        reader.poll_type_a(timeout()?),
        Err(ReaderError::RegisterStatus(5))
    ));
    assert!(matches!(
        reader.poll_type_a(timeout()?),
        Err(ReaderError::NotInitialized)
    ));
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn active_dep_target_exchanges_at_106_and_rejects_other_activations() -> Result<(), Box<dyn Error>>
{
    let configuration = ab_config_image();
    for mode in [0x01, 0x00, 0x11] {
        let mut steps = initialization(&configuration);
        steps.extend([
            command(8, &[0x63, 0x0b, 0], &[0]),
            command(0x32, &[0x82, 8, 2, 6], &[]),
            command(0x12, &[0x08], &[]),
            command(8, &[0x63, 1, 0x7b], &[0]),
            command(8, &[0x63, 2, 0x80], &[0]),
            command(8, &[0x63, 3, 0x80], &[0]),
            command(8, &[0x63, 0x0d, 8], &[0]),
            command(
                0x8c,
                &[
                    2, 1, 1, 0x31, 0x32, 0x33, 0x40, 1, 0xfe, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36,
                    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1, 0xfe, 0x31,
                    0x32, 0x33, 0x34, 0x35, 0x36, 0, 0,
                ],
                &[
                    mode, 17, 0xd4, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0, 0, 0, 0x30,
                ],
            ),
        ]);
        if mode == 0x01 {
            steps.extend([
                command(0x92, b"Ffm", &[0]),
                command(0x86, &[], b"\0hello"),
                command(0x8e, b"world", &[0x31]),
            ]);
            steps.extend(initialization(&configuration));
        }
        let (script, journal) = Script::new(steps);
        let mut reader = Reader::new(script);
        let result = reader.listen_active_dep(*b"123456", b"Ffm", timeout()?);
        match mode {
            0x01 => {
                let mut target = result?;
                assert_eq!(target.initiator().rate, DepRate::Kbps106);
                let mut request = target.receive(timeout()?)?;
                assert_eq!(request.payload(), b"hello");
                assert!(matches!(
                    request.respond(b"world"),
                    Err(DepError::Transfer {
                        cause: DepTransferCause::Status(0x31),
                        ..
                    })
                ));
                assert!(matches!(
                    target.receive(timeout()?),
                    Err(DepError::SessionUnavailable)
                ));
                target.finish()?;
            }
            0x00 => assert!(matches!(result, Err(DepError::Activation))),
            _ => assert!(matches!(
                result,
                Err(DepError::ActivationRate {
                    expected: DepRate::Kbps106,
                    actual: DepRate::Kbps212
                })
            )),
        }
        assert_eq!(journal.borrow().remaining, 0);
    }
    Ok(())
}

#[test]
fn passive_dep_at_106_kbps_prepares_target_registers_and_restores_parameters()
-> Result<(), Box<dyn Error>> {
    let configuration = ab_config_image();
    let mut steps = initialization(&configuration);
    steps.extend([
        command(8, &[0x63, 0x0b, 0x80], &[0]),
        command(0x32, &[0x82, 8, 2, 8], &[]),
        command(0x12, &[0x18], &[]),
        command(8, &[0x63, 1, 0x7b], &[0]),
        command(8, &[0x63, 2, 0xb0], &[0]),
        command(8, &[0x63, 3, 0xb0], &[0]),
        command(8, &[0x63, 0x0d, 8], &[0]),
        command(
            0x8c,
            &[
                2, 1, 1, 0x31, 0x32, 0x33, 0x40, 1, 0xfe, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1, 0xfe, 0x31, 0x32, 0x33,
                0x34, 0x35, 0x36, 0, 0,
            ],
            &[
                0, 19, 0xd4, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0, 0, 0, 2, 0x46, 0x66,
            ],
        ),
        command(8, &[0x63, 0x0d, 0], &[0]),
        command(8, &[0x63, 1, 0x3b], &[0]),
        command(0x92, &[], &[0]),
    ]);
    steps.extend(initialization(&configuration));
    steps.extend(ab_mode(false));
    steps.extend([idle_receiver(), command(0x4a, &[1, 0], &type_a_response(7))]);
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    let target = reader.listen_passive_dep(*b"123456", &[], timeout()?)?;
    assert_eq!(target.initiator().rate, DepRate::Kbps106);
    target.finish()?;
    let card = reader.poll_type_a(timeout()?)?.ok_or("NFC-A card absent")?;
    assert!(card.observation().ats().is_some());
    let parameters: Vec<Vec<u8>> = journal
        .borrow()
        .requests
        .iter()
        .filter_map(|request| match request {
            Request::Command(0x12, args) => Some(args.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(parameters, [[0x1c], [0x18], [0x1c]]);
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn initialization_restores_reception_setting_left_by_a_212_kbps_target()
-> Result<(), Box<dyn Error>> {
    let configuration = ab_config_image();
    let mut steps = initialization(&configuration);
    steps.extend([
        command(8, &[0x63, 0x0b, 0x80], &[0]),
        command(0x32, &[0x82, 8, 2, 8], &[]),
        command(0x12, &[0x18], &[]),
        command(8, &[0x63, 1, 0x7b], &[0]),
        command(8, &[0x63, 2, 0xb0], &[0]),
        command(8, &[0x63, 3, 0xb0], &[0]),
        command(8, &[0x63, 0x0d, 8], &[0]),
        command(
            0x8c,
            &[
                2, 1, 1, 0x31, 0x32, 0x33, 0x40, 1, 0xfe, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1, 0xfe, 0x31, 0x32, 0x33,
                0x34, 0x35, 0x36, 0, 0,
            ],
            &[0x10, 17, 0xd4, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0, 0, 0, 0],
        ),
        command(0x92, &[], &[0]),
    ]);
    // Finishing the 212 kbps target, then the initiator's own initialization.
    steps.extend(initialization(&configuration));
    steps.extend(initialization(&configuration));
    steps.extend([
        command(0x12, &[0x1c], &[]),
        command(0x32, &[2, 0x0b, 0x0b, 0x0b], &[]),
        command(0x32, &[5, 0, 0, 0], &[]),
        command(
            0x56,
            &[0, 0, 0],
            &[0, 1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0, 0, 0, 8, 0],
        ),
    ]);
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    let target = reader.listen_passive_dep(*b"123456", &[], timeout()?)?;
    assert_eq!(target.initiator().rate, DepRate::Kbps212);
    target.finish()?;
    reader.activate_dep(
        DepActivation {
            mode: DepMode::Passive,
            rate: DepRate::Kbps106,
            nfcid3: None,
            general_bytes: &[],
            node_address: None,
        },
        timeout()?,
    )?;
    let journal = journal.borrow();
    let activation = journal
        .requests
        .iter()
        .position(|request| matches!(request, Request::Command(0x56, _)))
        .ok_or("NFC-DEP activation not sent")?;
    let reception = journal.requests[..activation]
        .iter()
        .rev()
        .find_map(|request| match request {
            Request::Command(8, args) if args.starts_with(&[0x63, 0x0d]) => Some(args.clone()),
            _ => None,
        });
    assert_eq!(reception, Some(vec![0x63, 0x0d, 0]));
    assert_eq!(journal.remaining, 0);
    Ok(())
}

#[test]
fn dep_initiator_uses_meta_chaining_and_retains_partial_failure() -> Result<(), Box<dyn Error>> {
    let configuration = ab_config_image();
    let mut steps = initialization(&configuration);
    let mut first = vec![0x41, 0x31];
    first.extend([0xa5; 251]);
    steps.extend([
        command(0x12, &[0x1d], &[]),
        command(0x32, &[2, 0x0b, 0x0b, 0x0b], &[]),
        command(0x32, &[5, 0, 0, 0], &[]),
        command(
            0x56,
            &[1, 1, 4, 0x46, 0x66, 0x6d],
            &[0, 1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0, 0, 0, 8, 3, 0x46],
        ),
        command(0x40, &first, &[0]),
        command(0x40, &[1, 0xa5, 0xa5], &[0xc0, 0x31, 0xab]),
        command(0x40, &[1], &[0, 0xcd]),
        command(0x40, &[1, 0x31, 0x22], &[0xc0, 0x31, 0xef]),
        command(0x40, &[1], &[0x01]),
    ]);
    steps.extend(initialization(&configuration));
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    let mut link = reader.activate_dep(
        DepActivation {
            mode: DepMode::Active,
            rate: DepRate::Kbps212,
            nfcid3: None,
            general_bytes: b"Ffm",
            node_address: Some(0x31),
        },
        timeout()?,
    )?;
    assert_eq!(link.peer().general_bytes, b"F");
    let reply = link.exchange(&[0xa5; 253])?;
    assert_eq!(reply.node_address, Some(0x31));
    assert_eq!(reply.payload, [0xab, 0xcd]);
    assert!(matches!(
        link.exchange(&[0x22]),
        Err(DepError::Transfer {
            attempted: 1, accepted: 1, received,
            cause: DepTransferCause::Status(1),
        }) if received.payload == [0xef] && received.node_address == Some(0x31)
    ));
    assert!(matches!(
        link.exchange(&[]),
        Err(DepError::SessionUnavailable)
    ));
    link.finish()?;
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn dep_release_is_separate_from_payload_completion_and_rf_off() -> Result<(), Box<dyn Error>> {
    for (response, status) in [
        (vec![1, 0], None),
        (vec![1, 0x29], Some(0x29)),
        (vec![1, 0x31], Some(0x31)),
        (vec![0], None),
    ] {
        let configuration = ab_config_image();
        let mut steps = initialization(&configuration);
        steps.extend([
            command(0x12, &[0x1c], &[]),
            command(0x32, &[2, 0x0b, 0x0b, 0x0b], &[]),
            command(0x32, &[5, 0, 0, 0], &[]),
            command(
                0x56,
                &[1, 1, 0],
                &[0, 1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0, 0, 0, 8, 0],
            ),
            command(0x40, &[1, 0x77], &[0, 0xaa]),
            command(0x52, &[1, 1], &response),
        ]);
        steps.extend(initialization(&configuration));
        let (script, journal) = Script::new(steps);
        let mut reader = Reader::new(script);
        let mut link = reader.activate_dep(
            DepActivation {
                mode: DepMode::Active,
                rate: DepRate::Kbps212,
                nfcid3: None,
                general_bytes: &[],
                node_address: None,
            },
            timeout()?,
        )?;
        assert_eq!(link.exchange(&[0x77])?.payload, [0xaa]);
        match status {
            Some(status) => {
                assert!(matches!(link.release(),Err(DepError::Status(actual)) if actual==status))
            }
            None if response == [1, 0] => link.release()?,
            None => assert!(matches!(link.release(), Err(DepError::Layout))),
        }
        assert!(matches!(link.release(), Err(DepError::SessionUnavailable)));
        assert!(matches!(
            link.exchange(&[0x77]),
            Err(DepError::SessionUnavailable)
        ));
        link.finish()?;
        assert_eq!(journal.borrow().remaining, 0);
    }
    Ok(())
}

#[test]
fn passive_dep_initiator_transport_faults_then_fresh_exchange_at_both_rates()
-> Result<(), Box<dyn Error>> {
    let configuration = ab_config_image();
    for (rate, code) in [(DepRate::Kbps212, 1), (DepRate::Kbps424, 2)] {
        let activate = || {
            let mut steps = initialization(&configuration);
            steps.extend([
                command(0x12, &[0x1c], &[]),
                command(0x32, &[2, 0x0b, 0x0b, 0x0b], &[]),
                command(0x32, &[5, 0, 0, 0], &[]),
                command(
                    0x56,
                    &[0, code, 1, 0, 0xff, 0xff, 0, 0],
                    &[0, 1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0, 0, 0, 8, 0],
                ),
            ]);
            steps
        };
        let activation = DepActivation {
            mode: DepMode::Passive,
            rate,
            nfcid3: None,
            general_bytes: &[],
            node_address: None,
        };
        for fault in 0..6 {
            let mut steps = activate();
            steps.extend([
                command(0x40, &[1, 0x11], &[0, 0x22]),
                command(0x40, &[1, 0x33], &[0, 0x44]),
            ]);
            steps.last_mut().ok_or("missing DEP exchange step")?.answer = match fault {
                0 => Answer::LostAck,
                1 => Answer::SilenceAfterAck,
                2 => Answer::Late(Duration::from_secs(10), vec![0, 0x44]),
                3 => Answer::ReadError(std::io::ErrorKind::NotConnected),
                4 => Answer::Data(vec![0x31]),
                _ => Answer::Data(vec![0, 0x44]),
            };
            if fault == 5 {
                steps.push(command(0x52, &[1, 1], &[1, 0x29]));
            }
            steps.extend(initialization(&configuration));
            steps.extend(checked_stop_steps(&[0; 5]));
            steps.extend(activate());
            steps.extend([
                command(0x40, &[1, 0x55], &[0, 0x66]),
                command(0x52, &[1, 1], &[1, 0]),
            ]);
            steps.extend(initialization(&configuration));
            let (script, journal) = Script::new(steps);
            let mut reader = Reader::new(script);
            let mut link = reader.activate_dep(activation, timeout()?)?;
            assert_eq!(link.exchange(&[0x11])?.payload, [0x22]);
            if fault == 5 {
                assert_eq!(link.exchange(&[0x33])?.payload, [0x44]);
                assert!(matches!(link.release(), Err(DepError::Status(0x29))));
            } else {
                let original = link.exchange(&[0x33]).err().ok_or("expected DEP failure")?;
                if fault == 4 {
                    assert!(matches!(
                        &original,
                        DepError::Transfer {
                            cause: DepTransferCause::Status(0x31),
                            ..
                        }
                    ));
                } else {
                    assert!(matches!(
                        &original,
                        DepError::Transfer {
                            cause: DepTransferCause::Reader(_),
                            ..
                        }
                    ));
                }
            }
            assert!(matches!(
                link.exchange(&[0x33]),
                Err(DepError::SessionUnavailable)
            ));
            assert!(matches!(link.release(), Err(DepError::SessionUnavailable)));
            link.finish()?;
            reader.recover_rf_off_checked()?;
            let mut fresh = reader.activate_dep(activation, timeout()?)?;
            assert_eq!(fresh.exchange(&[0x55])?.payload, [0x66]);
            fresh.release()?;
            fresh.finish()?;
            assert_eq!(journal.borrow().remaining, 0);
        }
    }
    Ok(())
}

// Synthetic transport only. Faults occur in ordinary typed finish, not in
// the separate stop-only API. All commands are from the existing fixtures.
fn failed_dep_finish(configuration: &[u8; 256], fault: usize) -> Result<Vec<Step>, Box<dyn Error>> {
    let mut steps = initialization(configuration);
    match fault {
        0 => {
            steps.truncate(2);
            steps[1].answer = Answer::LostAck;
        }
        1 => {
            steps.truncate(4);
            steps[3].answer = Answer::ReadError(std::io::ErrorKind::NotConnected);
        }
        2 => {
            steps.truncate(4);
            steps[3].answer = Answer::Data(vec![0]);
        }
        _ => steps.last_mut().ok_or("missing stop step")?.answer = Answer::Data(vec![1]),
    }
    Ok(steps)
}

#[test]
fn typed_dep_initiator_release_and_finish_faults_require_independent_recovery()
-> Result<(), Box<dyn Error>> {
    let configuration = ab_config_image();
    for (rate, code) in [(DepRate::Kbps212, 1), (DepRate::Kbps424, 2)] {
        let activate = || {
            let mut steps = initialization(&configuration);
            steps.extend([
                command(0x12, &[0x1c], &[]),
                command(0x32, &[2, 0x0b, 0x0b, 0x0b], &[]),
                command(0x32, &[5, 0, 0, 0], &[]),
                command(
                    0x56,
                    &[0, code, 1, 0, 0xff, 0xff, 0, 0],
                    &[0, 1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0, 0, 0, 8, 0],
                ),
            ]);
            steps
        };
        let activation = DepActivation {
            mode: DepMode::Passive,
            rate,
            nfcid3: None,
            general_bytes: &[],
            node_address: None,
        };
        for fault in 0..4 {
            let mut steps = activate();
            steps.push(command(0x40, &[1, 0x11], &[0, 0x22]));
            let mut release = command(0x52, &[1, 1], &[1, 0]);
            release.answer = match fault {
                0 => Answer::LostAck,
                1 => Answer::SilenceAfterAck,
                2 => Answer::Late(Duration::from_secs(10), vec![1, 0]),
                _ => Answer::Data(vec![1, 0]),
            };
            steps.push(release);
            steps.extend(failed_dep_finish(&configuration, fault)?);
            let mut first_stop = checked_stop_steps(&[0; 5]);
            first_stop.truncate(2);
            first_stop[1].answer = Answer::LostAfterAck;
            steps.extend(first_stop);
            steps.extend(checked_stop_steps(&[0; 5]));
            steps.extend(activate());
            steps.extend([
                command(0x40, &[1, 0x55], &[0, 0x66]),
                command(0x40, &[1, 0x77], &[0, 0x88]),
                command(0x52, &[1, 1], &[1, 0]),
            ]);
            steps.extend(initialization(&configuration));
            let (script, journal) = Script::new(steps);
            let mut reader = Reader::new(script);
            let mut link = reader.activate_dep(activation, timeout()?)?;
            assert_eq!(link.exchange(&[0x11])?.payload, [0x22]);
            let original = link.release();
            assert_eq!(original.is_ok(), fault == 3);
            let sent = journal.borrow().requests.len();
            assert!(matches!(link.release(), Err(DepError::SessionUnavailable)));
            assert!(matches!(
                link.exchange(&[0x11]),
                Err(DepError::SessionUnavailable)
            ));
            assert_eq!(journal.borrow().requests.len(), sent);
            let finish = link.finish().err().ok_or("finish unexpectedly succeeded")?;
            assert!(match fault {
                0 | 1 => matches!(&finish, ReaderError::Transaction(_)),
                _ => matches!(&finish, ReaderError::Response(_)),
            });
            let sent = journal.borrow().requests.len();
            assert!(matches!(reader.rf_off(), Err(ReaderError::NotInitialized)));
            assert_eq!(journal.borrow().requests.len(), sent);
            let failed_stop = reader
                .recover_rf_off_checked()
                .err()
                .ok_or("first stop unexpectedly succeeded")?;
            assert!(matches!(&failed_stop, RfOffVerificationError::Stop(_)));
            assert!(matches!(reader.rf_off(), Err(ReaderError::NotInitialized)));
            reader.recover_rf_off_checked()?;
            let mut fresh = reader.activate_dep(activation, timeout()?)?;
            assert_eq!(fresh.exchange(&[0x55])?.payload, [0x66]);
            assert_eq!(fresh.exchange(&[0x77])?.payload, [0x88]);
            fresh.release()?;
            fresh.finish()?;
            assert_eq!(original.is_ok(), fault == 3);
            assert!(matches!(failed_stop, RfOffVerificationError::Stop(_)));
            let log = journal.borrow();
            assert_eq!(log.remaining, 0);
            assert_eq!(
                log.requests
                    .iter()
                    .filter(|r| matches!(r, Request::Command(0x52, _)))
                    .count(),
                2
            );
        }
    }
    Ok(())
}

#[test]
fn typed_dep_target_abandoned_request_and_failed_finish_leave_no_reuse_authority()
-> Result<(), Box<dyn Error>> {
    let configuration = ab_config_image();
    for mode in [0x10, 0x20] {
        for fault in 0..4 {
            let mut steps = passive_dep_fixture(mode);
            steps.push(command(0x86, &[], &[0, 0x11]));
            // One pending request is deliberately abandoned; no response
            // may be sent using that authority. A separate fault exercises
            // ordinary finish, rather than assuming Drop did cleanup.
            steps.extend(failed_dep_finish(&configuration, fault)?);
            steps.extend(checked_stop_steps(&[0x31, 0, 0, 0, 0]));
            steps.extend(checked_stop_steps(&[0; 5]));
            steps.extend(passive_dep_fixture(mode));
            steps.extend([
                command(0x86, &[], &[0, 0x55]),
                command(0x8e, &[0x66], &[0]),
                command(0x86, &[], &[0, 0x77]),
                command(0x8e, &[0x88], &[0x29]),
            ]);
            steps.extend(initialization(&configuration));
            let (script, journal) = Script::new(steps);
            let mut reader = Reader::new(script);
            let mut target = reader.listen_passive_dep(*b"123456", b"Ffm", timeout()?)?;
            {
                let request = target.receive(timeout()?)?;
                assert_eq!(request.payload(), [0x11]);
            }
            let sent = journal.borrow().requests.len();
            assert!(matches!(
                target.receive(timeout()?),
                Err(DepError::SessionUnavailable)
            ));
            assert_eq!(journal.borrow().requests.len(), sent);
            let finish = target
                .finish()
                .err()
                .ok_or("finish unexpectedly succeeded")?;
            assert!(match fault {
                0 | 1 => matches!(&finish, ReaderError::Transaction(_)),
                _ => matches!(&finish, ReaderError::Response(_)),
            });
            assert!(matches!(reader.rf_off(), Err(ReaderError::NotInitialized)));
            let first = reader
                .recover_rf_off_checked()
                .err()
                .ok_or("expected first non-idle")?;
            assert_eq!(first.first_status(), Some(&[0x31, 0, 0, 0, 0][..]));
            reader.recover_rf_off_checked()?;
            let mut fresh = reader.listen_passive_dep(*b"123456", b"Ffm", timeout()?)?;
            {
                let mut request = fresh.receive(timeout()?)?;
                assert_eq!(request.payload(), [0x55]);
                request.respond(&[0x66])?;
            }
            {
                let mut request = fresh.receive(timeout()?)?;
                assert_eq!(request.payload(), [0x77]);
                assert!(matches!(
                    request.respond_final(&[0x88])?,
                    rcs956::reader::DepFinalResponse::PeerReleaseReported
                ));
            }
            fresh.finish()?;
            assert_eq!(first.first_status(), Some(&[0x31, 0, 0, 0, 0][..]));
            let log = journal.borrow();
            assert_eq!(log.remaining, 0);
            assert_eq!(
                log.requests
                    .iter()
                    .filter(|r| matches!(r, Request::Command(0x8e, _)))
                    .count(),
                2
            );
        }
    }
    Ok(())
}

#[test]
fn initiator_requests_asymmetric_psl_before_publishing_the_link() -> Result<(), Box<dyn Error>> {
    let configuration = ab_config_image();
    let activation = DepActivation {
        mode: DepMode::Active,
        rate: DepRate::Kbps106,
        nfcid3: None,
        general_bytes: &[],
        node_address: None,
    };
    let rates = DepRates {
        transmit: DepRate::Kbps424,
        receive: DepRate::Kbps212,
    };
    for status in [0, 0x27] {
        let mut steps = initialization(&configuration);
        steps.extend([
            command(0x12, &[0x1c], &[]),
            command(0x32, &[2, 0x0b, 0x0b, 0x0b], &[]),
            command(0x32, &[5, 0, 0, 0], &[]),
            command(
                0x56,
                &[1, 0, 0],
                &[0, 1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0, 0, 0, 8, 0],
            ),
            command(0x4e, &[1, 2, 1], &[status]),
        ]);
        if status == 0 {
            steps.extend([
                command(0x40, &[1, 0x55], &[0, 0x66]),
                command(0x52, &[1, 1], &[1, 0]),
            ]);
            steps.extend(initialization(&configuration));
        } else {
            steps.extend(checked_stop_steps(&[0; 5]));
        }
        let (script, journal) = Script::new(steps);
        let mut reader = Reader::new(script);
        let link = reader
            .prepare_dep(activation, timeout()?)?
            .activate_with_psl(rates);
        if status == 0 {
            let mut link = link?;
            assert_eq!(link.exchange(&[0x55])?.payload, [0x66]);
            link.release()?;
            link.finish()?;
        } else {
            assert!(matches!(link, Err(DepError::Status(0x27))));
            reader.recover_rf_off_checked()?;
        }
        assert_eq!(journal.borrow().remaining, 0);
    }
    Ok(())
}

#[test]
fn prepared_dep_can_cancel_before_activation_and_reinitialize() -> Result<(), Box<dyn Error>> {
    let configuration = ab_config_image();
    for (rate, code) in [(DepRate::Kbps212, 1), (DepRate::Kbps424, 2)] {
        let prepare = || {
            let mut steps = initialization(&configuration);
            steps.extend([
                command(0x12, &[0x1c], &[]),
                command(0x32, &[2, 0x0b, 0x0b, 0x0b], &[]),
                command(0x32, &[5, 0, 0, 0], &[]),
            ]);
            steps
        };
        let activation = DepActivation {
            mode: DepMode::Passive,
            rate,
            nfcid3: None,
            general_bytes: &[],
            node_address: None,
        };
        let mut steps = prepare();
        steps.extend(checked_stop_steps(&[0; 5]).into_iter().take(4));
        steps.extend(checked_stop_steps(&[0; 5]));
        steps.extend(prepare());
        steps.extend([
            command(
                0x56,
                &[0, code, 1, 0, 0xff, 0xff, 0, 0],
                &[0, 1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0, 0, 0, 8, 0],
            ),
            command(0x40, &[1, 0x55], &[0, 0x66]),
            command(0x52, &[1, 1], &[1, 0]),
        ]);
        steps.extend(initialization(&configuration));
        let (script, journal) = Script::new(steps);
        let mut reader = Reader::new(script);
        reader.prepare_dep(activation, timeout()?)?.cancel()?;
        reader.recover_rf_off_checked()?;
        let prepared = reader.prepare_dep(activation, timeout()?)?;
        let mut fresh = prepared.activate()?;
        assert_eq!(fresh.exchange(&[0x55])?.payload, [0x66]);
        fresh.release()?;
        fresh.finish()?;
        assert_eq!(journal.borrow().remaining, 0);
    }
    Ok(())
}

#[test]
fn prepared_dep_faults_require_explicit_recovery_before_fresh_activation()
-> Result<(), Box<dyn Error>> {
    let configuration = ab_config_image();
    for (rate, code) in [(DepRate::Kbps212, 1), (DepRate::Kbps424, 2)] {
        let prepare = || {
            let mut steps = initialization(&configuration);
            steps.extend([
                command(0x12, &[0x1c], &[]),
                command(0x32, &[2, 0x0b, 0x0b, 0x0b], &[]),
                command(0x32, &[5, 0, 0, 0], &[]),
            ]);
            steps
        };
        let activate = || {
            command(
                0x56,
                &[0, code, 1, 0, 0xff, 0xff, 0, 0],
                &[0, 1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0, 0, 0, 8, 0],
            )
        };
        let activation = DepActivation {
            mode: DepMode::Passive,
            rate,
            nfcid3: None,
            general_bytes: &[],
            node_address: None,
        };
        // Abandoned preparation, activation ACK/response loss/late/disconnect,
        // firmware rejection and malformed reply, then cancel Reset/RF-off failure.
        for fault in 0..9 {
            let mut steps = prepare();
            match fault {
                0 => {}
                1..=6 => {
                    let mut step = activate();
                    step.answer = match fault {
                        1 => Answer::LostAck,
                        2 => Answer::LostAfterAck,
                        3 => Answer::Late(Duration::from_secs(10), vec![0, 1]),
                        4 => Answer::ReadError(std::io::ErrorKind::NotConnected),
                        5 => Answer::Data(vec![0x31]),
                        _ => Answer::Data(vec![0, 1]),
                    };
                    steps.push(step);
                }
                7 => {
                    let mut cancel = checked_stop_steps(&[0; 5]);
                    cancel.truncate(2);
                    cancel[1].answer = Answer::LostAck;
                    steps.extend(cancel);
                }
                _ => {
                    let mut cancel = checked_stop_steps(&[0; 5]);
                    cancel.truncate(4);
                    cancel[3].answer = Answer::LostAfterAck;
                    steps.extend(cancel);
                }
            }
            // A first failed recovery must not send RF-off after failed Reset.
            let mut failed_recovery = checked_stop_steps(&[0; 5]);
            failed_recovery.truncate(2);
            failed_recovery[1].answer = Answer::LostAfterAck;
            steps.extend(failed_recovery);
            steps.extend(checked_stop_steps(&[0; 5]));
            // A separate reinitialization failure cannot authorize activation.
            let mut failed_prepare = prepare();
            failed_prepare.truncate(2);
            failed_prepare[1].answer = Answer::LostAck;
            steps.extend(failed_prepare);
            steps.extend(checked_stop_steps(&[0; 5]));
            steps.extend(prepare());
            steps.extend([
                activate(),
                command(0x40, &[1, 0x55], &[0, 0x66]),
                command(0x40, &[1, 0x77], &[0, 0x88]),
                command(0x52, &[1, 1], &[1, 0]),
            ]);
            steps.extend(initialization(&configuration));
            let (script, journal) = Script::new(steps);
            let mut reader = Reader::new(script);
            let mut original = None;
            {
                let prepared = reader.prepare_dep(activation, timeout()?)?;
                match fault {
                    0 => {
                        let _abandoned = prepared;
                    }
                    1..=6 => {
                        let error = prepared
                            .activate()
                            .err()
                            .ok_or("expected activation failure")?;
                        assert!(match fault {
                            5 => matches!(&error, DepError::Status(0x31)),
                            6 => matches!(&error, DepError::Activation),
                            _ => matches!(&error, DepError::Reader(_)),
                        });
                        original = Some(error);
                    }
                    _ => {
                        let error = prepared
                            .cancel()
                            .err()
                            .ok_or("expected cancellation failure")?;
                        original = Some(DepError::Reader(error));
                    }
                }
            }
            assert!(matches!(reader.rf_off(), Err(ReaderError::NotInitialized)));
            assert!(reader.recover_rf_off_checked().is_err());
            assert!(matches!(reader.rf_off(), Err(ReaderError::NotInitialized)));
            reader.recover_rf_off_checked()?;
            assert!(reader.prepare_dep(activation, timeout()?).is_err());
            assert!(matches!(reader.rf_off(), Err(ReaderError::NotInitialized)));
            reader.recover_rf_off_checked()?;
            let mut fresh = reader.prepare_dep(activation, timeout()?)?.activate()?;
            assert_eq!(fresh.exchange(&[0x55])?.payload, [0x66]);
            assert_eq!(fresh.exchange(&[0x77])?.payload, [0x88]);
            fresh.release()?;
            fresh.finish()?;
            assert_eq!(original.is_some(), fault != 0);
            let log = journal.borrow();
            assert_eq!(log.remaining, 0);
            let activations = log
                .requests
                .iter()
                .filter(|request| matches!(request, Request::Command(0x56, _)))
                .count();
            assert_eq!(activations, if (1..=6).contains(&fault) { 2 } else { 1 });
        }
    }
    Ok(())
}

#[test]
fn dep_initiator_transfers_252_byte_groups_in_both_directions() -> Result<(), Box<dyn Error>> {
    let configuration = ab_config_image();
    let mut steps = initialization(&configuration);
    steps.extend([
        command(0x12, &[0x1c], &[]),
        command(0x32, &[2, 0x0b, 0x0b, 0x0b], &[]),
        command(0x32, &[5, 0, 0, 0], &[]),
        command(
            0x56,
            &[1, 1, 0],
            &[0, 1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0, 0, 0, 8, 0],
        ),
    ]);
    let mut outgoing = Vec::new();
    let mut incoming = Vec::new();
    for index in 0..8 {
        let mut fragment = vec![0x41];
        fragment.extend([index; 252]);
        steps.push(command(0x40, &fragment, &[0]));
        outgoing.extend([index; 252]);
    }
    let mut tail = vec![0x01];
    tail.extend([8; 32]);
    outgoing.extend([8; 32]);
    for index in 0..8 {
        let mut response = vec![0x40];
        response.extend([0xa0 + index; 252]);
        let command_data = if index == 0 { tail.as_slice() } else { &[1] };
        steps.push(command(0x40, command_data, &response));
        incoming.extend([0xa0 + index; 252]);
    }
    let mut response = vec![0];
    response.extend([0xa8; 32]);
    steps.push(command(0x40, &[1], &response));
    steps.push(command(0x40, &[1, 0x77], &[0, 0xaa]));
    incoming.extend([0xa8; 32]);
    steps.extend(initialization(&configuration));
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    let mut link = reader.activate_dep(
        DepActivation {
            mode: DepMode::Active,
            rate: DepRate::Kbps212,
            nfcid3: None,
            general_bytes: &[],
            node_address: None,
        },
        timeout()?,
    )?;
    assert_eq!(link.exchange(&outgoing)?.payload, incoming);
    assert_eq!(link.exchange(&[0x77])?.payload, [0xaa]);
    link.finish()?;
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn type_a_timeout_applies_the_official_500ms_selector_before_exchange() -> Result<(), Box<dyn Error>>
{
    let mut steps = initialization(&ab_config_image());
    steps.extend(ab_mode(false));
    steps.push(idle_receiver());
    steps.push(command(0x4a, &[1, 0], &type_a_response(7)));
    steps.push(command(0x32, &[2, 0x0b, 0x0b, 0x0e], &[]));
    steps.push(command(0x40, &[7, 0, 0xa4, 4, 0], &[0, 0x90, 0]));
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    reader.initialize()?;
    let wait = RfTimeout::new(Duration::from_millis(500))?;
    let mut card = reader
        .poll_type_a(wait)?
        .ok_or("expected NFC-A card")?
        .into_raw();
    assert_eq!(card.exchange(&[0, 0xa4, 4, 0])?.data, [0x90, 0]);
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn type_a_apdu_host_wait_covers_the_reader_iso_dep_bound() -> Result<(), Box<dyn Error>> {
    // FWI 12: 4 FWT + 2 FWT (FWI 14) = 14.85 s; the host adds one second.
    let mut activation = type_a_response(7);
    activation[12] = 0xc0;
    for (delay, completes) in [
        (Duration::from_secs(12), true),
        (Duration::from_secs(16), false),
    ] {
        let mut steps = initialization(&ab_config_image());
        steps.extend(ab_mode(false));
        steps.push(idle_receiver());
        steps.push(command(0x4a, &[1, 0], &activation));
        steps.push(command(0x1c, &[0x80, 0xdb, 5], &[]));
        steps.push(Step {
            request: Request::Command(0x40, vec![7, 0, 0xa4, 4, 0]),
            answer: Answer::Late(delay, vec![0, 0x90, 0]),
        });
        let (script, journal) = Script::new(steps);
        let mut reader = Reader::new(script);
        reader.initialize()?;
        let mut card = reader
            .poll_type_a(timeout()?)?
            .ok_or("expected NFC-A card")?;
        assert_eq!(
            card.observation().ats().map(|ats| ats.fwi().get()),
            Some(12)
        );
        let result = card.exchange_apdu(&[0, 0xa4, 4, 0]);
        if completes {
            assert_eq!(result?, [0x90, 0]);
        } else {
            assert!(matches!(
                result,
                Err(ApduError {
                    cause: ApduCause::Exchange(ReaderError::Transaction(TransactionError {
                        progress: Progress::Acknowledged,
                        failure: Failure::Deadline,
                    })),
                    ..
                })
            ));
        }
        assert_eq!(journal.borrow().remaining, 0);
    }
    Ok(())
}

#[test]
fn type_a_quantized_timer_and_selector_cache_have_independent_lifetimes()
-> Result<(), Box<dyn Error>> {
    let two_second_mode = || {
        let mut setup = ab_mode(false);
        setup[0] = command(0x1c, &[0x80, 0xc7, 0], &[]);
        setup
    };
    let mut steps = initialization(&ab_config_image());
    steps.extend(two_second_mode());
    steps.push(idle_receiver());
    steps.push(command(0x4a, &[1, 0], &type_a_response(7)));
    steps.push(command(0x32, &[2, 0x0b, 0x0b, 0x10], &[]));
    steps.push(command(0x1c, &[0x80, 0x8f, 1], &[]));
    steps.push(command(0x40, &[7, 0xa4], &[0, 0x90, 0]));
    steps.push(command(0x40, &[7, 0xb0], &[0, 0x90, 0]));
    // Selecting after raw commands cycles the field and restores the polling
    // timer. The raw command then restores the effective quantized timer; the
    // successfully applied 32/02 selector is still valid.
    steps.push(command(0x32, &[1, 0], &[]));
    steps.extend(two_second_mode());
    steps.push(idle_receiver());
    steps.push(command(0x4a, &[1, 0], &type_a_response(9)));
    steps.push(command(0x1c, &[0x80, 0x8f, 1], &[]));
    steps.push(command(0x40, &[9, 0xa4], &[0, 0x90, 0]));
    // A different timing step changes 32/02. RF-off retains that independent
    // setting; reset must invalidate it even if the next requested step matches.
    steps.push(command(0x32, &[1, 0], &[]));
    steps.extend(ab_mode(false));
    steps.push(idle_receiver());
    steps.push(command(0x4a, &[1, 0], &type_a_response(5)));
    steps.push(command(0x32, &[2, 0x0b, 0x0b, 0x0e], &[]));
    steps.push(command(0x40, &[5, 0xa4], &[0, 0x90, 0]));
    steps.push(command(0x32, &[1, 0], &[]));
    steps.extend(ab_mode(false));
    steps.push(idle_receiver());
    steps.push(command(0x4a, &[1, 0], &type_a_response(6)));
    steps.push(command(0x40, &[6, 0xa4], &[0, 0x90, 0]));
    // Reset revokes the selector; a later activation must program it again.
    steps.extend(initialization(&ab_config_image()));
    steps.extend(ab_mode(false));
    steps.push(idle_receiver());
    steps.push(command(0x4a, &[1, 0], &type_a_response(3)));
    steps.push(command(0x32, &[2, 0x0b, 0x0b, 0x0e], &[]));
    steps.push(command(0x40, &[3, 0xa4], &[0, 0x90, 0]));
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    reader.initialize()?;
    let wait = RfTimeout::new(Duration::from_secs(2))?;
    {
        let mut card = reader
            .poll_type_a(wait)?
            .ok_or("expected NFC-A card")?
            .into_raw();
        card.exchange(&[0xa4])?;
        card.exchange(&[0xb0])?;
    }
    reader
        .poll_type_a(wait)?
        .ok_or("expected NFC-A card")?
        .into_raw()
        .exchange(&[0xa4])?;
    let short_wait = RfTimeout::new(Duration::from_millis(500))?;
    reader
        .poll_type_a(short_wait)?
        .ok_or("expected NFC-A card")?
        .into_raw()
        .exchange(&[0xa4])?;
    reader.rf_off()?;
    reader
        .poll_type_a(short_wait)?
        .ok_or("expected NFC-A card")?
        .into_raw()
        .exchange(&[0xa4])?;
    reader.initialize()?;
    reader
        .poll_type_a(short_wait)?
        .ok_or("expected NFC-A card")?
        .into_raw()
        .exchange(&[0xa4])?;
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn type_a_failures_distinguish_timing_setup_from_card_exchange() -> Result<(), Box<dyn Error>> {
    for lost_command in [0x32, 0x1c, 0x40] {
        let mut steps = initialization(&ab_config_image());
        let mut setup = ab_mode(false);
        setup[0] = command(0x1c, &[0x80, 0xc7, 0], &[]);
        steps.extend(setup);
        steps.push(idle_receiver());
        steps.push(command(0x4a, &[1, 0], &type_a_response(7)));
        let selector = [2, 0x0b, 0x0b, 0x10];
        let timer = [0x80, 0x8f, 1];
        let args = match lost_command {
            0x32 => selector.to_vec(),
            0x1c => {
                steps.push(command(0x32, &selector, &[]));
                timer.to_vec()
            }
            _ => {
                steps.push(command(0x32, &selector, &[]));
                steps.push(command(0x1c, &timer, &[]));
                vec![7, 0xa4]
            }
        };
        let request = Request::Command(lost_command, args);
        steps.push(Step {
            request: request.clone(),
            answer: Answer::LostAfterAck,
        });
        let (script, journal) = Script::new(steps);
        let mut reader = Reader::new(script);
        reader.initialize()?;
        let mut card = reader
            .poll_type_a(RfTimeout::new(Duration::from_secs(2))?)?
            .ok_or("expected NFC-A card")?
            .into_raw();
        let result = card.exchange(&[0xa4]);
        let error = match result {
            Err(TargetExchangeError::Exchange(error)) if lost_command == 0x40 => error,
            Err(TargetExchangeError::Preparation(error)) if lost_command != 0x40 => error,
            other => {
                return Err(
                    format!("unexpected error phase for {lost_command:02x}: {other:?}").into(),
                );
            }
        };
        assert!(matches!(
            error,
            ReaderError::Transaction(TransactionError {
                progress: Progress::Acknowledged,
                ..
            })
        ));
        assert_eq!(journal.borrow().requests.last(), Some(&request));
        let count = journal.borrow().requests.len();
        assert!(matches!(
            card.exchange(&[0xa4]),
            Err(TargetExchangeError::SessionInvalid)
        ));
        assert_eq!(journal.borrow().requests.len(), count);
        assert_eq!(journal.borrow().remaining, 0);
    }
    Ok(())
}

#[test]
fn felica_target_listens_right_after_reset_and_streams_packets() -> Result<(), Box<dyn Error>> {
    let configuration = config_image();
    let mut steps = initialization(&configuration);
    let mut args = vec![0, 0, 1, 1, 2, 3, 0];
    args.extend([2, 0xfe, 1, 2, 3, 4, 5, 6]);
    args.extend([0, 0x22, 3, 3, 3, 3, 3, 3, 0x12, 0xfc]);
    args.extend([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0x55]);
    steps.extend([
        command(0x8c, &args, &[0x22, 3, 0xaa, 1]),
        command(0x90, &[3, 0xab, 2], &[0]),
        command(0x88, &[], &[0, 2, 0xbc]),
    ]);
    steps.extend(initialization(&configuration));
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    let listen = FelicaListen {
        idm: Idm::new([2, 0xfe, 1, 2, 3, 4, 5, 6]),
        pmm: [0, 0x22, 3, 3, 3, 3, 3, 3],
        system_code: 0x12fc,
    };
    let mut activation = reader.listen_felica(listen, timeout()?)?;
    assert_eq!(activation.packet, [3, 0xaa, 1]);
    assert_eq!(activation.link.role(), FelicaRole::Target);
    assert_eq!(activation.link.rate(), BitRate::Kbps424);
    activation.link.send(&[3, 0xab, 2])?;
    assert_eq!(activation.link.receive(timeout()?)?, Some(vec![2, 0xbc]));
    activation.link.finish()?;
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn polled_felica_card_becomes_a_link_without_a_reader_command() -> Result<(), Box<dyn Error>> {
    let configuration = config_image();
    let mut steps = initialization(&configuration);
    steps.extend(mode_configuration());
    steps.extend([
        idle_receiver(),
        command(0x4a, &[1, 1, 0, 0x12, 0x34, 1, 0], &poll_response()),
        command(0xa0, &[0xc8, 0, 2, 0xaa], &[0, 2, 0xab]),
    ]);
    steps.extend(initialization(&configuration));
    let (script, journal) = Script::new(steps);
    let mut reader = Reader::new(script);
    reader.initialize()?;
    let card = reader
        .poll_felica(BitRate::Kbps212, poll_request()?, timeout()?)?
        .ok_or("FeliCa card absent")?;
    let mut link = card.into_link();
    assert_eq!(link.role(), FelicaRole::Initiator);
    assert_eq!(link.rate(), BitRate::Kbps212);
    assert_eq!(
        link.send_receive(&[2, 0xaa], timeout()?)?,
        Some(vec![2, 0xab])
    );
    link.finish()?;
    assert_eq!(journal.borrow().remaining, 0);
    Ok(())
}

#[test]
fn felica_target_field_loss_revokes_link_and_requires_fresh_initialization()
-> Result<(), Box<dyn Error>> {
    let configuration = config_image();
    for status in [0x29, 0x31] {
        let mut steps = initialization(&configuration);
        let mut args = vec![0, 0, 1, 1, 2, 3, 0];
        args.extend([2, 0xfe, 1, 2, 3, 4, 5, 6]);
        args.extend([0, 0x22, 3, 3, 3, 3, 3, 3, 0x12, 0xfc]);
        args.extend([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0x55]);
        steps.extend([
            command(0x8c, &args, &[0x22, 3, 0xaa, 1]),
            command(0x90, &[3, 0xab, 2], &[0]),
            command(0x88, &[], &[status]),
        ]);
        steps.extend(initialization(&configuration));
        steps.extend(initialization(&configuration));
        steps.extend([
            command(0x8c, &args, &[0x22, 3, 0xaa, 3]),
            command(0x90, &[3, 0xab, 4], &[0]),
        ]);
        steps.extend(initialization(&configuration));
        let (script, journal) = Script::new(steps);
        let mut reader = Reader::new(script);
        let mut activation = reader.listen_felica(
            FelicaListen {
                idm: Idm::new([2, 0xfe, 1, 2, 3, 4, 5, 6]),
                pmm: [0, 0x22, 3, 3, 3, 3, 3, 3],
                system_code: 0x12fc,
            },
            timeout()?,
        )?;
        activation.link.send(&[3, 0xab, 2])?;
        assert!(
            matches!(activation.link.receive(timeout()?), Err(ReaderError::RfStatus(s)) if s == status)
        );
        let count = journal.borrow().requests.len();
        assert!(matches!(
            activation.link.receive(timeout()?),
            Err(ReaderError::NotInitialized)
        ));
        assert!(matches!(
            activation.link.send(&[2, 0xab]),
            Err(ReaderError::NotInitialized)
        ));
        assert_eq!(journal.borrow().requests.len(), count);
        activation.link.finish()?;
        let mut fresh = reader.listen_felica(
            FelicaListen {
                idm: Idm::new([2, 0xfe, 1, 2, 3, 4, 5, 6]),
                pmm: [0, 0x22, 3, 3, 3, 3, 3, 3],
                system_code: 0x12fc,
            },
            timeout()?,
        )?;
        fresh.link.send(&[3, 0xab, 4])?;
        fresh.link.finish()?;
        assert_eq!(journal.borrow().remaining, 0);
    }
    Ok(())
}

#[test]
fn felica_stream_rejects_flagged_or_contradictory_timeout_at_both_rates()
-> Result<(), Box<dyn Error>> {
    // A bounded, exact [01] receive-only wait remains supported for FALP.
    // In contrast, a flagged timeout or an incomplete/flagged packet is
    // not a complete response, even if its embedded length is valid.
    let listen = FelicaListen {
        idm: Idm::new([2, 0xfe, 1, 2, 3, 4, 5, 6]),
        pmm: [0, 0x22, 3, 3, 3, 3, 3, 3],
        system_code: 0x12fc,
    };
    let mut args = vec![0, 0, 1, 1, 2, 3, 0];
    args.extend_from_slice(listen.idm.as_bytes());
    args.extend(listen.pmm);
    args.extend(listen.system_code.to_be_bytes());
    args.extend([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0x55]);
    for (rate, selector, mode) in [(BitRate::Kbps212, 1, 0x12), (BitRate::Kbps424, 2, 0x22)] {
        for reply in [
            vec![1, 2, 0xbc],
            vec![0x41],
            vec![0x40, 2, 0xbc],
            vec![0x80, 2, 0xbc],
        ] {
            let status = reply[0];
            for target in [false, true] {
                let mut steps = initialization(&config_image());
                if target {
                    steps.push(command(0x8c, &args, &[mode, 2, 0xaa]));
                    steps.extend([command(0x88, &[], &[1]), command(0x88, &[], &reply)]);
                } else {
                    steps.extend(mode_configuration());
                    steps.extend([
                        idle_receiver(),
                        command(0x4a, &[1, selector, 0, 0x12, 0x34, 1, 0], &poll_response()),
                        command(0xa0, &[0xc8, 0], &[1]),
                        command(0xa0, &[0xc8, 0, 2, 0xab], &reply),
                    ]);
                }
                steps.extend(initialization(&config_image()));
                let (script, journal) = Script::new(steps);
                let mut reader = Reader::new(script);
                let mut link = if target {
                    reader.listen_felica(listen, timeout()?)?.link
                } else {
                    reader.initialize()?;
                    reader
                        .poll_felica(rate, poll_request()?, timeout()?)?
                        .ok_or("selected card")?
                        .into_link()
                };
                assert_eq!(link.rate(), rate);
                assert_eq!(link.receive(timeout()?)?, None);
                let failure = if target {
                    link.receive(timeout()?)
                } else {
                    link.send_receive(&[2, 0xab], timeout()?)
                };
                assert!(matches!(failure, Err(ReaderError::RfStatus(s)) if s == status));
                let count = journal.borrow().requests.len();
                assert!(matches!(
                    link.receive(timeout()?),
                    Err(ReaderError::NotInitialized)
                ));
                assert!(matches!(
                    link.send(&[2, 0xaa]),
                    Err(ReaderError::NotInitialized)
                ));
                assert_eq!(journal.borrow().requests.len(), count);
                link.finish()?;
                assert_eq!(journal.borrow().remaining, 0);
            }
        }
    }
    Ok(())
}

#[test]
fn felica_send_only_accepts_only_exact_timeout_reply() -> Result<(), Box<dyn Error>> {
    for (rate, selector) in [(BitRate::Kbps212, 1), (BitRate::Kbps424, 2)] {
        for reply in [
            vec![1],
            vec![1, 2, 0xaa],
            vec![0x41],
            vec![0x40, 2, 0xaa],
            vec![0],
            vec![0, 2, 0xaa],
        ] {
            let mut steps = initialization(&config_image());
            steps.extend(mode_configuration());
            steps.extend([
                idle_receiver(),
                command(0x4a, &[1, selector, 0, 0x12, 0x34, 1, 0], &poll_response()),
                command(0xa0, &[0, 0, 2, 0xaa], &reply),
            ]);
            if reply == [1] {
                steps.push(command(0xa0, &[0xc8, 0], &[0, 2, 0xbb]));
            }
            steps.extend(initialization(&config_image()));
            let (script, journal) = Script::new(steps);
            let mut reader = Reader::new(script);
            reader.initialize()?;
            let mut link = reader
                .poll_felica(rate, poll_request()?, timeout()?)?
                .ok_or("selected card")?
                .into_link();
            let result = link.send(&[2, 0xaa]);
            if reply == [1] {
                result?;
                assert_eq!(link.receive(timeout()?)?, Some(vec![2, 0xbb]));
            } else {
                assert!(result.is_err());
                let count = journal.borrow().requests.len();
                assert!(matches!(
                    link.receive(timeout()?),
                    Err(ReaderError::NotInitialized)
                ));
                assert_eq!(journal.borrow().requests.len(), count);
            }
            link.finish()?;
            assert_eq!(journal.borrow().remaining, 0);
        }
    }
    Ok(())
}
