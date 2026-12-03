use super::{BitRate, Error, Field, RF_MARGIN, Reader, State};
use crate::{transport::Transport, wire};
use alloc::vec::Vec;
use core::{mem, time::Duration};
use felica_packet::{Idm, PollRequest, PollResponse, validate_length};
use iso14443::nfca::{self, PassiveTarget, PassiveTargetReader, TargetEvent};

mod dep;
pub use dep::{DepTargetEvent, PassiveDepTarget};

const EXCHANGE: u8 = 0x48;
const AUTO_REPLY: u8 = 0x44;
const AUTO_REPLY_MAX_PACKET: u8 = 0x30;
const RECEIVE_TIMEOUT: u32 = 0x80;
const FIELD_OFF: u32 = 0x400;
const HEADER_BYTES: usize = 33;
const MAX_RESPONSE_BYTES: usize = wire::MAX_LENGTH - HEADER_BYTES - 2;
/// TgSetProtocol pairs of every passive target configuration.
const TARGET_PROTOCOL: [u8; 6] = [0, 1, 1, 1, 2, 7];
/// Request data that a [`PollingResponder::Host`] target returns for request
/// code `02`: 212 kbps (bit 0), 424 kbps (bit 1) and automatic rate
/// switching (bit 7).
const DUAL_RATE: [u8; 2] = [0x00, 0x83];

/// Finite wait for a passive target to receive an initiator command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TargetWait(u16);

impl TargetWait {
    /// Round a positive duration up to milliseconds. The last wire value
    /// is reserved for an unbounded wait.
    pub fn new(duration: Duration) -> Option<Self> {
        let units = duration.as_nanos().div_ceil(1_000_000);
        u16::try_from(units)
            .ok()
            .filter(|units| *units != 0 && *units != u16::MAX)
            .map(Self)
    }

    /// The wait after rounding.
    pub fn duration(self) -> Duration {
        Duration::from_millis(u64::from(self.0))
    }
}

/// Passive NFC-A target with a four-byte UID and no ISO-DEP.
#[derive(Debug)]
pub struct TypeATarget<'r, T: Transport> {
    link: TargetLink<'r, T>,
    uid: [u8; 4],
}

/// Passive NFC-A target that advertises ISO-DEP. The host handles RATS
/// and the subsequent block protocol.
#[derive(Debug)]
pub struct IsoDepATarget<'r, T: Transport> {
    link: TargetLink<'r, T>,
    uid: [u8; 4],
}

/// Who answers the Polling that activates a passive FeliCa target.
///
/// After activation, packets arrive at the rate the initiator uses, 212 or
/// 424 kbps, and replies go out at the rate of the packet they answer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PollingResponder {
    /// The reader answers the first Polling after the field comes on, with
    /// no request data for request code `02`, so initiators that switch on
    /// that data stay at 212 kbps. Configured for 424 kbps, it also answers a
    /// Polling sent at 212 kbps; configured for 212 kbps, it does not answer
    /// one sent at 424 kbps. Later Polling commands reach the host.
    Reader(BitRate),
    /// The host answers every Polling that selects the target's system,
    /// without waiting for a time slot, and receives at 212 kbps. Request
    /// code `01` returns the system code. Request code `02` advertises
    /// 212 kbps, 424 kbps and automatic switching; the target then receives
    /// at 424 kbps until the field goes off. The answer leaves later than
    /// the reader's, which an initiator with a short Polling wait may miss.
    Host,
}

/// Passive FeliCa target. Polling is answered as its [`PollingResponder`]
/// selects; the host receives the other packets.
#[derive(Debug)]
pub struct FelicaTarget<'r, T: Transport>(TargetLink<'r, T>);

/// Passive FeliCa target with one exact request and response pair registered
/// in the reader. Matching packets receive the fixed response in firmware.
#[derive(Debug)]
pub struct FelicaAutoTarget<'r, T: Transport>(TargetLink<'r, T>);

/// Exact FeliCa request and response, including their packet length bytes.
#[derive(Clone, Copy, Debug)]
pub struct FelicaAutoReply<'a> {
    /// Packet that must match byte for byte at the configured rate.
    pub request: &'a [u8],
    /// Fixed response to the matching packet.
    pub response: &'a [u8],
}

/// Result of waiting for a registered FeliCa response or a host command.
#[derive(Debug)]
pub enum AutoReplyEvent<C> {
    /// Firmware reported that the matching rule answered and ended the wait.
    /// The initiator must independently verify receipt.
    Responded,
    /// An unmatched packet that can still be answered by the host.
    Command(C),
    /// No packet arrived within the receive window.
    Silence,
    /// The initiator's RF field went away.
    FieldOff,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReplyMode {
    Host,
    Registered,
}

/// Initiator command and one opportunity to reply. Dropping it sends nothing.
#[derive(Debug)]
pub struct TargetCommand<'a, 'r, T: Transport> {
    link: &'a mut TargetLink<'r, T>,
    data: Vec<u8>,
    follow_up_wait: TargetWait,
}

#[derive(Debug)]
enum TargetState {
    WaitingForActivation,
    Activated { pending: Option<Vec<u8>> },
    Revoked,
}

#[derive(Clone, Copy, Debug)]
enum Radio {
    TypeA,
    /// The reader answers the activation Polling.
    FelicaReader(BitRate),
    /// The host answers Polling for `system`; the reader receives at
    /// `listening`.
    FelicaHost {
        system: u16,
        idm: Idm,
        pmm: [u8; 8],
        listening: BitRate,
    },
}

impl Radio {
    /// TgSetRF code of the current configuration.
    const fn code(self) -> u8 {
        match self {
            Self::TypeA => 0x0b,
            Self::FelicaReader(rate)
            | Self::FelicaHost {
                listening: rate, ..
            } => felica_code(rate),
        }
    }

    const fn is_felica(self) -> bool {
        !matches!(self, Self::TypeA)
    }

    /// Whether a frame reported with this TgCommRF mode belongs to the radio.
    const fn admits(self, mode: u8) -> bool {
        match self {
            Self::TypeA => mode == 0x0b,
            Self::FelicaReader(_) | Self::FelicaHost { .. } => {
                mode == felica_code(BitRate::Kbps212) || mode == felica_code(BitRate::Kbps424)
            }
        }
    }

    /// Whether the reader answers activation itself (MDAA).
    const fn reader_activates(self) -> bool {
        !matches!(self, Self::FelicaHost { .. })
    }
}

const fn felica_code(rate: BitRate) -> u8 {
    match rate {
        BitRate::Kbps212 => 0x0c,
        BitRate::Kbps424 => 0x0d,
    }
}

#[derive(Debug)]
struct TargetLink<'r, T: Transport> {
    reader: &'r mut Reader<T>,
    radio: Radio,
    activation: [u8; 24],
    has_activation_status: bool,
    state: TargetState,
}

impl<T: Transport> Reader<T> {
    /// Prepare a passive NFC-A target at 106 kbps and wait for its first
    /// command. The UID is `08` followed by the supplied suffix.
    /// If the reader first reports a prior field loss, rearming uses a
    /// second receive with the same per-command wait.
    ///
    /// # Errors
    ///
    /// No initiator command within the wait is [`Error::NoInitiator`], and a
    /// field loss after rearming is [`Error::TargetFieldOff`].
    pub fn listen_type_a(
        &mut self,
        suffix: [u8; 3],
        wait: TargetWait,
    ) -> Result<TypeATarget<'_, T>, Error<T::Error>> {
        let [a, b, c] = suffix;
        let mut link = self.prepare_type_a(suffix, 0)?;
        let mut event = link.receive(wait)?;
        if matches!(event, TargetEvent::FieldOff) {
            // The chip can report a previous field loss immediately on
            // entry. Rearm before waiting for the first initiator.
            event = link.receive(wait)?;
        }
        let first = match event {
            TargetEvent::Command(first) => first,
            TargetEvent::Silence => return Err(Error::NoInitiator),
            TargetEvent::FieldOff => return Err(Error::TargetFieldOff),
        };
        link.state = TargetState::Activated {
            pending: Some(first),
        };
        Ok(TypeATarget {
            link,
            uid: [8, a, b, c],
        })
    }

    /// Configure passive NFC-A at 106 kbps with ISO-DEP advertised. Call
    /// [IsoDepATarget::receive] to start listening for RATS.
    pub fn listen_iso_dep_a(
        &mut self,
        suffix: [u8; 3],
    ) -> Result<IsoDepATarget<'_, T>, Error<T::Error>> {
        let [a, b, c] = suffix;
        Ok(IsoDepATarget {
            link: self.prepare_type_a(suffix, 0x20)?,
            uid: [8, a, b, c],
        })
    }

    /// Configure a passive FeliCa target. Call [FelicaTarget::receive] to
    /// begin listening. The caller supplies the advertised identity.
    pub fn listen_felica(
        &mut self,
        activation: PollingResponder,
        idm: Idm,
        pmm: [u8; 8],
        system: u16,
    ) -> Result<FelicaTarget<'_, T>, Error<T::Error>> {
        let mut parameters = [0; 24];
        parameters[6..14].copy_from_slice(idm.as_bytes());
        parameters[14..22].copy_from_slice(&pmm);
        parameters[22..].copy_from_slice(&system.to_be_bytes());
        let radio = match activation {
            PollingResponder::Reader(rate) => Radio::FelicaReader(rate),
            PollingResponder::Host => Radio::FelicaHost {
                system,
                idm,
                pmm,
                listening: BitRate::Kbps212,
            },
        };
        self.prepare_target(radio, parameters).map(FelicaTarget)
    }

    /// Register one firmware-managed response for a passive FeliCa target.
    /// Polling is answered by the reader. The registered request matches
    /// only at `rate`; other packets are offered to the host.
    ///
    /// This profile supports firmware 0111 and 0135 with option 60 equal to 6.
    /// Call [FelicaAutoTarget::finish] to clear the registration. A failed
    /// setup may leave an inactive registration on the device. Ordinary
    /// target exchanges disable its use, and this setup replaces the table.
    ///
    /// # Errors
    ///
    /// Requires an initialized reader, complete FeliCa packets of at most
    /// 48 bytes, and successful reader responses to setup commands.
    pub fn listen_felica_auto_reply(
        &mut self,
        rate: BitRate,
        idm: Idm,
        pmm: [u8; 8],
        system: u16,
        reply: FelicaAutoReply<'_>,
    ) -> Result<FelicaAutoTarget<'_, T>, Error<T::Error>> {
        let (firmware, _) = self.ready()?;
        if !matches!(firmware.version, 0x0111 | 0x0135) || firmware.option_60 != 6 {
            return Err(Error::AutoReplyFirmware);
        }
        let packet_len = |packet: &[u8]| {
            validate_length(packet, 2).map_err(Error::FelicaRequest)?;
            u8::try_from(packet.len())
                .ok()
                .filter(|len| *len <= AUTO_REPLY_MAX_PACKET)
                .ok_or(Error::InputLength {
                    maximum: usize::from(AUTO_REPLY_MAX_PACKET),
                    actual: packet.len(),
                })
        };
        let lengths = [packet_len(reply.request)?, packet_len(reply.response)?];
        let FelicaTarget(link) =
            self.listen_felica(PollingResponder::Reader(rate), idm, pmm, system)?;
        link.reader.status_command(0x46, &[0; 30])?;
        let mut header = [0; 36];
        // End reception after the exact match. The next receive is a new 48.
        header[..5].copy_from_slice(&[felica_code(rate), 8, 1, 0xe8, 0x03]);
        header[6..30].copy_from_slice(&link.activation);
        header[32..34].copy_from_slice(&500u16.to_le_bytes());
        header[34..].copy_from_slice(&lengths);
        let args = [header.as_slice(), reply.request, reply.response].concat();
        link.reader.status_command(AUTO_REPLY, &args)?;
        Ok(FelicaAutoTarget(link))
    }

    fn prepare_type_a(
        &mut self,
        [a, b, c]: [u8; 3],
        sel_res: u8,
    ) -> Result<TargetLink<'_, T>, Error<T::Error>> {
        let mut activation = [0; 24];
        activation[..6].copy_from_slice(&[4, 0, a, b, c, sel_res]);
        self.prepare_target(Radio::TypeA, activation)
    }

    fn prepare_target(
        &mut self,
        radio: Radio,
        activation: [u8; 24],
    ) -> Result<TargetLink<'_, T>, Error<T::Error>> {
        let (firmware, field) = self.ready()?;
        if field != Field::Off {
            self.rf_off()?;
        }
        self.state = State::NeedsInitialization;
        self.configure_target(radio.code())?;
        Ok(TargetLink {
            reader: self,
            radio,
            activation,
            has_activation_status: !firmware.at_most(0x619),
            state: TargetState::WaitingForActivation,
        })
    }
}

impl<T: Transport> Reader<T> {
    /// TgSetRF with `code` and the target protocol settings.
    fn configure_target(&mut self, code: u8) -> Result<(), Error<T::Error>> {
        self.status_command(0x40, &[8, code])?;
        self.status_command(0x42, &TARGET_PROTOCOL)
    }
}

impl<'r, T: Transport> FelicaAutoTarget<'r, T> {
    /// Arm the registered reply and wait for one event. A malformed firmware
    /// notification revokes the session without issuing another RF command.
    pub fn receive(
        &mut self,
        wait: TargetWait,
    ) -> Result<AutoReplyEvent<TargetCommand<'_, 'r, T>>, Error<T::Error>> {
        let event = self.0.receive_event(wait, ReplyMode::Registered)?;
        Ok(match event {
            AutoReplyEvent::Responded => AutoReplyEvent::Responded,
            AutoReplyEvent::Silence => AutoReplyEvent::Silence,
            AutoReplyEvent::FieldOff => AutoReplyEvent::FieldOff,
            AutoReplyEvent::Command(data) => AutoReplyEvent::Command(TargetCommand {
                link: &mut self.0,
                data,
                follow_up_wait: wait,
            }),
        })
    }

    /// Resynchronize, confirm RF-off, clear the registered table, and
    /// reinitialize the reader. A failure requires explicit reader recovery.
    pub fn finish(self) -> Result<(), Error<T::Error>> {
        let reader = self.0.reader;
        reader.recover_rf_off()?;
        reader.status_command(AUTO_REPLY, &[])?;
        reader.initialize().map(|_| ())
    }
}

impl<'r, T: Transport> TypeATarget<'r, T> {
    /// The four-byte UID advertised to the initiator.
    pub fn uid(&self) -> [u8; 4] {
        self.uid
    }

    /// Receive an NFC-A command without CRC, starting with the first
    /// command captured during activation.
    pub fn receive(
        &mut self,
        wait: TargetWait,
    ) -> Result<TargetEvent<TargetCommand<'_, 'r, T>>, Error<T::Error>> {
        self.link.receive_command(wait)
    }

    /// Stop target operation and reinitialize the reader.
    pub fn finish(self) -> Result<(), Error<T::Error>> {
        self.link.finish()
    }
}

impl<'r, T: Transport> IsoDepATarget<'r, T> {
    /// The four-byte UID advertised to the initiator.
    pub fn uid(&self) -> [u8; 4] {
        self.uid
    }

    /// Receive an NFC-A frame without CRC. Returns any frame already
    /// collected by [TargetCommand::respond_and_wait] before issuing I/O.
    pub fn receive(
        &mut self,
        wait: TargetWait,
    ) -> Result<TargetEvent<TargetCommand<'_, 'r, T>>, Error<T::Error>> {
        self.link.receive_command(wait)
    }

    /// Stop target operation and reinitialize the reader.
    pub fn finish(self) -> Result<(), Error<T::Error>> {
        self.link.finish()
    }
}

impl<'r, T: Transport> FelicaTarget<'r, T> {
    /// Receive a FeliCa packet including its length byte and excluding CRC.
    /// A [`PollingResponder::Host`] target answers Polling within `wait`.
    /// When the response leaves the rate unchanged, it arms the next receive
    /// in the same command to catch a request immediately after Polling.
    /// After silence or field loss, call again to continue listening.
    pub fn receive(
        &mut self,
        wait: TargetWait,
    ) -> Result<TargetEvent<TargetCommand<'_, 'r, T>>, Error<T::Error>> {
        let link = &mut self.0;
        Ok(link.receive_felica(wait)?.map(|data| TargetCommand {
            link,
            data,
            follow_up_wait: wait,
        }))
    }

    /// Stop target operation and reinitialize the reader.
    pub fn finish(self) -> Result<(), Error<T::Error>> {
        self.0.finish()
    }
}

impl<T: Transport> TargetCommand<'_, '_, T> {
    /// Command data. FeliCa packets include their length byte.
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Send the response without waiting for another command. The reader
    /// appends CRC. An uncertain send revokes this target.
    pub fn respond(self, response: &[u8]) -> Result<(), Error<T::Error>> {
        self.send(response, None)
    }

    /// Send the response and immediately arm reception of the next frame
    /// in the same device command. A receive timeout after transmission
    /// is success. A received frame is saved for the next receive.
    ///
    /// Field loss leaves delivery unknown and allows fresh activation.
    /// Other device failures revoke the target.
    pub fn respond_and_wait(
        self,
        response: &[u8],
        wait: TargetWait,
    ) -> Result<(), Error<T::Error>> {
        self.send(response, Some(wait))
    }

    fn send(self, response: &[u8], wait: Option<TargetWait>) -> Result<(), Error<T::Error>> {
        if response.is_empty() || response.len() > MAX_RESPONSE_BYTES {
            return Err(Error::InputLength {
                maximum: MAX_RESPONSE_BYTES,
                actual: response.len(),
            });
        }
        if self.link.radio.is_felica() {
            validate_length(response, 2).map_err(Error::FelicaRequest)?;
        }
        self.link.respond(response, wait)
    }
}

impl<'r, T: Transport> TargetLink<'r, T> {
    fn receive_command(
        &mut self,
        wait: TargetWait,
    ) -> Result<TargetEvent<TargetCommand<'_, 'r, T>>, Error<T::Error>> {
        Ok(self.receive(wait)?.map(|data| TargetCommand {
            link: self,
            data,
            follow_up_wait: wait,
        }))
    }

    fn exchange(
        &mut self,
        activate: bool,
        receive_ms: u16,
        response: &[u8],
        reply_mode: ReplyMode,
    ) -> Result<TargetReply, Error<T::Error>> {
        let mut header = [0; HEADER_BYTES];
        // No transmit guard; the host may answer after the chip's finite
        // transmit window has passed. Zero receive time is a send-only call.
        header[2..4].fill(0xff);
        header[4] = u8::from(activate);
        header[5..29].copy_from_slice(&self.activation);
        header[30] = u8::from(reply_mode == ReplyMode::Registered);
        header[31..33].copy_from_slice(&receive_ms.to_le_bytes());
        let mut args = Vec::with_capacity(header.len() + response.len());
        args.extend_from_slice(&header);
        args.extend_from_slice(response);
        let reply = self.reader.command(
            EXCHANGE,
            &args,
            Duration::from_millis(u64::from(receive_ms)) + RF_MARGIN,
        )?;
        let status_at = 2 + usize::from(self.has_activation_status);
        let (prefix, data) = reply
            .split_at_checked(status_at + 4)
            .ok_or(Error::Response("TgCommRF header length"))?;
        if reply_mode == ReplyMode::Host && prefix[1] != 0 {
            return Err(Error::Response("unexpected registered reply"));
        }
        let status = u32::from_le_bytes([
            prefix[status_at],
            prefix[status_at + 1],
            prefix[status_at + 2],
            prefix[status_at + 3],
        ]);
        Ok(TargetReply {
            rate: prefix[0],
            auto_response: prefix[1],
            activated: self.has_activation_status.then(|| prefix[2] & 3 == 3),
            status,
            data: data.to_vec(),
        })
    }

    fn receive(&mut self, wait: TargetWait) -> Result<TargetEvent<Vec<u8>>, Error<T::Error>> {
        match self.receive_event(wait, ReplyMode::Host)? {
            AutoReplyEvent::Command(data) => Ok(TargetEvent::Command(data)),
            AutoReplyEvent::Silence => Ok(TargetEvent::Silence),
            AutoReplyEvent::FieldOff => Ok(TargetEvent::FieldOff),
            AutoReplyEvent::Responded => Err(Error::Response("unexpected registered reply")),
        }
    }

    fn receive_event(
        &mut self,
        wait: TargetWait,
        reply_mode: ReplyMode,
    ) -> Result<AutoReplyEvent<Vec<u8>>, Error<T::Error>> {
        if let TargetState::Activated { pending } = &mut self.state
            && let Some(data) = pending.take()
        {
            return Ok(AutoReplyEvent::Command(data));
        }
        let prior = mem::replace(&mut self.state, TargetState::Revoked);
        let activate = match prior {
            TargetState::WaitingForActivation => self.radio.reader_activates(),
            TargetState::Activated { .. } => false,
            TargetState::Revoked => return Err(Error::NotInitialized),
        };
        let TargetReply {
            rate,
            auto_response,
            activated,
            status,
            data,
        } = self.exchange(activate, wait.0, &[], reply_mode)?;
        match (status, auto_response) {
            (RECEIVE_TIMEOUT, 0) if data.is_empty() => {
                self.state = prior;
                Ok(AutoReplyEvent::Silence)
            }
            (FIELD_OFF, 0) if data.is_empty() => {
                self.state = TargetState::WaitingForActivation;
                Ok(AutoReplyEvent::FieldOff)
            }
            (0, 1)
                if reply_mode == ReplyMode::Registered
                    && rate == self.radio.code()
                    && (!activate || activated != Some(false))
                    && data == [0] =>
            {
                self.state = TargetState::Activated { pending: None };
                Ok(AutoReplyEvent::Responded)
            }
            (0, 0)
                if self.radio.admits(rate)
                    && (!activate || activated != Some(false))
                    && !data.is_empty() =>
            {
                self.validate_data(&data)?;
                self.state = TargetState::Activated { pending: None };
                Ok(AutoReplyEvent::Command(data))
            }
            (0, _) => Err(Error::Response("TgCommRF receive format")),
            (status, _) => Err(Error::RfStatus(status)),
        }
    }

    /// Receive the next packet for the host. A host-activated target first
    /// returns to 212 kbps after a field loss, and answers Polling commands
    /// for its system until another packet arrives or `wait` ends.
    fn receive_felica(
        &mut self,
        wait: TargetWait,
    ) -> Result<TargetEvent<Vec<u8>>, Error<T::Error>> {
        let Radio::FelicaHost {
            system,
            idm,
            pmm,
            listening,
        } = self.radio
        else {
            return self.receive(wait);
        };
        if matches!(self.state, TargetState::WaitingForActivation) && listening != BitRate::Kbps212
        {
            self.listen_at(BitRate::Kbps212)?;
        }
        let deadline = self
            .reader
            .link
            .monotonic_time()
            .saturating_add(wait.duration());
        loop {
            let buffered = match &mut self.state {
                TargetState::Activated { pending } => pending.take(),
                _ => None,
            };
            // A frame captured by the preceding reply belongs to that
            // receive window even if no budget remains for new I/O.
            let data = if let Some(data) = buffered {
                data
            } else {
                let Some(remaining) = deadline
                    .checked_sub(self.reader.link.monotonic_time())
                    .and_then(TargetWait::new)
                else {
                    return Ok(TargetEvent::Silence);
                };
                match self.receive(remaining)? {
                    TargetEvent::Command(data) => data,
                    event => return Ok(event),
                }
            };
            let Some(request) = PollRequest::parse(&data) else {
                return Ok(TargetEvent::Command(data));
            };
            if !request.selects(system) {
                continue;
            }
            let request_data = match request.request_code() {
                1 => Some(system.to_be_bytes()),
                2 => Some(DUAL_RATE),
                _ => None,
            };
            let response = PollResponse {
                idm,
                pmm,
                request_data,
            };
            if request.request_code() == 2 {
                // Announce the new rate at the old rate, then configure
                // reception before waiting for a 424 kbps request.
                self.respond(&response.encode(), None)?;
                self.listen_at(BitRate::Kbps424)?;
            } else {
                let follow_up = deadline
                    .checked_sub(self.reader.link.monotonic_time())
                    .and_then(TargetWait::new);
                match self.respond(&response.encode(), follow_up) {
                    Ok(()) if matches!(self.state, TargetState::Activated { pending: Some(_) }) => {
                    }
                    Ok(()) => return Ok(TargetEvent::Silence),
                    Err(Error::TargetFieldOff) => return Ok(TargetEvent::FieldOff),
                    Err(error) => return Err(error),
                }
            }
        }
    }

    /// Reconfigure a host-activated target to receive at `rate`. Failure
    /// revokes the target.
    fn listen_at(&mut self, rate: BitRate) -> Result<(), Error<T::Error>> {
        let prior = mem::replace(&mut self.state, TargetState::Revoked);
        self.reader.configure_target(felica_code(rate))?;
        if let Radio::FelicaHost { listening, .. } = &mut self.radio {
            *listening = rate;
        }
        self.state = prior;
        Ok(())
    }

    fn validate_data(&self, data: &[u8]) -> Result<(), Error<T::Error>> {
        if self.radio.is_felica() {
            validate_length(data, 2).map_err(Error::FelicaResponse)?;
        }
        Ok(())
    }

    fn respond(
        &mut self,
        response: &[u8],
        wait: Option<TargetWait>,
    ) -> Result<(), Error<T::Error>> {
        self.state = TargetState::Revoked;
        let reply = self.exchange(
            false,
            wait.map_or(0, |wait| wait.0),
            response,
            ReplyMode::Host,
        )?;
        let pending = match (wait, reply.status) {
            (None, 0) | (Some(_), RECEIVE_TIMEOUT) if reply.data.is_empty() => None,
            (Some(_), 0) if self.radio.admits(reply.rate) && !reply.data.is_empty() => {
                self.validate_data(&reply.data)?;
                Some(reply.data)
            }
            (Some(_), FIELD_OFF) if reply.data.is_empty() => {
                self.state = TargetState::WaitingForActivation;
                return Err(Error::TargetFieldOff);
            }
            (_, 0) => return Err(Error::Response("TgCommRF response format")),
            (_, status) => return Err(Error::RfStatus(status)),
        };
        self.state = TargetState::Activated { pending };
        Ok(())
    }

    fn finish(self) -> Result<(), Error<T::Error>> {
        self.reader.initialize().map(|_| ())
    }
}

struct TargetReply {
    rate: u8,
    auto_response: u8,
    activated: Option<bool>,
    status: u32,
    data: Vec<u8>,
}

impl<T: Transport> PassiveTargetReader for Reader<T> {
    type Error = Error<T::Error>;
    type Wait = TargetWait;
    type Target<'a>
        = TypeATarget<'a, T>
    where
        T: 'a;

    fn listen_type_a(
        &mut self,
        suffix: [u8; 3],
        wait: TargetWait,
    ) -> Result<Self::Target<'_>, Self::Error> {
        Reader::listen_type_a(self, suffix, wait)
    }
}

impl<'r, T: Transport> PassiveTarget for TypeATarget<'r, T> {
    type Error = Error<T::Error>;
    type Wait = TargetWait;
    type Command<'a>
        = TargetCommand<'a, 'r, T>
    where
        Self: 'a;

    fn uid(&self) -> [u8; 4] {
        self.uid()
    }

    fn receive(&mut self, wait: TargetWait) -> Result<TargetEvent<Self::Command<'_>>, Self::Error> {
        self.receive(wait)
    }

    fn finish(self) -> Result<(), Self::Error> {
        self.finish()
    }
}

impl<T: Transport> nfca::TargetCommand for TargetCommand<'_, '_, T> {
    type Error = Error<T::Error>;

    fn data(&self) -> &[u8] {
        self.data()
    }

    fn respond(self, data: &[u8]) -> Result<(), Self::Error> {
        let wait = self.follow_up_wait;
        self.respond_and_wait(data, wait)
    }
}
