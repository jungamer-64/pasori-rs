use super::{Error, Parameters, Reader, ResponseTimeout, RfTimeout, State};
use crate::transport::Transport;
use alloc::vec::Vec;
use core::{fmt, time::Duration};

const SETUP_WAIT: Duration = Duration::from_secs(1);
const RESPONSE_WAIT_INDEX: u8 = 8;
/// Firmware data bytes per submission, including the first NAD when present.
const DEP_CHUNK_BYTES: usize = 252;
const MORE_INFORMATION: u8 = 0x40;
const NAD_PRESENT: u8 = 0x80;
const MAX_FRAGMENTS: usize = 256;

/// Maximum application bytes the library admits in one chained request or
/// response, independent of how each direction divides it into fragments.
pub const MAX_DEP_MESSAGE_BYTES: usize = 15_104;

/// NFC-DEP activation rate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DepRate {
    /// NFC-A at 106 kbps.
    Kbps106,
    /// NFC-F at 212 kbps.
    Kbps212,
    /// NFC-F at 424 kbps.
    Kbps424,
}

impl DepRate {
    const fn selector(self) -> u8 {
        match self {
            Self::Kbps106 => 0,
            Self::Kbps212 => 1,
            Self::Kbps424 => 2,
        }
    }
}

/// Data-exchange rates requested in the initiator's directions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DepRates {
    /// Initiator-to-target rate.
    pub transmit: DepRate,
    /// Target-to-initiator rate.
    pub receive: DepRate,
}

/// Which participant generates the RF field during NFC-DEP.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DepMode {
    /// Only the initiator generates the RF field.
    Passive,
    /// Both participants generate an RF field when transmitting.
    Active,
}

/// Initiator attributes observed in the NFC-DEP activation request.
#[derive(Debug)]
pub struct DepInitiator {
    /// RF technology and rate reported at initial activation.
    /// This is not evidence of the final rate after a later PSL transition.
    pub rate: DepRate,
    /// Initiator's NFCID3 in wire order.
    pub nfcid3: [u8; 10],
    /// General bytes advertised by the initiator, in wire order.
    pub general_bytes: Vec<u8>,
}

/// Firmware-reported end of a single unchained final target response.
/// This is local evidence; the peer must independently verify delivery and
/// RLS_RES. Neither outcome permits another request on this selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DepFinalResponse {
    /// Exact status 29: the reader reports peer Release.
    PeerReleaseReported,
    /// Exact status 00: the reader reports another request, not Release.
    NextRequestPending,
}

/// NFC-DEP activation or data exchange failure.
#[derive(Debug)]
pub enum DepError<E> {
    /// Reader initialization, register, or transaction failure.
    Reader(Error<E>),
    /// The firmware did not complete the listen command. A timeout after
    /// acknowledgement does not establish whether an initiator was present.
    Listen(Error<E>),
    /// More general bytes were supplied than fit the selected role's ATR.
    GeneralBytes(usize),
    /// The message exceeded [MAX_DEP_MESSAGE_BYTES].
    MessageLength(usize),
    /// A final response must fit a single unchained firmware submission.
    FinalResponseLength(usize),
    /// The session has an unanswered request or was revoked after a failure.
    SessionUnavailable,
    /// Activation used an unsupported mode or returned malformed attributes.
    Activation,
    /// The model word or firmware is outside the candidate S360 target profile.
    UnsupportedDevice {
        /// RC-S956 configuration-image model word.
        model: u16,
        /// Firmware response bytes, in reader wire order.
        firmware: [u8; 4],
    },
    /// The reader reported an initial rate different from the required rate.
    ActivationRate {
        /// Required initial activation rate.
        expected: DepRate,
        /// Rate reported by the target activation response.
        actual: DepRate,
    },
    /// The firmware returned a malformed response.
    Layout,
    /// The firmware reported an error, preserving the complete status byte.
    Status(u8),
    /// The peer did not accept use of a node address.
    NodeAddressUnavailable,
    /// A final response cannot carry the request's node address.
    /// No response was sent; the request can still be answered with
    /// [`DepRequest::respond`].
    AddressedFinalResponse,
    /// Failure after the message transfer began. The session is revoked.
    Transfer {
        /// Application bytes attempted, including a failing fragment that may not
        /// have been sent.
        attempted: usize,
        /// Application bytes supported by a successful firmware status and any
        /// required status-only response layout; not proof of peer receipt.
        accepted: usize,
        /// Application bytes collected before failure.
        received: DepMessage,
        /// Reason the message did not complete.
        cause: DepTransferCause<E>,
    },
}

/// Failure while sending or collecting an NFC-DEP message.
#[derive(Debug)]
pub enum DepTransferCause<E> {
    /// Host/reader command failed.
    Reader(Error<E>),
    /// RF exchange failed; preserves all reader status bits.
    Status(u8),
    /// Firmware output violated the command's response layout.
    Layout,
    /// A node address was missing, unexpected, repeated or different.
    NodeAddress,
    /// The reader exceeded the message byte or fragment budget.
    Limit,
}

impl<E: fmt::Debug> fmt::Display for DepError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reader(error) => write!(f, "NFC-DEP reader command failed: {error}"),
            Self::Listen(error) => write!(f, "NFC-DEP listen did not complete: {error}"),
            Self::GeneralBytes(length) => {
                write!(f, "{length} general bytes do not fit the ATR")
            }
            Self::MessageLength(length) => write!(
                f,
                "NFC-DEP message of {length} bytes exceeds {MAX_DEP_MESSAGE_BYTES}"
            ),
            Self::FinalResponseLength(length) => write!(
                f,
                "final NFC-DEP response of {length} bytes exceeds {DEP_CHUNK_BYTES}"
            ),
            Self::SessionUnavailable => f.write_str("NFC-DEP session is unavailable"),
            Self::Activation => f.write_str("NFC-DEP activation is unsupported or malformed"),
            Self::UnsupportedDevice { model, firmware } => write!(
                f,
                "PSL-based NFC-A 106 target profile requires RC-S360/S model 0221 firmware 33 01 30 07, received model {model:04X} firmware {firmware:02X?}"
            ),
            Self::ActivationRate { expected, actual } => write!(
                f,
                "NFC-DEP target expected initial rate {expected:?}, received {actual:?}"
            ),
            Self::Layout => f.write_str("malformed NFC-DEP firmware response"),
            Self::Status(status) => write!(f, "NFC-DEP status {status:02X}"),
            Self::NodeAddressUnavailable => f.write_str("peer did not accept a node address"),
            Self::AddressedFinalResponse => {
                f.write_str("final NFC-DEP response cannot carry a node address")
            }
            Self::Transfer {
                attempted,
                accepted,
                received,
                cause,
            } => {
                f.write_str(match cause {
                    DepTransferCause::Reader(_) => "NFC-DEP reader command failed",
                    DepTransferCause::Status(_) => "NFC-DEP RF exchange failed",
                    DepTransferCause::Layout => "malformed NFC-DEP firmware response",
                    DepTransferCause::NodeAddress => "inconsistent NFC-DEP node address",
                    DepTransferCause::Limit => "NFC-DEP message or fragment limit exceeded",
                })?;
                if let DepTransferCause::Status(status) = cause {
                    write!(f, " with status {status:02X}")?;
                }
                if let DepTransferCause::Reader(error) = cause {
                    write!(f, ": {error}")?;
                }
                write!(
                    f,
                    " after {attempted} bytes submitted, {accepted} accepted, {} received",
                    received.payload.len()
                )
            }
        }
    }
}

impl<E: core::error::Error + 'static> core::error::Error for DepError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Reader(error) | Self::Listen(error) => Some(error),
            Self::Transfer {
                cause: DepTransferCause::Reader(error),
                ..
            } => Some(error),
            _ => None,
        }
    }
}

impl<E> From<Error<E>> for DepError<E> {
    fn from(error: Error<E>) -> Self {
        Self::Reader(error)
    }
}

/// An exclusive NFC-DEP target session. The reader firmware handles
/// the NFC-DEP data frames. Call [Self::finish] to leave listen mode.
/// `finish` consumes the target even when cleanup fails.
///
/// ```no_run
/// use rcs956::{reader::DepTarget, transport::Transport};
/// fn finish_once<T: Transport>(target: DepTarget<'_, T>) {
///     let _ = target.finish();
/// }
/// ```
///
/// ```compile_fail,E0382
/// use rcs956::{reader::DepTarget, transport::Transport};
/// fn finish_twice<T: Transport>(target: DepTarget<'_, T>) {
///     let _ = target.finish();
///     let _ = target.finish();
/// }
/// ```
#[derive(Debug)]
pub struct DepTarget<'a, T: Transport> {
    reader: &'a mut Reader<T>,
    initiator: DepInitiator,
    state: TargetState,
}

#[derive(Debug)]
enum TargetState {
    Waiting,
    Responding,
    Revoked,
}

#[derive(Clone, Copy)]
enum TargetActivation {
    Passive { expected_rate: Option<DepRate> },
    Active106,
}

/// The current initiator request and authority to answer it once.
#[derive(Debug)]
pub struct DepRequest<'a, 'reader, T: Transport> {
    target: &'a mut DepTarget<'reader, T>,
    message: DepMessage,
}

/// One complete NFC-DEP application message and its optional node address.
#[derive(Debug, Default)]
pub struct DepMessage {
    /// Address byte in wire order, with the initiator in the high nibble.
    pub node_address: Option<u8>,
    /// Reassembled application data without the address byte.
    pub payload: Vec<u8>,
}

/// Target attributes reported by the NFC-DEP activation command.
#[derive(Debug)]
pub struct DepPeer {
    /// Target identifier (NFCID3t).
    pub nfcid3: [u8; 10],
    /// General bytes advertised in ATR_RES.
    pub general_bytes: Vec<u8>,
}

/// Exclusive NFC-DEP initiator session. The firmware owns RF framing and
/// link-level acknowledgements. [Self::finish] restores reader readiness.
/// The consumed link cannot be reused, including when finish returns an error.
///
/// ```no_run
/// use rcs956::{reader::DepLink, transport::Transport};
/// fn finish_once<T: Transport>(link: DepLink<'_, T>) {
///     let _ = link.finish();
/// }
/// ```
///
/// ```compile_fail,E0382
/// use rcs956::{reader::DepLink, transport::Transport};
/// fn finish_twice<T: Transport>(link: DepLink<'_, T>) {
///     let _ = link.finish();
///     let _ = link.finish();
/// }
/// ```
#[derive(Debug)]
pub struct DepLink<'a, T: Transport> {
    reader: &'a mut Reader<T>,
    peer: DepPeer,
    target: Option<u8>,
    node_address: Option<u8>,
    timeout: RfTimeout,
}

/// Exclusive, initialized NFC-DEP initiator before the activation command.
/// Preparing does not send InJumpForDEP. Dropping the handle leaves the reader
/// requiring initialization; use `cancel` for explicit stop-only recovery.
#[derive(Debug)]
pub struct PreparedDepInitiator<'a, T: Transport> {
    reader: &'a mut Reader<T>,
    args: Vec<u8>,
    node_address: Option<u8>,
    timeout: RfTimeout,
}

impl<'a, T: Transport> PreparedDepInitiator<'a, T> {
    /// Send the activation command once and consume the preparation authority.
    pub fn activate(self) -> Result<DepLink<'a, T>, DepError<T::Error>> {
        self.activate_link(None)
    }

    /// Activate the peer at the prepared rate, then request PSL before the
    /// first data exchange. Both rates are from the initiator's perspective.
    ///
    /// A session is returned only after the reader confirms both commands.
    /// On an error the peer may already be active or have changed rates.
    /// Recover RF-off before a fresh activation.
    pub fn activate_with_psl(self, rates: DepRates) -> Result<DepLink<'a, T>, DepError<T::Error>> {
        self.activate_link(Some(rates))
    }

    fn activate_link(self, rates: Option<DepRates>) -> Result<DepLink<'a, T>, DepError<T::Error>> {
        let timing = ResponseTimeout::for_request(self.timeout);
        let response = self.reader.command(0x56, &self.args, timing.host_wait())?;
        let (target, peer) = parse_peer(&response, self.node_address.is_some())?;
        if let Some(rates) = rates {
            let args = [target, rates.transmit.selector(), rates.receive.selector()];
            let response = self.reader.command(0x4e, &args, timing.host_wait())?;
            match response.as_slice() {
                [0] => {}
                [status] => return Err(DepError::Status(*status)),
                _ => return Err(DepError::Layout),
            }
        }
        Ok(DepLink {
            reader: self.reader,
            peer,
            target: Some(target),
            node_address: self.node_address,
            timeout: self.timeout,
        })
    }

    /// Cancel without activation and perform the reader's stop-only recovery.
    pub fn cancel(self) -> Result<(), Error<T::Error>> {
        self.reader.recover_rf_off()
    }
}

/// Parameters for initiating NFC-DEP.
#[derive(Clone, Copy, Debug)]
pub struct DepActivation<'a> {
    /// RF field ownership during transmission.
    pub mode: DepMode,
    /// Rate used during discovery and data exchange.
    pub rate: DepRate,
    /// Explicit initiator identifier, or let firmware generate it.
    /// Passive NFC-F requires `None` because the peer's identity supplies it.
    pub nfcid3: Option<[u8; 10]>,
    /// General bytes to include in ATR_REQ.
    pub general_bytes: &'a [u8],
    /// Optional NAD, with the initiator in the high nibble.
    pub node_address: Option<u8>,
}

impl<T: Transport> Reader<T> {
    /// Activate one NFC-DEP target. The reader must be reset before changing
    /// roles, so this operation performs initialization even on a ready reader.
    /// A failed activation leaves the reader requiring initialization.
    pub fn activate_dep(
        &mut self,
        activation: DepActivation<'_>,
        timeout: RfTimeout,
    ) -> Result<DepLink<'_, T>, DepError<T::Error>> {
        self.prepare_dep(activation, timeout)?.activate()
    }

    /// Initialize and configure the initiator before arming a passive peer.
    /// The returned exclusive handle may activate once, or cancel. No
    /// additional reset or configuration is performed during activation.
    pub fn prepare_dep(
        &mut self,
        activation: DepActivation<'_>,
        timeout: RfTimeout,
    ) -> Result<PreparedDepInitiator<'_, T>, DepError<T::Error>> {
        let args = initiator_arguments(activation)?;
        self.initialize()?;
        self.state = State::NeedsInitialization;
        self.set_parameters(Parameters {
            node_address: activation.node_address.is_some(),
            ..Parameters::DEFAULT
        })?;
        let timing = ResponseTimeout::for_request(timeout);
        expect_empty(self.command(0x32, &timing.args(), SETUP_WAIT)?)?;
        expect_empty(self.command(0x32, &[5, 0, 0, 0], SETUP_WAIT)?)?;
        Ok(PreparedDepInitiator {
            reader: self,
            args,
            node_address: activation.node_address,
            timeout,
        })
    }

    /// Listen for a passive NFC-DEP initiator. The caller supplies a six-byte
    /// identity suffix for this activation and any application general bytes.
    /// The operation resets the reader before enabling target mode. On any
    /// failure after initialization begins, call [Self::initialize] before
    /// using the reader again.
    pub fn listen_passive_dep(
        &mut self,
        identity: [u8; 6],
        general_bytes: &[u8],
        timeout: RfTimeout,
    ) -> Result<DepTarget<'_, T>, DepError<T::Error>> {
        if general_bytes.len() > 47 {
            return Err(DepError::GeneralBytes(general_bytes.len()));
        }
        self.initialize()?;
        self.listen_dep_initialized(
            identity,
            general_bytes,
            timeout,
            TargetActivation::Passive {
                expected_rate: None,
            },
        )
    }

    /// Listen for an active NFC-DEP initiator at 106 kbps and send ATR_RES
    /// with the supplied general bytes. Both devices generate a field when
    /// transmitting. The target accepts only active 106 kbps activations.
    /// A failed listen after initialization begins requires reader recovery.
    pub fn listen_active_dep(
        &mut self,
        identity: [u8; 6],
        general_bytes: &[u8],
        timeout: RfTimeout,
    ) -> Result<DepTarget<'_, T>, DepError<T::Error>> {
        if general_bytes.len() > 47 {
            return Err(DepError::GeneralBytes(general_bytes.len()));
        }
        self.initialize()?;
        self.listen_dep_initialized(
            identity,
            general_bytes,
            timeout,
            TargetActivation::Active106,
        )
    }

    /// Listen for the candidate NFC-F 212 -> PSL -> NFC-A 106 profile.
    ///
    /// This is intentionally narrower than [`Self::listen_passive_dep`]: it
    /// accepts only the observed RC-S360/S model word `0221` and firmware
    /// identity `33 01 30 07`. It rejects an initial activation at any
    /// rate other than NFC-F 212 before sending the ATR response. After a
    /// rejected activation, the caller must perform explicit recovery.
    /// The reader firmware is expected to consume PSL_REQ and send PSL_RES
    /// internally after ATR_RES; this host API does not synthesize that RF
    /// exchange. A passing mock is not hardware qualification.
    pub fn listen_passive_dep_nfc_f212_psl_nfc_a106(
        &mut self,
        identity: [u8; 6],
        general_bytes: &[u8],
        timeout: RfTimeout,
    ) -> Result<DepTarget<'_, T>, DepError<T::Error>> {
        if general_bytes.len() > 47 {
            return Err(DepError::GeneralBytes(general_bytes.len()));
        }
        let info = self.initialize()?;
        let model = info.configuration.model().word();
        if model != 0x0221 || info.firmware != [0x33, 0x01, 0x30, 0x07] {
            return Err(DepError::UnsupportedDevice {
                model,
                firmware: info.firmware,
            });
        }
        self.listen_dep_initialized(
            identity,
            general_bytes,
            timeout,
            TargetActivation::Passive {
                expected_rate: Some(DepRate::Kbps212),
            },
        )
    }

    fn listen_dep_initialized(
        &mut self,
        identity: [u8; 6],
        general_bytes: &[u8],
        timeout: RfTimeout,
        activation: TargetActivation,
    ) -> Result<DepTarget<'_, T>, DepError<T::Error>> {
        // Target registers and the firmware's selected mode are independent
        // of initiator RF configuration. Only a reset restores readiness.
        self.state = State::NeedsInitialization;
        let (mode, expected_rate, rf_reception, crc_mode, sto_to) = match activation {
            TargetActivation::Passive { expected_rate } => (
                DepMode::Passive,
                expected_rate,
                0x80,
                0xb0,
                RESPONSE_WAIT_INDEX,
            ),
            TargetActivation::Active106 => (DepMode::Active, Some(DepRate::Kbps106), 0, 0x80, 6),
        };
        self.write_register(0x630b, rf_reception)?;
        expect_empty(self.command(0x32, &[0x82, RESPONSE_WAIT_INDEX, 2, sto_to], SETUP_WAIT)?)?;
        // ATR_RES is sent by `92` so that it carries the caller's general bytes.
        self.set_parameters(Parameters {
            automatic_atr_response: false,
            automatic_rats: mode == DepMode::Passive,
            ..Parameters::DEFAULT
        })?;
        self.write_register(0x6301, 0x7b)?;
        self.write_register(0x6302, crc_mode)?;
        self.write_register(0x6303, crc_mode)?;
        // Target reception setting; activation at 106 kbps clears it again,
        // and initialization restores it for every later role.
        self.write_register(0x630d, 0x08)?;

        let [a, b, c, d, e, f] = identity;
        let nfcid2 = [1, 0xfe, a, b, c, d, e, f];
        let mut parameters = [0; 35];
        parameters[..7].copy_from_slice(&[2, 1, 1, a, b, c, 0x40]);
        parameters[7..15].copy_from_slice(&nfcid2);
        // PAD and RFU of the 212/424 kbps parameters are all FF.
        parameters[15..25].fill(0xff);
        parameters[25..33].copy_from_slice(&nfcid2);
        let response = self
            .command(0x8c, &parameters, timeout.host_wait())
            .map_err(DepError::Listen)?;
        let initiator = parse_activation(&response, mode)?;
        if let Some(expected) = expected_rate
            && initiator.rate != expected
        {
            return Err(DepError::ActivationRate {
                expected,
                actual: initiator.rate,
            });
        }
        if mode == DepMode::Passive && initiator.rate == DepRate::Kbps106 {
            // A passive 106 kbps target needs these registers before ATR_RES.
            self.write_register(0x630d, 0)?;
            self.write_register(0x6301, 0x3b)?;
        }
        expect_status(self.command(0x92, general_bytes, SETUP_WAIT)?)?;
        Ok(DepTarget {
            reader: self,
            initiator,
            state: TargetState::Waiting,
        })
    }
}

impl<'reader, T: Transport> DepTarget<'reader, T> {
    /// Read the peer's NFC-DEP activation attributes.
    pub fn initiator(&self) -> &DepInitiator {
        &self.initiator
    }

    /// Wait for one complete request, collecting continuation fragments.
    /// A failed transfer revokes the session and retains the received prefix.
    pub fn receive(
        &mut self,
        timeout: RfTimeout,
    ) -> Result<DepRequest<'_, 'reader, T>, DepError<T::Error>> {
        if !matches!(self.state, TargetState::Waiting) {
            return Err(DepError::SessionUnavailable);
        }
        self.state = TargetState::Revoked;
        let mut transfer = Transfer::default();
        let result = transfer.receive(|| self.reader.command(0x86, &[], timeout.host_wait()));
        if let Err(cause) = result {
            return Err(transfer.error(cause));
        }
        self.state = TargetState::Responding;
        Ok(DepRequest {
            target: self,
            message: transfer.message,
        })
    }

    /// Leave listen mode and recover the reader to RF-off readiness. This
    /// does not acknowledge or replay any pending application exchange.
    pub fn finish(self) -> Result<(), Error<T::Error>> {
        self.reader.initialize().map(|_| ())
    }

    /// Consume this target and perform only the bounded stop/recovery path.
    ///
    /// Unlike [Self::finish], this does not reinitialize to application
    /// readiness or read GetGeneralStatus (which may consume a retained
    /// error). It does not establish peer Release, strict idle or physical
    /// RF stop. The caller must keep the preceding exchange result, obtain
    /// independent stop/state evidence as required by its session policy,
    /// and initialize again before using application APIs.
    pub fn finish_stop_only(self) -> Result<(), Error<T::Error>> {
        self.reader.recover_rf_off()
    }
}

impl<T: Transport> DepRequest<'_, '_, T> {
    /// Payload delivered by the reader firmware.
    pub fn payload(&self) -> &[u8] {
        &self.message.payload
    }

    /// Node address in the first received fragment, if present.
    pub fn node_address(&self) -> Option<u8> {
        self.message.node_address
    }

    /// Respond with a bounded message, using the request's node address.
    /// An oversized reply can be corrected. An exchange failure revokes the
    /// session and may leave delivery uncertain.
    pub fn respond(&mut self, payload: &[u8]) -> Result<(), DepError<T::Error>> {
        if !matches!(self.target.state, TargetState::Responding) {
            return Err(DepError::SessionUnavailable);
        }
        if payload.len() > MAX_DEP_MESSAGE_BYTES {
            return Err(DepError::MessageLength(payload.len()));
        }
        self.target.state = TargetState::Revoked;
        let mut transfer = Transfer::default();
        let result = transfer.send(
            payload,
            self.message.node_address,
            FinalFragmentReply::StatusOnly,
            |more, data| {
                let command = if more { 0x94 } else { 0x8e };
                self.target.reader.command(command, data, SETUP_WAIT)
            },
        );
        match result {
            Ok(_) => {}
            Err(cause) => return Err(transfer.error(cause)),
        }
        self.target.state = TargetState::Waiting;
        Ok(())
    }

    /// Submit one final unchained, unaddressed response. In contrast to
    /// `respond`, an exact `29` is returned as a distinct local Release
    /// report, never a general transfer success. `31`, malformed responses,
    /// deadline and I/O failures remain errors. All sent outcomes revoke
    /// the selection. The caller must independently verify peer Release and
    /// call `finish` to restore RF-off readiness.
    pub fn respond_final(
        &mut self,
        payload: &[u8],
    ) -> Result<DepFinalResponse, DepError<T::Error>> {
        if !matches!(self.target.state, TargetState::Responding) {
            return Err(DepError::SessionUnavailable);
        }
        if self.message.node_address.is_some() {
            return Err(DepError::AddressedFinalResponse);
        }
        if payload.len() > DEP_CHUNK_BYTES {
            return Err(DepError::FinalResponseLength(payload.len()));
        }
        self.target.state = TargetState::Revoked;
        let transfer = Transfer {
            attempted: payload.len(),
            ..Transfer::default()
        };
        let reply = self
            .target
            .reader
            .command(0x8e, payload, SETUP_WAIT)
            .map_err(|error| transfer.error(DepTransferCause::Reader(error)))?;
        match reply.as_slice() {
            [0x29] => Ok(DepFinalResponse::PeerReleaseReported),
            [0] => Ok(DepFinalResponse::NextRequestPending),
            [status] => Err(DepError::Transfer {
                attempted: payload.len(),
                accepted: 0,
                received: DepMessage::default(),
                cause: DepTransferCause::Status(*status),
            }),
            _ => Err(DepError::Transfer {
                attempted: payload.len(),
                accepted: 0,
                received: DepMessage::default(),
                cause: DepTransferCause::Layout,
            }),
        }
    }
}

impl<T: Transport> DepLink<'_, T> {
    /// Attributes obtained during activation.
    pub fn peer(&self) -> &DepPeer {
        &self.peer
    }

    /// Send one message and collect its complete response. The timeout applies
    /// per host fragment. An oversized request does not consume the session.
    pub fn exchange(&mut self, payload: &[u8]) -> Result<DepMessage, DepError<T::Error>> {
        if payload.len() > MAX_DEP_MESSAGE_BYTES {
            return Err(DepError::MessageLength(payload.len()));
        }
        let target = self.target.take().ok_or(DepError::SessionUnavailable)?;
        let mut transfer = Transfer::default();
        let result = (|| {
            let reply = transfer.send(
                payload,
                self.node_address,
                FinalFragmentReply::PeerResponse,
                |more, data| {
                    let mut args = Vec::with_capacity(1 + data.len());
                    args.push(target | if more { MORE_INFORMATION } else { 0 });
                    args.extend_from_slice(data);
                    self.reader.command(0x40, &args, self.timeout.host_wait())
                },
            )?;
            let mut first = Some(reply);
            transfer.receive(|| match first.take() {
                Some(reply) => Ok(reply),
                None => self
                    .reader
                    .command(0x40, &[target], self.timeout.host_wait()),
            })?;
            if transfer.message.node_address != self.node_address {
                return Err(DepTransferCause::NodeAddress);
            }
            Ok(())
        })();
        if let Err(cause) = result {
            return Err(transfer.error(cause));
        }
        self.target = Some(target);
        Ok(transfer.message)
    }

    /// Request a protocol-level Release of the currently selected peer.
    ///
    /// Only the observed one-target response (count 1, status 0) completes
    /// Release. The selection is revoked even on failure: neither Release nor
    /// an application exchange is automatically replayed. A successful
    /// Release is not proof of RF stop or remote application delivery.
    /// Always call [Self::finish] afterwards to separately restore RF-off
    /// readiness, including when Release fails.
    pub fn release(&mut self) -> Result<(), DepError<T::Error>> {
        let target = self.target.take().ok_or(DepError::SessionUnavailable)?;
        let response = self.reader.command(0x52, &[1, target], SETUP_WAIT)?;
        match response.as_slice() {
            [1, 0] => Ok(()),
            [1, status] => Err(DepError::Status(*status)),
            _ => Err(DepError::Layout),
        }
    }

    /// End the link and restore RF-off readiness by reinitializing the reader.
    /// This cleanup is independent of whether protocol Release was confirmed.
    pub fn finish(self) -> Result<(), Error<T::Error>> {
        self.reader.initialize().map(|_| ())
    }
}

#[derive(Default)]
struct Transfer {
    attempted: usize,
    accepted: usize,
    message: DepMessage,
}

enum FinalFragmentReply {
    StatusOnly,
    PeerResponse,
}

impl Transfer {
    fn send<E>(
        &mut self,
        mut payload: &[u8],
        mut node_address: Option<u8>,
        final_reply: FinalFragmentReply,
        mut command: impl FnMut(bool, &[u8]) -> Result<Vec<u8>, Error<E>>,
    ) -> Result<Vec<u8>, DepTransferCause<E>> {
        loop {
            let address = node_address.take();
            let count = payload
                .len()
                .min(DEP_CHUNK_BYTES - usize::from(address.is_some()));
            let (chunk, rest) = payload.split_at(count);
            let mut data = Vec::with_capacity(DEP_CHUNK_BYTES);
            data.extend(address);
            data.extend_from_slice(chunk);
            self.attempted += count;
            let reply = command(!rest.is_empty(), &data).map_err(DepTransferCause::Reader)?;
            let (status, _) = fragment(&reply)?;
            // A non-final submission, or any target response submission, must
            // return exactly the status-only success reply. Do not count an
            // unvalidated fragment as accepted before checking that contract.
            let status_only =
                !rest.is_empty() || matches!(final_reply, FinalFragmentReply::StatusOnly);
            if status_only && (status != 0 || reply.len() != 1) {
                return Err(DepTransferCause::Layout);
            }
            self.accepted += count;
            if rest.is_empty() {
                return Ok(reply);
            }
            payload = rest;
        }
    }

    fn receive<E>(
        &mut self,
        mut command: impl FnMut() -> Result<Vec<u8>, Error<E>>,
    ) -> Result<(), DepTransferCause<E>> {
        for index in 0..MAX_FRAGMENTS {
            let response = command().map_err(DepTransferCause::Reader)?;
            let (status, mut data) = fragment(&response)?;
            if status & NAD_PRESENT != 0 {
                let (&address, rest) = data.split_first().ok_or(DepTransferCause::Layout)?;
                if index != 0 {
                    return Err(DepTransferCause::NodeAddress);
                }
                self.message.node_address = Some(address);
                data = rest;
            }
            if self.message.payload.len() + data.len() > MAX_DEP_MESSAGE_BYTES {
                return Err(DepTransferCause::Limit);
            }
            self.message.payload.extend_from_slice(data);
            if status & MORE_INFORMATION == 0 {
                return Ok(());
            }
        }
        Err(DepTransferCause::Limit)
    }

    fn error<E>(self, cause: DepTransferCause<E>) -> DepError<E> {
        DepError::Transfer {
            attempted: self.attempted,
            accepted: self.accepted,
            received: self.message,
            cause,
        }
    }
}

fn fragment<E>(response: &[u8]) -> Result<(u8, &[u8]), DepTransferCause<E>> {
    let (&status, data) = response.split_first().ok_or(DepTransferCause::Layout)?;
    if status & 0x3f != 0 {
        return Err(DepTransferCause::Status(status));
    }
    Ok((status, data))
}

fn initiator_arguments<E>(activation: DepActivation<'_>) -> Result<Vec<u8>, DepError<E>> {
    if activation.general_bytes.len() > 48 {
        return Err(DepError::GeneralBytes(activation.general_bytes.len()));
    }
    let rate = activation.rate.selector();
    let passive_f = activation.mode == DepMode::Passive && rate != 0;
    if passive_f && activation.nfcid3.is_some() {
        return Err(DepError::Activation);
    }
    let mut args = Vec::with_capacity(3 + 10 + activation.general_bytes.len());
    let flags = u8::from(passive_f)
        | (u8::from(activation.nfcid3.is_some()) << 1)
        | (u8::from(!activation.general_bytes.is_empty()) << 2);
    args.extend([u8::from(activation.mode == DepMode::Active), rate, flags]);
    if passive_f {
        args.extend([0, 0xff, 0xff, 0, 0]);
    } else if let Some(nfcid3) = activation.nfcid3 {
        args.extend(nfcid3);
    }
    args.extend_from_slice(activation.general_bytes);
    Ok(args)
}

fn parse_peer<E>(response: &[u8], addressed: bool) -> Result<(u8, DepPeer), DepError<E>> {
    if let Some(&status) = response.first()
        && status != 0
    {
        return Err(DepError::Status(status));
    }
    let [0, target @ 1, atr @ ..] = response else {
        return Err(DepError::Activation);
    };
    let Some((nfcid3, [did, _, _, to, pp, general @ ..])) = atr.split_first_chunk::<10>() else {
        return Err(DepError::Activation);
    };
    if *did != 0 || *to > 14 || general.len() > 47 || (pp & 2 != 0) == general.is_empty() {
        return Err(DepError::Activation);
    }
    if addressed && pp & 1 == 0 {
        return Err(DepError::NodeAddressUnavailable);
    }
    Ok((
        *target,
        DepPeer {
            nfcid3: *nfcid3,
            general_bytes: general.to_vec(),
        },
    ))
}

fn parse_activation<E>(
    response: &[u8],
    expected_mode: DepMode,
) -> Result<DepInitiator, DepError<E>> {
    let [
        mode,
        length,
        0xd4,
        0,
        a,
        b,
        c,
        d,
        e,
        f,
        g,
        h,
        i,
        j,
        did,
        _,
        _,
        pp,
        general @ ..,
    ] = response
    else {
        return Err(DepError::Activation);
    };
    let mode_flag = if mode & 1 == 0 {
        DepMode::Passive
    } else {
        DepMode::Active
    };
    if mode_flag != expected_mode
        || usize::from(*length) != response.len() - 1
        || *did > 14
        || general.len() > 48
        || (pp & 2 != 0) == general.is_empty()
    {
        return Err(DepError::Activation);
    }
    let rate = match mode & 0x70 {
        0 => DepRate::Kbps106,
        0x10 => DepRate::Kbps212,
        0x20 => DepRate::Kbps424,
        _ => return Err(DepError::Activation),
    };
    Ok(DepInitiator {
        rate,
        nfcid3: [*a, *b, *c, *d, *e, *f, *g, *h, *i, *j],
        general_bytes: general.to_vec(),
    })
}

fn expect_status<E>(response: Vec<u8>) -> Result<(), DepError<E>> {
    match response.as_slice() {
        [0] => Ok(()),
        [status] => Err(DepError::Status(*status)),
        _ => Err(DepError::Layout),
    }
}

fn expect_empty<E>(response: Vec<u8>) -> Result<(), DepError<E>> {
    if response.is_empty() {
        Ok(())
    } else {
        Err(DepError::Layout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passive_activation_rejects_active_mode_and_inconsistent_atr() {
        let mut reply = [0x20, 17, 0xd4, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0, 0, 0, 0];
        assert!(parse_activation::<()>(&reply, DepMode::Passive).is_ok());
        reply[0] = 0x21;
        assert!(matches!(
            parse_activation::<()>(&reply, DepMode::Passive),
            Err(DepError::Activation)
        ));
        reply[0] = 0x20;
        reply[17] = 2;
        assert!(matches!(
            parse_activation::<()>(&reply, DepMode::Passive),
            Err(DepError::Activation)
        ));
        reply[17] = 0;
        reply[1] -= 1;
        assert!(matches!(
            parse_activation::<()>(&reply, DepMode::Passive),
            Err(DepError::Activation)
        ));
    }
}
