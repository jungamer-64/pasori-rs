//! Reader initialization and lifetime-bound FeliCa card access.

use crate::{
    device::{self, Descriptor, Family, Product, Variant},
    transport::{CARD_EXCHANGE, Failure, Link, Progress, TransactionError, Transport},
};
use alloc::vec::Vec;
use core::{error, fmt, time::Duration};
use felica_packet::{PacketError, PollRequest, PollResponse, Selection};

/// Largest FeliCa packet, including its length byte, that one `5C` command
/// carries in either direction.
pub const MAX_PACKET_BYTES: usize = 254;
/// Host wait of commands that do not reach a card.
const READER_WAIT: Duration = Duration::from_secs(1);
/// Register write flag in the count byte of command `62`.
const REGISTER_WRITE: u8 = 0x20;
/// Largest register count of one `62` command.
const MAX_REGISTERS: usize = 0x1f;

/// Failures of reader initialization, RF control, or card exchange.
#[derive(Debug)]
pub enum Error<E> {
    /// Host transport transaction failed. Unless its progress is
    /// [`Progress::NotSent`] and the stream was usable, the reader must be
    /// reinitialized.
    Transaction(TransactionError<E>),
    /// Reader initialization is required before the requested operation.
    NotInitialized,
    /// The descriptor does not identify a supported reader.
    UnsupportedDevice(Descriptor),
    /// No initial register values are known for these observations.
    UnsupportedVariant(Variant),
    /// A command response did not have the required layout.
    Response(&'static str),
    /// A register command returned an error value.
    RegisterStatus(u8),
    /// A register write did not hold its value when read back.
    RegisterReadback,
    /// Explicit RF speed selection is unavailable for this product.
    UnsupportedBitRateControl(Product),
    /// The reader rejected the requested RF setting.
    RfModeStatus(u8),
    /// A FeliCa packet was malformed before it was sent.
    FelicaRequest(PacketError),
    /// A FeliCa reply was malformed. The packet that caused it was sent and
    /// may have taken effect.
    FelicaResponse(PacketError),
    /// The reader acknowledged the packet but returned no card reply before
    /// the wait elapsed. The card may have received the packet and taken
    /// effect. This selection is revoked. Poll again to stop the field and
    /// select a card on a synchronized stream.
    NoResponse,
    /// Packet exceeds what one `5C` command carries.
    InputLength {
        /// Maximum accepted bytes.
        maximum: usize,
        /// Supplied bytes.
        actual: usize,
    },
}

impl<E: fmt::Debug> fmt::Display for Error<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transaction(_) => f.write_str("reader transaction failed"),
            Self::NotInitialized => f.write_str("reader requires initialization"),
            Self::UnsupportedDevice(descriptor) => write!(
                f,
                "unsupported device {:04X}:{:04X} subclass {:02X}",
                descriptor.vendor_id, descriptor.product_id, descriptor.device_subclass
            ),
            Self::UnsupportedVariant(variant) => {
                write!(f, "no register values for release {:04X}", variant.release)
            }
            Self::Response(reason) => write!(f, "malformed reader response: {reason}"),
            Self::RegisterStatus(status) => write!(f, "register command returned {status:02X}"),
            Self::RegisterReadback => f.write_str("register write did not hold"),
            Self::UnsupportedBitRateControl(product) => {
                write!(f, "RF speed selection is unavailable for {product:?}")
            }
            Self::RfModeStatus(status) => write!(f, "RF mode returned status {status:02X}"),
            Self::FelicaRequest(_) => f.write_str("FeliCa request rejected before sending"),
            Self::FelicaResponse(_) => {
                f.write_str("FeliCa response failed; the command may have taken effect")
            }
            Self::NoResponse => f.write_str("no card reply; the command may have taken effect"),
            Self::InputLength { maximum, actual } => {
                write!(f, "input of {actual} bytes exceeds {maximum}")
            }
        }
    }
}

/// FeliCa RF speed selectable on RC-S310 and RC-S320.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitRate {
    /// 212 kbps.
    Kbps212,
    /// 424 kbps.
    Kbps424,
}

impl BitRate {
    const fn selector(self) -> u8 {
        match self {
            Self::Kbps212 => 0x01,
            Self::Kbps424 => 0x03,
        }
    }
}

impl<E: error::Error + 'static> error::Error for Error<E> {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        match self {
            Self::Transaction(error) => Some(error),
            Self::FelicaRequest(error) | Self::FelicaResponse(error) => Some(error),
            _ => None,
        }
    }
}

/// Host wait for a card reply, covering the reader's ACK and its response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResponseWait(Duration);

impl ResponseWait {
    /// Accept a nonzero wait.
    pub fn new(duration: Duration) -> Option<Self> {
        (!duration.is_zero()).then_some(Self(duration))
    }

    /// The wait.
    pub fn duration(self) -> Duration {
        self.0
    }
}

/// Hardware observations obtained by a completed initialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReaderInfo {
    /// Descriptor fields of the device.
    pub descriptor: Descriptor,
    /// Product established from the descriptor and register observations.
    pub product: Product,
    /// The two bytes after the `59` response command, in wire order.
    pub firmware: [u8; 2],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    Off,
    On,
    /// The card can hold state that the next Polling does not clear, so the
    /// next selection switches the field off first.
    CycleRequired,
}

/// Register 25 values with different card detection results on the RC-S310
/// release 0121, firmware 2101. The setting applies to the entire selection,
/// including exchanges after Polling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rcs310RfProfile {
    SpeedDefault,
    InitialValue,
}

impl Rcs310RfProfile {
    const fn register_value(self) -> u8 {
        match self {
            Self::SpeedDefault => 0x11,
            Self::InitialValue => device::RCS310_INITIAL_RF_VALUE,
        }
    }
}

#[derive(Debug)]
enum State {
    NeedsInitialization,
    Ready {
        product: Product,
        field: Field,
        rcs310_rf_profile: Option<Rcs310RfProfile>,
    },
}

/// Exclusive reader owner. Uncertain transport failures revoke readiness.
#[derive(Debug)]
pub struct Reader<T: Transport> {
    link: Link<T>,
    state: State,
}

impl<T: Transport> Reader<T> {
    /// Own a synchronized transport with no outstanding reader command.
    pub fn new(transport: T) -> Self {
        Self {
            link: Link::new(transport),
            state: State::NeedsInitialization,
        }
    }

    fn command(&mut self, cc: u8, args: &[u8], wait: Duration) -> Result<Vec<u8>, Error<T::Error>> {
        match self.link.command(cc, args, wait) {
            Ok(response) => Ok(response.data),
            Err(e) => {
                // A rejected, never-sent request leaves reader and card state
                // unchanged unless the stream itself already requires recovery.
                if e.progress != Progress::NotSent
                    || matches!(
                        e.failure,
                        Failure::RecoveryRequired | Failure::ReconnectRequired
                    )
                {
                    self.state = State::NeedsInitialization;
                }
                Err(Error::Transaction(e))
            }
        }
    }

    /// Recover the transport, identify the reader, write the initial register
    /// values for its variant, and leave the RF field off. RC-S310 and
    /// RC-S320 are configured for 212 kbps after their register writes.
    /// Failure leaves the reader uninitialized; no command replay.
    ///
    /// The register values are those that Sony's driver package writes for
    /// the same observations. The RC-S320 family then receives `5A 80`, the
    /// form of command `5A` that the driver sends before a short card
    /// exchange. An RC-S310 answers `5A 80` with the error frame; the driver
    /// gives it only the two-bit form of `5A` around card exchanges, which
    /// this crate does not send, so it receives none. The device-side meaning
    /// of the values and of `5A` is not established here.
    ///
    /// # Errors
    ///
    /// Rejects an unsupported descriptor before sending any command, and
    /// register observations without known initial values before writing.
    /// A stream with unconfirmed command completion may require a new
    /// synchronized connection.
    pub fn initialize(&mut self) -> Result<ReaderInfo, Error<T::Error>> {
        self.state = State::NeedsInitialization;
        let descriptor = self.link.descriptor();
        let family = Family::identify(descriptor).ok_or(Error::UnsupportedDevice(descriptor))?;
        self.link.recover().map_err(Error::Transaction)?;
        let firmware = match self.command(0x58, &[], READER_WAIT)?.as_slice() {
            [low, high] => [*low, *high],
            _ => return Err(Error::Response("firmware version length")),
        };
        let product = match family {
            Family::Rcs310Ed2 => Product::Rcs310Ed2,
            Family::Rcs310 => {
                let [register_82] = self.read_registers([0x82])?;
                let (values, product) = device::rcs310(descriptor.release, register_82).ok_or(
                    Error::UnsupportedVariant(Variant {
                        release: descriptor.release,
                        register_82,
                        register_87: None,
                    }),
                )?;
                self.write_registers(values)?;
                product
            }
            Family::Rcs320 => {
                let [register_80, register_81] = self.read_registers([0x80, 0x81])?;
                self.write_registers(&[0x80, register_80 & !0x10, 0x81, register_81 | 0x80])?;
                let [register_80, register_81] = self.read_registers([0x80, 0x81])?;
                if register_80 & 0x10 != 0 || register_81 & 0x80 == 0 {
                    return Err(Error::RegisterReadback);
                }
                let [register_82, register_87] = self.read_registers([0x82, 0x87])?;
                let (values, product) =
                    device::rcs320(descriptor.release, register_82, register_87).ok_or(
                        Error::UnsupportedVariant(Variant {
                            release: descriptor.release,
                            register_82,
                            register_87: Some(register_87),
                        }),
                    )?;
                self.write_registers(values)?;
                if self.command(0x5a, &[0x80], READER_WAIT)? != [0] {
                    return Err(Error::Response("5A status"));
                }
                product
            }
        };
        self.switch_field_off()?;
        if product.supports_bit_rate_control() {
            self.apply_bit_rate(BitRate::Kbps212)?;
        }
        let info = ReaderInfo {
            descriptor,
            product,
            firmware,
        };
        self.state = State::Ready {
            product,
            field: Field::Off,
            rcs310_rf_profile: (product == Product::Rcs310
                && descriptor.release == 0x0121
                && firmware == [0x21, 0x01])
            .then_some(Rcs310RfProfile::SpeedDefault),
        };
        Ok(info)
    }

    /// Configure the reader's FeliCa bit rate with the RF field off.
    ///
    /// # Errors
    ///
    /// Requires an initialized RC-S310 or RC-S320. An unconfirmed speed
    /// setting requires initialization before further card exchanges.
    pub fn set_bit_rate(&mut self, rate: BitRate) -> Result<(), Error<T::Error>> {
        let State::Ready {
            product,
            field,
            rcs310_rf_profile,
        } = self.state
        else {
            return Err(Error::NotInitialized);
        };
        if !product.supports_bit_rate_control() {
            return Err(Error::UnsupportedBitRateControl(product));
        }
        if field != Field::Off {
            self.rf_off()?;
        }
        self.state = State::NeedsInitialization;
        self.apply_bit_rate(rate)?;
        self.state = State::Ready {
            product,
            field: Field::Off,
            rcs310_rf_profile: rcs310_rf_profile.map(|_| Rcs310RfProfile::SpeedDefault),
        };
        Ok(())
    }

    fn apply_bit_rate(&mut self, rate: BitRate) -> Result<(), Error<T::Error>> {
        // The speed command also establishes RF settings that the initial
        // register writes can disturb, even at the same speed.
        match self
            .command(0x5e, &[rate.selector()], READER_WAIT)?
            .as_slice()
        {
            [0] => Ok(()),
            [status] => Err(Error::RfModeStatus(*status)),
            _ => Err(Error::Response("RF mode status length")),
        }
    }

    fn read_registers<const N: usize>(
        &mut self,
        addresses: [u8; N],
    ) -> Result<[u8; N], Error<T::Error>> {
        let count = u8::try_from(N)
            .ok()
            .filter(|count| usize::from(*count) <= MAX_REGISTERS)
            .ok_or(Error::InputLength {
                maximum: MAX_REGISTERS,
                actual: N,
            })?;
        let mut args = Vec::with_capacity(N + 1);
        args.push(count);
        args.extend_from_slice(&addresses);
        let response = self.command(0x62, &args, READER_WAIT)?;
        match response.split_first() {
            Some((0, values)) => values
                .try_into()
                .map_err(|_| Error::Response("register read length")),
            Some((status, _)) => Err(Error::RegisterStatus(*status)),
            None => Err(Error::Response("register read length")),
        }
    }

    /// Write address and value pairs in order.
    fn write_registers(&mut self, pairs: &[u8]) -> Result<(), Error<T::Error>> {
        let count = u8::try_from(pairs.len() / 2)
            .ok()
            .filter(|count| usize::from(*count) <= MAX_REGISTERS && pairs.len().is_multiple_of(2))
            .ok_or(Error::InputLength {
                maximum: MAX_REGISTERS * 2,
                actual: pairs.len(),
            })?;
        let mut args = Vec::with_capacity(pairs.len() + 1);
        args.push(count | REGISTER_WRITE);
        args.extend_from_slice(pairs);
        match self.command(0x62, &args, READER_WAIT)?.as_slice() {
            [0] => Ok(()),
            [status] => Err(Error::RegisterStatus(*status)),
            _ => Err(Error::Response("register write length")),
        }
    }

    fn switch_field_off(&mut self) -> Result<(), Error<T::Error>> {
        if let Err(error) = self.link.stop_field() {
            self.state = State::NeedsInitialization;
            return Err(Error::Transaction(error));
        }
        Ok(())
    }

    fn field(&mut self) -> Result<&mut Field, Error<T::Error>> {
        match &mut self.state {
            State::Ready { field, .. } => Ok(field),
            State::NeedsInitialization => Err(Error::NotInitialized),
        }
    }

    /// Switch the RF field off. Call explicitly to observe failure; dropping
    /// a reader only releases the backend's OS resources.
    ///
    /// # Errors
    ///
    /// Requires initialization; a failed command leaves the reader requiring
    /// it again.
    pub fn rf_off(&mut self) -> Result<(), Error<T::Error>> {
        self.field()?;
        self.switch_field_off()?;
        *self.field()? = Field::Off;
        Ok(())
    }

    /// Switch the field off and synchronize the response stream before
    /// applying a different value to register 25 at the same bit rate.
    fn apply_rcs310_rf_profile(&mut self, profile: Rcs310RfProfile) -> Result<(), Error<T::Error>> {
        self.rf_off()?;
        let State::Ready { product, .. } = self.state else {
            return Err(Error::NotInitialized);
        };
        self.state = State::NeedsInitialization;
        self.write_registers(&[device::RF_REGISTER, profile.register_value()])?;
        self.state = State::Ready {
            product,
            field: Field::Off,
            rcs310_rf_profile: Some(profile),
        };
        Ok(())
    }

    /// Select one FeliCa card. The returned card exclusively borrows this
    /// reader, and its exchanges wait as long as this Polling.
    ///
    /// Returns `None` when the reader acknowledges Polling but sends no
    /// card reply within the per-attempt `wait`. On RC-S310 release 0121
    /// (firmware 2101), an unanswered Polling at the speed command's RF
    /// setting is followed by a field cycle and one Polling at the same
    /// speed with the initial value of register 25. Card exchanges use the
    /// setting that returned the Polling reply. Time slots are carried in
    /// the packet; handling of several answering cards is undetermined.
    ///
    /// # Errors
    ///
    /// Requires initialization. An unanswered transaction or malformed polling
    /// response requires a confirmed RF off before the next selection. An
    /// unconfirmed RF profile change requires initialization.
    pub fn poll_felica(
        &mut self,
        request: PollRequest,
        wait: ResponseWait,
    ) -> Result<Option<FelicaCard<'_, T>>, Error<T::Error>> {
        let State::Ready {
            field,
            rcs310_rf_profile,
            ..
        } = self.state
        else {
            return Err(Error::NotInitialized);
        };
        if rcs310_rf_profile == Some(Rcs310RfProfile::InitialValue) {
            self.apply_rcs310_rf_profile(Rcs310RfProfile::SpeedDefault)?;
        } else if field == Field::CycleRequired {
            self.rf_off()?;
        }
        let polling = request.encode();
        let mut reply = self.exchange(&polling, wait)?;
        if reply.is_none() && rcs310_rf_profile.is_some() {
            self.apply_rcs310_rf_profile(Rcs310RfProfile::InitialValue)?;
            reply = self.exchange(&polling, wait)?;
        }
        let Some(packet) = reply else {
            return Ok(None);
        };
        match PollResponse::parse(&packet) {
            Ok(observation) => Ok(Some(FelicaCard {
                reader: self,
                request,
                observation,
                wait,
                selection: CardSelection::Active,
            })),
            Err(error) => {
                self.require_field_cycle();
                Err(Error::FelicaResponse(error))
            }
        }
    }

    /// Carry one packet with `5C` and return the `5D` reply, or `None` when
    /// the reader acknowledged the packet but sent no reply within `wait`.
    fn exchange(
        &mut self,
        packet: &[u8],
        wait: ResponseWait,
    ) -> Result<Option<Vec<u8>>, Error<T::Error>> {
        let field = *self.field()?;
        if packet.len() > MAX_PACKET_BYTES {
            return Err(Error::InputLength {
                maximum: MAX_PACKET_BYTES,
                actual: packet.len(),
            });
        }
        let response = match self.link.command(CARD_EXCHANGE, packet, wait.duration()) {
            Ok(response) => response.data,
            Err(error) if error.is_unanswered() => {
                self.require_field_cycle();
                return Ok(None);
            }
            Err(error) => {
                if error.progress != Progress::NotSent
                    || matches!(error.failure, Failure::ReconnectRequired)
                {
                    self.state = State::NeedsInitialization;
                }
                return Err(Error::Transaction(error));
            }
        };
        if field == Field::Off {
            *self.field()? = Field::On;
        }
        if let Err(error) = felica_packet::validate_length(&response, 2) {
            self.require_field_cycle();
            return Err(Error::FelicaResponse(error));
        }
        Ok(Some(response))
    }

    fn require_field_cycle(&mut self) {
        if let State::Ready { field, .. } = &mut self.state {
            *field = Field::CycleRequired;
        }
    }
}

/// Selected FeliCa card whose operation authority is tied to one reader borrow.
///
/// [`Selection::exchange_packet`] carries one packet with `5C` and waits as
/// long as the Polling that selected the card; a missing reply is
/// [`Error::NoResponse`] and revokes further exchanges on this selection.
/// A malformed reply likewise revokes the selection. A requested field
/// cycle takes effect before the next Polling; the current selection may
/// still exchange packets until it is revoked or dropped.
#[derive(Debug)]
pub struct FelicaCard<'a, T: Transport> {
    reader: &'a mut Reader<T>,
    request: PollRequest,
    observation: PollResponse,
    wait: ResponseWait,
    selection: CardSelection,
}

#[derive(Debug)]
enum CardSelection {
    Active,
    Revoked,
}

impl<T: Transport> Selection for FelicaCard<'_, T> {
    type Error = Error<T::Error>;

    fn max_packet_len(&self) -> usize {
        MAX_PACKET_BYTES
    }

    fn poll_request(&self) -> PollRequest {
        self.request
    }

    /// IDm is a session address, not a universal persistent ID.
    fn poll_response(&self) -> &PollResponse {
        &self.observation
    }

    fn exchange_packet(&mut self, packet: &[u8]) -> Result<Vec<u8>, Error<T::Error>> {
        if matches!(self.selection, CardSelection::Revoked) {
            return Err(Error::Transaction(TransactionError {
                progress: Progress::NotSent,
                failure: Failure::RecoveryRequired,
            }));
        }
        felica_packet::validate_length(packet, 2).map_err(Error::FelicaRequest)?;
        match self.reader.exchange(packet, self.wait) {
            Ok(Some(reply)) => Ok(reply),
            Ok(None) => {
                self.selection = CardSelection::Revoked;
                Err(Error::NoResponse)
            }
            Err(error @ Error::FelicaResponse(_)) => {
                self.selection = CardSelection::Revoked;
                Err(error)
            }
            Err(error) => Err(error),
        }
    }

    fn require_field_cycle(&mut self) {
        self.reader.require_field_cycle();
    }
}
