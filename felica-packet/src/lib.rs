//! FeliCa card packets and the selected-card packet exchange.
//!
//! Reader layers select cards with [`PollRequest`] and carry packets for a
//! [`Selection`]; card command protocols run over that exchange. Packets here
//! include their FeliCa length byte and exclude CRC and reader envelopes.
//!
//! Identity is session data, not a universally unique or authenticated
//! credential. Polling system codes are encoded big-endian.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use core::fmt;

/// Eight-byte card identity returned by the selected system's polling response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Idm([u8; 8]);

impl Idm {
    /// Preserve the identity's wire byte order.
    pub const fn new(bytes: [u8; 8]) -> Self {
        Self(bytes)
    }

    /// Borrow the identity bytes in their wire order.
    pub const fn as_bytes(&self) -> &[u8; 8] {
        &self.0
    }
}

impl fmt::Display for Idm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02X}")?;
        }
        Ok(())
    }
}

/// A system code that can be addressed without a Polling wildcard.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SystemCode(u16);

impl SystemCode {
    /// Return `None` if either byte is the Polling wildcard `FF`.
    pub const fn new(code: u16) -> Option<Self> {
        let [high, low] = code.to_be_bytes();
        if high == 0xff || low == 0xff {
            return None;
        }
        Some(Self(code))
    }

    /// The numeric system code.
    pub const fn get(self) -> u16 {
        self.0
    }
}

/// Polling parameters outside the values the Polling command defines.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PollRequestError {
    /// Polling request code is outside `00/01/02`.
    RequestCode(u8),
    /// Polling slot selector is outside `00/01/03/07/0F`.
    TimeSlots(u8),
}

impl fmt::Display for PollRequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RequestCode(value) => write!(f, "unsupported polling request {value:02X}"),
            Self::TimeSlots(value) => write!(f, "invalid polling slot selector {value:02X}"),
        }
    }
}

impl core::error::Error for PollRequestError {}

/// A FeliCa packet whose length byte or response command is malformed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketError {
    /// Actual bytes do not match the packet's declared or required length.
    Length {
        /// Required packet length.
        expected: usize,
        /// Actual packet length.
        actual: usize,
    },
    /// Unexpected card response command.
    ResponseCode {
        /// Required response command.
        expected: u8,
        /// Actual response command.
        actual: u8,
    },
}

impl fmt::Display for PacketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Length { expected, actual } => {
                write!(f, "card packet length {actual}, expected {expected}")
            }
            Self::ResponseCode { expected, actual } => {
                write!(f, "card response {actual:02X}, expected {expected:02X}")
            }
        }
    }
}

impl core::error::Error for PacketError {}

/// Validated six-byte polling command, including its FeliCa length byte.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PollRequest {
    system: u16,
    request: u8,
    slots: u8,
}

impl PollRequest {
    /// Construct polling parameters. `FF` is a wildcard in each system-code byte.
    ///
    /// # Errors
    ///
    /// Rejects request codes outside `0..=2` and invalid slot selectors.
    pub const fn new(system: u16, request: u8, slots: u8) -> Result<Self, PollRequestError> {
        if request > 2 {
            return Err(PollRequestError::RequestCode(request));
        }
        if !matches!(slots, 0 | 1 | 3 | 7 | 15) {
            return Err(PollRequestError::TimeSlots(slots));
        }
        Ok(Self {
            system,
            request,
            slots,
        })
    }

    /// Decode a Polling command received from an initiator: six bytes,
    /// including the length byte, with command code `00`. Returns `None` for
    /// any other packet, including a Polling command whose request code or
    /// slot selector [`Self::new`] rejects.
    pub fn parse(input: &[u8]) -> Option<Self> {
        match *input {
            [6, 0, high, low, request, slots] => {
                Self::new(u16::from_be_bytes([high, low]), request, slots).ok()
            }
            _ => None,
        }
    }

    /// The requested system code, possibly holding `FF` wildcard bytes.
    pub const fn system(self) -> u16 {
        self.system
    }

    /// Whether this request addresses `system`, with `FF` in either byte of
    /// the requested system code matching any value of that byte.
    pub const fn selects(self, system: u16) -> bool {
        let [requested_high, requested_low] = self.system.to_be_bytes();
        let [high, low] = system.to_be_bytes();
        (requested_high == 0xff || requested_high == high)
            && (requested_low == 0xff || requested_low == low)
    }

    /// The request code that determines the meaning of optional response data.
    pub const fn request_code(self) -> u8 {
        self.request
    }

    /// Total number of response slots in this Polling exchange.
    pub const fn slot_count(self) -> u8 {
        self.slots + 1
    }

    /// Address a specific system and request its code, keeping the slot selector.
    pub const fn for_system(self, system: SystemCode) -> Self {
        Self {
            system: system.get(),
            request: 1,
            slots: self.slots,
        }
    }

    /// Encode the six-byte card command, without CRC or reader timeout fields.
    pub fn encode(self) -> [u8; 6] {
        let [high, low] = self.system.to_be_bytes();
        [6, 0, high, low, self.request, self.slots]
    }
}

/// Validated polling response; optional bytes depend on the polling request code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PollResponse {
    /// Selected system's manufacturing identity, in wire order.
    pub idm: Idm,
    /// Manufacturing parameters, preserved without inferring a product model.
    pub pmm: [u8; 8],
    /// Optional two-byte request data, kept in wire order.
    pub request_data: Option<[u8; 2]>,
}

impl PollResponse {
    /// Decode an 18- or 20-byte polling response, including its card length byte.
    ///
    /// # Errors
    ///
    /// Rejects malformed length, a response command other than `01`, or a packet
    /// shape that cannot contain complete identity and manufacturing parameters.
    pub fn parse(input: &[u8]) -> Result<Self, PacketError> {
        validate_length(input, 18)?;
        if input[1] != 0x01 {
            return Err(PacketError::ResponseCode {
                expected: 0x01,
                actual: input[1],
            });
        }
        if input.len() != 18 && input.len() != 20 {
            return Err(PacketError::Length {
                expected: 18,
                actual: input.len(),
            });
        }
        let mut idm = [0; 8];
        let mut pmm = [0; 8];
        idm.copy_from_slice(&input[2..10]);
        pmm.copy_from_slice(&input[10..18]);
        let request_data = input.get(18..20).map(|bytes| [bytes[0], bytes[1]]);
        Ok(Self {
            idm: Idm::new(idm),
            pmm,
            request_data,
        })
    }

    /// Encode the 18-byte response, or the 20-byte response with request
    /// data, including the length byte.
    pub fn encode(&self) -> Vec<u8> {
        let mut packet = Vec::with_capacity(20);
        packet.extend([0, 0x01]);
        packet.extend_from_slice(self.idm.as_bytes());
        packet.extend_from_slice(&self.pmm);
        if let Some(data) = self.request_data {
            packet.extend(data);
        }
        packet[0] = if self.request_data.is_some() { 20 } else { 18 };
        packet
    }
}

/// The complete, nonempty list of Polling responses reported in one exchange.
#[derive(Debug)]
pub struct PollResponses(Vec<PollResponse>);

impl PollResponses {
    /// Decode concatenated Polling packets in their reported order.
    ///
    /// # Errors
    ///
    /// Rejects empty input and malformed packets anywhere in the response.
    pub fn parse(mut input: &[u8]) -> Result<Self, PacketError> {
        let mut responses = Vec::new();
        loop {
            let length = usize::from(input.first().copied().unwrap_or(0));
            let (packet, rest) = input.split_at_checked(length).ok_or(PacketError::Length {
                expected: length,
                actual: input.len(),
            })?;
            responses.push(PollResponse::parse(packet)?);
            if rest.is_empty() {
                return Ok(Self(responses));
            }
            input = rest;
        }
    }

    /// Responses in the order reported by the reader.
    pub fn as_slice(&self) -> &[PollResponse] {
        &self.0
    }

    /// Get the response at a zero-based index for addressed card commands.
    ///
    /// # Errors
    ///
    /// Rejects an out-of-range index and duplicate full IDm values, since an
    /// addressed command cannot distinguish the cards reporting those values.
    pub fn candidate(&self, index: usize) -> Result<PollResponse, CandidateError> {
        let response = *self.0.get(index).ok_or(CandidateError::Index(index))?;
        let duplicate = self
            .0
            .iter()
            .enumerate()
            .any(|(position, other)| position != index && other.idm == response.idm);
        if duplicate {
            return Err(CandidateError::DuplicateIdm(response.idm));
        }
        Ok(response)
    }

    /// Find a unique candidate for a system-specific Polling request.
    ///
    /// Compare the lower 60 bits of the previous IDm with each response,
    /// ignoring the system number in the high nibble. This is correlation
    /// within a Polling sequence. IDm is unauthenticated and can change.
    /// Request Data may be absent. When present, it must report the requested
    /// system code.
    ///
    /// # Errors
    ///
    /// Returns an error if multiple responses match the IDm or the matching
    /// response reports a different system code.
    pub fn system_candidate(
        &self,
        previous: Idm,
        system: SystemCode,
    ) -> Result<Option<usize>, SystemMatchError> {
        let previous = u64::from_be_bytes(*previous.as_bytes());
        let mut matches = self.0.iter().enumerate().filter(|(_, response)| {
            let current = u64::from_be_bytes(*response.idm.as_bytes());
            const WITHOUT_SYSTEM_NUMBER: u64 = u64::MAX >> 4;
            (previous ^ current) & WITHOUT_SYSTEM_NUMBER == 0
        });
        let Some((index, response)) = matches.next() else {
            return Ok(None);
        };
        if matches.next().is_some() {
            return Err(SystemMatchError::AmbiguousIdm);
        }
        if let Some(data) = response.request_data {
            let reported = u16::from_be_bytes(data);
            if reported != system.get() {
                return Err(SystemMatchError::SystemCode {
                    requested: system,
                    reported,
                });
            }
        }
        Ok(Some(index))
    }
}

/// A Polling response cannot be used for addressed exchanges.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CandidateError {
    /// No Polling response exists at this index.
    Index(usize),
    /// Several Polling responses carry this same IDm.
    DuplicateIdm(Idm),
}

impl fmt::Display for CandidateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Index(index) => write!(f, "no FeliCa polling response at index {index}"),
            Self::DuplicateIdm(idm) => write!(f, "several polling responses carry IDm {idm}"),
        }
    }
}

impl core::error::Error for CandidateError {}

/// A response could not be correlated with a requested system on the card.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SystemMatchError {
    /// More than one response matched the lower 60 bits of the IDm.
    AmbiguousIdm,
    /// The matching response carried a different system code.
    SystemCode {
        /// Code addressed by Polling.
        requested: SystemCode,
        /// Code returned in Request Data.
        reported: u16,
    },
}

impl fmt::Display for SystemMatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AmbiguousIdm => f.write_str("several polling responses match the card identity"),
            Self::SystemCode {
                requested,
                reported,
            } => write!(
                f,
                "polling returned system {reported:04X}, expected {:04X}",
                requested.get()
            ),
        }
    }
}

impl core::error::Error for SystemMatchError {}

/// Check that a packet holds at least `minimum` bytes and that its length
/// byte counts the whole packet.
///
/// # Errors
///
/// Returns [`PacketError::Length`] for a shorter packet or a length byte that
/// differs from the packet length.
pub fn validate_length(input: &[u8], minimum: usize) -> Result<(), PacketError> {
    if input.len() < minimum {
        return Err(PacketError::Length {
            expected: minimum,
            actual: input.len(),
        });
    }
    let declared = usize::from(input[0]);
    if declared != input.len() {
        return Err(PacketError::Length {
            expected: declared,
            actual: input.len(),
        });
    }
    Ok(())
}

/// A FeliCa card selected by polling, whose packet exchange authority is
/// held by the implementing reader handle.
///
/// The reader layer owns the RF transfer, its wait and its failure states;
/// card command protocols own packet contents. A packet that leaves card
/// state which a new Polling does not clear, such as authentication, must be
/// declared with [`Self::require_field_cycle`] before it is sent.
pub trait Selection {
    /// Reader failure of one packet exchange. Whether the packet was sent is
    /// part of the reader's error contract.
    type Error: fmt::Debug;

    /// The Polling command that selected this card.
    fn poll_request(&self) -> PollRequest;

    /// The card's validated polling response.
    fn poll_response(&self) -> &PollResponse;

    /// Maximum packet length in either direction, including the length byte.
    fn max_packet_len(&self) -> usize;

    /// Send one packet and return the card's reply, whose length byte has
    /// been checked. The reader never replays a packet automatically; after a
    /// failure that follows sending, the packet may have taken effect.
    ///
    /// # Errors
    ///
    /// Returns the reader's failure of this exchange.
    fn exchange_packet(&mut self, packet: &[u8]) -> Result<Vec<u8>, Self::Error>;

    /// Make the next selection on this reader cycle the RF field before its
    /// request, because the card now holds state that a new Polling does not
    /// clear.
    fn require_field_cycle(&mut self);
}

/// A selection that can be replaced by Polling another system on the card.
pub trait ReselectSystem: Selection + Sized {
    /// Consume this selection, cycle the RF field and poll the specified
    /// system. A fresh selection requires a uniquely correlated response.
    /// Returns `None` when there is no matching response.
    ///
    /// # Errors
    ///
    /// Returns reader and response-correlation failures. The original
    /// selection is consumed even if the attempt fails.
    fn reselect_system(self, system: SystemCode) -> Result<Option<Self>, Self::Error>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn polling_response_list_checks_every_packet_boundary()
    -> Result<(), alloc::boxed::Box<dyn core::error::Error>> {
        let first = [18, 1, 1, 2, 3, 4, 5, 6, 7, 8, 0, 1, 2, 3, 4, 5, 6, 7];
        let second = [
            20, 1, 9, 2, 3, 4, 5, 6, 7, 8, 0, 1, 2, 3, 4, 5, 6, 7, 0x12, 0xfc,
        ];
        let responses = PollResponses::parse(&[first.as_slice(), &second].concat())?;
        let [first_reply, second_reply] = responses.as_slice() else {
            return Err("expected two replies".into());
        };
        assert_eq!(first_reply.idm.as_bytes(), &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(second_reply.idm.as_bytes(), &[9, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(second_reply.request_data, Some([0x12, 0xfc]));
        assert_eq!(
            PollResponses::parse(&[first, first].concat())?.candidate(0),
            Err(CandidateError::DuplicateIdm(first_reply.idm))
        );
        assert!(PollResponses::parse(&[]).is_err());
        assert!(PollResponses::parse(&[first.as_slice(), &[0]].concat()).is_err());
        assert!(PollResponses::parse(&[first.as_slice(), &second[..19]].concat()).is_err());
        let mut wrong_command = second;
        wrong_command[1] = 3;
        assert!(matches!(
            PollResponses::parse(&[first.as_slice(), &wrong_command].concat()),
            Err(PacketError::ResponseCode {
                expected: 1,
                actual: 3
            })
        ));
        Ok(())
    }

    #[test]
    fn system_poll_requires_a_unique_correlated_identity()
    -> Result<(), alloc::boxed::Box<dyn core::error::Error>> {
        let system = SystemCode::new(0x12fc).ok_or("system code")?;
        assert_eq!(SystemCode::new(0x12ff), None);
        assert_eq!(SystemCode::new(0xfffc), None);
        assert_eq!(
            PollRequest::new(0xffff, 2, 7)?.for_system(system).encode(),
            [6, 0, 0x12, 0xfc, 1, 7]
        );
        assert_eq!(PollRequest::new(0xffff, 2, 7)?.slot_count(), 8);

        let previous = Idm::new([0x01, 2, 3, 4, 5, 6, 7, 8]);
        let matching = [18, 1, 0x21, 2, 3, 4, 5, 6, 7, 8, 0, 1, 2, 3, 4, 5, 6, 7];
        let mut unrelated = matching;
        unrelated[9] ^= 1;
        assert_eq!(
            PollResponses::parse(&unrelated)?.system_candidate(previous, system)?,
            None
        );
        assert_eq!(
            PollResponses::parse(&[unrelated, matching].concat())?
                .system_candidate(previous, system)?,
            Some(1)
        );
        let mut duplicate = matching;
        duplicate[2] = 0x31;
        assert_eq!(
            PollResponses::parse(&[duplicate, matching].concat())?
                .system_candidate(previous, system),
            Err(SystemMatchError::AmbiguousIdm)
        );
        let mut wrong_system = [&matching[..], &[0x12, 0xfd]].concat();
        wrong_system[0] = 20;
        assert_eq!(
            PollResponses::parse(&wrong_system)?.system_candidate(previous, system),
            Err(SystemMatchError::SystemCode {
                requested: system,
                reported: 0x12fd
            })
        );
        Ok(())
    }

    #[test]
    fn polling_known_answer() -> Result<(), alloc::boxed::Box<dyn core::error::Error>> {
        assert_eq!(
            PollRequest::new(0xffff, 0, 0)?.encode(),
            [6, 0, 0xff, 0xff, 0, 0]
        );
        assert_eq!(
            PollRequest::new(0x1234, 1, 15)?.encode(),
            [6, 0, 0x12, 0x34, 1, 15]
        );
        let response = [
            20, 1, 1, 2, 3, 4, 5, 6, 7, 8, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x12,
            0x34,
        ];
        let card = PollResponse::parse(&response)?;
        assert_eq!(card.idm, Idm::new([1, 2, 3, 4, 5, 6, 7, 8]));
        assert_eq!(card.request_data, Some([0x12, 0x34]));
        assert!(matches!(
            PollRequest::new(0xffff, 0, 2),
            Err(PollRequestError::TimeSlots(2))
        ));
        Ok(())
    }

    #[test]
    fn received_polling_commands_decode_and_match_wildcards()
    -> Result<(), alloc::boxed::Box<dyn core::error::Error>> {
        let request = PollRequest::parse(&[6, 0, 0x12, 0xfc, 2, 3]).ok_or("polling")?;
        assert_eq!(request, PollRequest::new(0x12fc, 2, 3)?);
        assert!(request.selects(0x12fc));
        assert!(!request.selects(0x12fd));
        assert!(PollRequest::new(0xffff, 0, 0)?.selects(0x0003));
        assert!(PollRequest::new(0x12ff, 0, 0)?.selects(0x12fc));
        assert!(!PollRequest::new(0x12ff, 0, 0)?.selects(0x88b4));
        assert!(PollRequest::new(0xfffc, 0, 0)?.selects(0x12fc));
        // Undefined parameters, a wrong length and other commands are not Polling.
        assert_eq!(PollRequest::parse(&[6, 0, 0x12, 0xfc, 3, 0]), None);
        assert_eq!(PollRequest::parse(&[6, 0, 0x12, 0xfc, 0, 2]), None);
        assert_eq!(PollRequest::parse(&[7, 0, 0x12, 0xfc, 0, 0, 0]), None);
        assert_eq!(PollRequest::parse(&[6, 4, 1, 2, 3, 4]), None);
        Ok(())
    }

    #[test]
    fn polling_responses_encode_with_and_without_request_data() {
        let idm = Idm::new([1, 2, 3, 4, 5, 6, 7, 8]);
        let pmm = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let response = PollResponse {
            idm,
            pmm,
            request_data: None,
        };
        assert_eq!(
            response.encode(),
            [
                18, 1, 1, 2, 3, 4, 5, 6, 7, 8, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88
            ]
        );
        let response = PollResponse {
            request_data: Some([0, 0x83]),
            ..response
        };
        let encoded = response.encode();
        assert_eq!(encoded.len(), 20);
        assert_eq!(encoded[0], 20);
        assert_eq!(encoded[18..], [0, 0x83]);
        assert_eq!(PollResponse::parse(&encoded), Ok(response));
    }
}
