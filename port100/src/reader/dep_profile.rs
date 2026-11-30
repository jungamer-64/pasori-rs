//! Shared constraints of the supported passive NFC-DEP reader profiles.

use super::{Error, settings::Firmware};
use crate::dep_frame::{Direction, Framing};
use alloc::vec::Vec;
use core::fmt;

// ECMA-340 §12.2 and Tables 5–6. Transport Data starts after LEN and
// includes CMD1, CMD2 and PFB for unaddressed information PDUs.
const TRANSPORT_DATA_LIMIT: [usize; 4] = [64, 128, 192, 252];
const LR_MASK: u8 = 0x30;
const INFORMATION_HEADER_BYTES: usize = 3;
pub(super) const LOCAL_PP: u8 = 0;

/// Largest application payload accepted by the current unaddressed DEP profile.
/// The local PP advertises LR=00 and the PSL request selects FSL=00, leaving
/// 61 bytes after CMD1, CMD2 and PFB in the 64-byte Transport Data limit.
pub const MAX_DEP_PAYLOAD_BYTES: usize =
    TRANSPORT_DATA_LIMIT[((LOCAL_PP & LR_MASK) >> 4) as usize] - INFORMATION_HEADER_BYTES;

pub(super) fn supports_peer_parameters(pp: u8) -> bool {
    // All four LR values can receive the smallest profile we send.
    pp & !LR_MASK == 0
}

pub(super) fn require_supported_firmware<E>(firmware: Firmware) -> Result<(), DepError<E>> {
    if firmware.version == 0x0111 && firmware.option_60 == 6 {
        Ok(())
    } else {
        Err(DepError::UnsupportedFirmware)
    }
}

pub(super) fn nfcid3(suffix: [u8; 6]) -> [u8; 10] {
    let mut identity = [0; 10];
    identity[..2].copy_from_slice(&[1, 0xfe]);
    identity[2..8].copy_from_slice(&suffix);
    identity
}

pub(super) fn encode_information<E>(
    framing: Framing,
    direction: Direction,
    pni: u8,
    payload: &[u8],
) -> Result<Vec<u8>, DepError<E>> {
    if payload.len() > MAX_DEP_PAYLOAD_BYTES {
        return Err(DepError::PayloadLength(payload.len()));
    }
    framing
        .encode_information(direction, pni, payload)
        .map_err(|_| DepError::UnexpectedFrame)
}

pub(super) fn decode_information<E>(
    framing: Framing,
    direction: Direction,
    pni: u8,
    frame: &[u8],
) -> Result<&[u8], DepError<E>> {
    let payload = framing
        .decode_information(direction, pni, frame)
        .map_err(|_| DepError::UnexpectedFrame)?;
    if payload.len() > MAX_DEP_PAYLOAD_BYTES {
        return Err(DepError::UnexpectedFrame);
    }
    Ok(payload)
}

/// Why a passive NFC-DEP operation could not complete (either role).
#[derive(Debug)]
pub enum DepError<E> {
    /// Reader transaction or RF status, including uncertainty about delivery.
    Reader(Error<E>),
    /// The firmware/option combination has not been qualified for this profile.
    UnsupportedFirmware,
    /// The session does not have authority to execute this operation.
    SessionUnavailable,
    /// Peer framing, activation parameters or packet number is unsupported.
    UnexpectedFrame,
    /// The outgoing payload exceeds the unchained profile; no bytes were sent.
    PayloadLength(usize),
}

impl<E: fmt::Debug> fmt::Display for DepError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reader(error) => error.fmt(f),
            Self::UnsupportedFirmware => f.write_str("unsupported passive DEP firmware profile"),
            Self::SessionUnavailable => f.write_str("passive DEP session unavailable"),
            Self::UnexpectedFrame => f.write_str("unexpected or unsupported passive DEP frame"),
            Self::PayloadLength(n) => {
                write!(
                    f,
                    "passive DEP payload length {n} exceeds {MAX_DEP_PAYLOAD_BYTES}"
                )
            }
        }
    }
}

impl<E: core::error::Error + 'static> core::error::Error for DepError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Reader(error) => Some(error),
            _ => None,
        }
    }
}

impl<E> From<Error<E>> for DepError<E> {
    fn from(error: Error<E>) -> Self {
        Self::Reader(error)
    }
}
