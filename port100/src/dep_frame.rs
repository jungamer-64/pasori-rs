//! Pure NFC-DEP frame layout for the unaddressed, unchained information
//! subset. NFC-A 106 uses F0 before LEN; NFC-F starts at LEN. Neither CRC
//! nor parity bits are represented here: they belong to the radio path.
//! A valid frame does not establish an operating reader profile or PSL.

use alloc::{vec, vec::Vec};

/// RF frame envelope, excluding CRC and parity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Framing {
    /// NFC-A at 106 kbps, with F0 outside the LEN count.
    NfcA106,
    /// NFC-F at 212 or 424 kbps.
    NfcF,
}

/// Request/response direction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    /// Initiator to target.
    Request,
    /// Target to initiator.
    Response,
}

/// Complete NFC-F PSL_REQ frame for switching a passive 212 kbps activation
/// to NFC-A 106 kbps. LEN=06 includes itself, CMD1/CMD2, DID=0, BRS=0
/// (DSI/DRI divisor 1), and FSL=0 (LR=00, at most 64 Transport Data bytes).
pub const PSL_REQUEST_NFC_A_106: [u8; 6] = [0x06, 0xd4, 0x04, 0x00, 0x00, 0x00];

/// Complete NFC-F PSL_RES frame for the unaddressed DID-zero profile above.
pub const PSL_RESPONSE_NFC_A_106: [u8; 4] = [0x04, 0xd5, 0x05, 0x00];

/// Validate the response to [`PSL_REQUEST_NFC_A_106`].
pub fn validate_psl_response_nfc_a_106(frame: &[u8]) -> Result<(), FrameError> {
    if frame.len() != PSL_RESPONSE_NFC_A_106.len() || frame.first() != Some(&0x04) {
        return Err(FrameError::Length);
    }
    if frame == PSL_RESPONSE_NFC_A_106 {
        Ok(())
    } else {
        Err(FrameError::Command)
    }
}

/// Invalid pure frame input; no RF command is implied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameError {
    /// LEN is inconsistent with the supplied bytes or cannot represent them.
    Length,
    /// The required NFC-A F0 prefix is missing.
    Prefix,
    /// The request/response command does not match the expected direction.
    Command,
    /// PFB is not the exact unchained, unaddressed expected PNI.
    PacketNumber,
}

impl Direction {
    fn information(self) -> [u8; 2] {
        match self {
            Self::Request => [0xd4, 6],
            Self::Response => [0xd5, 7],
        }
    }

    fn release(self) -> [u8; 2] {
        match self {
            Self::Request => [0xd4, 0x0a],
            Self::Response => [0xd5, 0x0b],
        }
    }
}

impl Framing {
    fn encode(self, command: [u8; 2], body: &[u8]) -> Result<Vec<u8>, FrameError> {
        let length = body
            .len()
            .checked_add(3)
            .and_then(|n| u8::try_from(n).ok())
            .ok_or(FrameError::Length)?;
        let mut frame =
            Vec::with_capacity(usize::from(length) + usize::from(self == Self::NfcA106));
        if self == Self::NfcA106 {
            frame.push(0xf0);
        }
        frame.push(length);
        frame.extend(command);
        frame.extend_from_slice(body);
        Ok(frame)
    }

    fn decode(self, frame: &[u8], command: [u8; 2]) -> Result<&[u8], FrameError> {
        let frame = match self {
            Self::NfcA106 => frame.strip_prefix(&[0xf0]).ok_or(FrameError::Prefix)?,
            Self::NfcF => frame,
        };
        let [length, d, c, body @ ..] = frame else {
            return Err(FrameError::Length);
        };
        if usize::from(*length) != frame.len() {
            return Err(FrameError::Length);
        }
        if [*d, *c] != command {
            return Err(FrameError::Command);
        }
        Ok(body)
    }

    /// Construct one information frame with PNI 0..=3. The caller still
    /// applies the negotiated LR limit; this function checks the LEN byte.
    pub fn encode_information(
        self,
        direction: Direction,
        pni: u8,
        payload: &[u8],
    ) -> Result<Vec<u8>, FrameError> {
        if pni > 3 {
            return Err(FrameError::PacketNumber);
        }
        if payload.len() > 251 {
            return Err(FrameError::Length);
        }
        let mut body = Vec::with_capacity(payload.len() + 1);
        body.push(pni);
        body.extend_from_slice(payload);
        self.encode(direction.information(), &body)
    }

    /// Check the complete frame, including exact LEN and PFB/PNI. DID,
    /// NAD, chaining, supervisory and acknowledgement PDUs are excluded.
    pub fn decode_information(
        self,
        direction: Direction,
        pni: u8,
        frame: &[u8],
    ) -> Result<&[u8], FrameError> {
        let body = self.decode(frame, direction.information())?;
        let (&number, payload) = body.split_first().ok_or(FrameError::Length)?;
        if pni > 3 || number != pni {
            return Err(FrameError::PacketNumber);
        }
        Ok(payload)
    }

    /// Unaddressed Release request or response.
    pub fn release(self, direction: Direction) -> Vec<u8> {
        let [direction, command] = direction.release();
        match self {
            Self::NfcA106 => vec![0xf0, 3, direction, command],
            Self::NfcF => vec![3, direction, command],
        }
    }

    /// Validate an exact unaddressed Release frame.
    pub fn decode_release(self, direction: Direction, frame: &[u8]) -> Result<(), FrameError> {
        if !self.decode(frame, direction.release())?.is_empty() {
            return Err(FrameError::Length);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observed_106_vectors_and_f_rate_envelope() -> Result<(), FrameError> {
        let a = Framing::NfcA106;
        let f = Framing::NfcF;
        let request = [0xf0, 9, 0xd4, 6, 1, b'H', b'e', b'l', b'l', b'o'];
        let response = [0xf0, 8, 0xd5, 7, 0, b'P', b'o', b'n', b'g'];
        assert_eq!(
            a.encode_information(Direction::Request, 1, b"Hello")?,
            request
        );
        assert_eq!(
            a.encode_information(Direction::Response, 0, b"Pong")?,
            response
        );
        assert_eq!(
            a.decode_information(Direction::Response, 0, &response),
            Ok(&b"Pong"[..])
        );
        assert_eq!(
            f.encode_information(Direction::Request, 1, b"Hello")?,
            request[1..]
        );
        assert_eq!(
            a.decode_information(Direction::Request, 1, &request[1..]),
            Err(FrameError::Prefix)
        );
        assert_eq!(
            f.decode_information(Direction::Request, 1, &request),
            Err(FrameError::Length)
        );
        assert_eq!(a.release(Direction::Request), [0xf0, 3, 0xd4, 0x0a]);
        assert_eq!(a.release(Direction::Response), [0xf0, 3, 0xd5, 0x0b]);
        assert_eq!(f.release(Direction::Request), [3, 0xd4, 0x0a]);
        assert_eq!(f.release(Direction::Response), [3, 0xd5, 0x0b]);
        assert_eq!(
            a.decode_release(Direction::Response, &[0xf0, 3, 0xd5, 0x0b]),
            Ok(())
        );
        assert_eq!(
            a.decode_release(Direction::Response, &[0xf0, 4, 0xd5, 0x0b, 0]),
            Err(FrameError::Length)
        );
        Ok(())
    }

    #[test]
    fn psl_selects_nfc_a_106_only_on_the_exact_did_zero_response() {
        assert_eq!(PSL_REQUEST_NFC_A_106, [0x06, 0xd4, 0x04, 0x00, 0x00, 0x00]);
        assert_eq!(PSL_REQUEST_NFC_A_106.len(), 6);
        assert_eq!(PSL_RESPONSE_NFC_A_106, [0x04, 0xd5, 0x05, 0x00]);
        assert_eq!(
            validate_psl_response_nfc_a_106(&PSL_RESPONSE_NFC_A_106),
            Ok(())
        );
        assert_eq!(
            validate_psl_response_nfc_a_106(&[0xd5, 0x05]),
            Err(FrameError::Length)
        );
        assert_eq!(
            validate_psl_response_nfc_a_106(&[0x04, 0xd5, 0x05, 0x01]),
            Err(FrameError::Command)
        );
        assert_eq!(
            validate_psl_response_nfc_a_106(&[0xd5, 0x05, 0x00]),
            Err(FrameError::Length)
        );
        assert_eq!(
            validate_psl_response_nfc_a_106(&[0x05, 0xd5, 0x05, 0x00, 0x00]),
            Err(FrameError::Length)
        );
    }

    #[test]
    fn length_pni_direction_and_trailing_bytes_are_checked() -> Result<(), FrameError> {
        for framing in [Framing::NfcA106, Framing::NfcF] {
            for pni in 0..=3 {
                let frame = framing.encode_information(Direction::Request, pni, b"x")?;
                assert_eq!(
                    framing.decode_information(Direction::Request, pni, &frame),
                    Ok(&b"x"[..])
                );
                assert_eq!(
                    framing.decode_information(Direction::Request, (pni + 1) & 3, &frame),
                    Err(FrameError::PacketNumber)
                );
                assert_eq!(
                    framing.decode_information(Direction::Response, pni, &frame),
                    Err(FrameError::Command)
                );
                assert_eq!(
                    framing.decode_information(Direction::Request, pni, &frame[..frame.len() - 1]),
                    Err(FrameError::Length)
                );
                let mut extra = frame.clone();
                extra.push(0);
                assert_eq!(
                    framing.decode_information(Direction::Request, pni, &extra),
                    Err(FrameError::Length)
                );
                let mut flagged = frame;
                flagged[3 + usize::from(framing == Framing::NfcA106)] |= 0x10;
                assert_eq!(
                    framing.decode_information(Direction::Request, pni, &flagged),
                    Err(FrameError::PacketNumber)
                );
            }
            assert_eq!(
                framing.encode_information(Direction::Request, 4, &[]),
                Err(FrameError::PacketNumber)
            );
            assert_eq!(
                framing.encode_information(Direction::Request, 0, &[0; 252]),
                Err(FrameError::Length)
            );
            let max = framing.encode_information(Direction::Request, 3, &[0; 251])?;
            assert_eq!(
                framing
                    .decode_information(Direction::Request, 3, &max)?
                    .len(),
                251
            );
        }
        Ok(())
    }

    #[test]
    fn envelope_before_and_after_speed_transition_excludes_radio_trailer() -> Result<(), FrameError>
    {
        // The archived paired experiment used NFC-F envelopes through ATR
        // and PSL, then NFC-A envelopes for the information frames. This
        // exercises only the byte layout, not a radio-profile transition.
        let f = Framing::NfcF;
        let a = Framing::NfcA106;
        let psl_request = [6, 0xd4, 4, 0, 0, 0];
        let psl_response = [4, 0xd5, 5, 0];
        assert_eq!(f.decode(&psl_request, [0xd4, 4]), Ok(&[0, 0, 0][..]));
        assert_eq!(f.decode(&psl_response, [0xd5, 5]), Ok(&[0][..]));
        assert_eq!(a.decode(&psl_response, [0xd5, 5]), Err(FrameError::Prefix));
        for pni in 0..4 {
            for direction in [Direction::Request, Direction::Response] {
                let f_frame = f.encode_information(direction, pni, b"test")?;
                let frame = a.encode_information(direction, pni, b"test")?;
                assert_eq!(&frame[1..], &f_frame);
                assert_eq!(
                    a.decode_information(direction, pni, &f_frame),
                    Err(FrameError::Prefix)
                );
                let mut wrong_len = frame.clone();
                wrong_len[1] += 1; // Incorrectly counting F0.
                assert_eq!(
                    a.decode_information(direction, pni, &wrong_len),
                    Err(FrameError::Length)
                );
                let mut trailer = frame.clone();
                trailer.extend([0, 0]); // Not part of the software envelope.
                assert_eq!(
                    a.decode_information(direction, pni, &trailer),
                    Err(FrameError::Length)
                );
                assert_eq!(
                    a.decode_information(direction, pni, &frame),
                    Ok(&b"test"[..])
                );
            }
        }
        // No CRC or parity generation/check, bitrate negotiation, or
        // transition authorization is inferred from these pure vectors.
        Ok(())
    }
}
