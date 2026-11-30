//! Passive NFC-DEP initiator profiles for the known Port-100 firmware identity.
use super::dep_profile::{
    DepError, LOCAL_PP, decode_information, encode_information, nfcid3, require_supported_firmware,
    supports_peer_parameters,
};
use super::settings::CrcCheck;
use super::{BitRate, Error, Field, Reader, ResponseWait, Settings, State, Transport};
use crate::dep_frame::{
    Direction, Framing, PSL_REQUEST_NFC_A_106, validate_psl_response_nfc_a_106,
};
use alloc::vec::Vec;
use iso14443::WaitIndex;

/// Exclusive passive NFC-DEP initiator. The ordinary profile is NFC-F
/// 212/424; [`Reader::activate_passive_dep_nfc_a106`] is an experimental
/// NFC-F 212 activation, PSL, then NFC-A 106 settings and framing candidate.
/// Neither profile implements
/// DID/NAD, retransmission, chaining or LLCP. Each uncertain transfer revokes
/// the selection; call `finish` separately even after Release.
#[derive(Debug)]
pub struct PassiveDepLink<'a, T: Transport> {
    reader: &'a mut Reader<T>,
    identity: [u8; 10],
    response_wait: ResponseWait,
    framing: Framing,
    pni: Option<u8>,
}

impl<T: Transport> Reader<T> {
    /// Activate the expected NFC-F DEP peer on firmware 0111/option60 0006.
    /// Polling is followed by ATR_REQ only if the complete observed NFCID2
    /// and all-FF PAD match the caller's expected peer. No discovery retry.
    /// `poll_wait` and `atr_wait` bound the two activation exchanges. The
    /// peer's ATR_RES timeout sets the wait for subsequent exchanges.
    ///
    /// # Errors
    ///
    /// A failed activation after RF setup requires reinitialization or
    /// explicit RF-off recovery. An invalid ATR_RES timeout is rejected
    /// before any DEP_REQ is sent.
    pub fn activate_passive_dep(
        &mut self,
        rate: BitRate,
        suffix: [u8; 6],
        poll_wait: ResponseWait,
        atr_wait: ResponseWait,
    ) -> Result<PassiveDepLink<'_, T>, DepError<T::Error>> {
        self.activate_passive_dep_profile(rate, suffix, poll_wait, atr_wait, None)
    }

    /// Experimental profile: activate a passive NFC-DEP peer by NFC-F 212
    /// kbps, then switch to NFC-A 106 kbps using the exact DID-zero PSL exchange.
    /// This is a candidate for the S380 Initiator -> S360 Target direction; it
    /// is not direct NFC-A DEP polling and does not imply published support or
    /// successful hardware qualification.
    /// The RF field remains on while InSetRF/InSetProtocol switch the active
    /// session to NFC-A 106 with reader-managed CRC_A and parity.
    ///
    /// The profile is limited to firmware 0111 / option-60 0006. The short
    /// hardware example is not a qualification of complete multi-roundtrip
    /// communication or Release; callers must retain each result separately.
    pub fn activate_passive_dep_nfc_a106(
        &mut self,
        suffix: [u8; 6],
        poll_wait: ResponseWait,
        atr_wait: ResponseWait,
        psl_wait: ResponseWait,
    ) -> Result<PassiveDepLink<'_, T>, DepError<T::Error>> {
        self.activate_passive_dep_profile(
            BitRate::Kbps212,
            suffix,
            poll_wait,
            atr_wait,
            Some(psl_wait),
        )
    }

    fn activate_passive_dep_profile(
        &mut self,
        rate: BitRate,
        suffix: [u8; 6],
        poll_wait: ResponseWait,
        atr_wait: ResponseWait,
        psl_wait: Option<ResponseWait>,
    ) -> Result<PassiveDepLink<'_, T>, DepError<T::Error>> {
        let (firmware, field) = self.ready()?;
        require_supported_firmware(firmware)?;
        let identity = nfcid3(suffix);
        if field != Field::Off {
            self.rf_off()?;
        }
        // Revoke ordinary reader authority before the first activation
        // setting, not after both settings have been accepted. In particular,
        // a well-framed nonzero or malformed settings response does not poison
        // the wire Link by itself. A failed setup must still leave this DEP
        // activation unavailable until explicit recovery/initialization.
        self.state = State::NeedsInitialization;
        self.apply_settings(firmware, Settings::Felica(rate))?;
        let poll = self
            .card_reply(&[6, 0, 0xff, 0xff, 0, 0], poll_wait)?
            .whole_bytes()?;
        if poll.len() != 18
            || poll[..2] != [18, 1]
            || poll[2..10] != identity[..8]
            || poll[10..] != [0xff; 8]
        {
            return Err(DepError::UnexpectedFrame);
        }
        let mut atr = [0; 17];
        atr[..3].copy_from_slice(&[17, 0xd4, 0]);
        atr[3..13].copy_from_slice(&identity);
        atr[13..].copy_from_slice(&[0, 0, 0, LOCAL_PP]);
        let reply = self.card_reply(&atr, atr_wait)?.whole_bytes()?;
        let [18, 0xd5, 1, attributes @ ..] = reply.as_slice() else {
            return Err(DepError::UnexpectedFrame);
        };
        let Some((peer, [0, 0, 0, wait_index, pp])) = attributes.split_first_chunk::<10>() else {
            return Err(DepError::UnexpectedFrame);
        };
        if *peer != identity || !supports_peer_parameters(*pp) {
            return Err(DepError::UnexpectedFrame);
        }
        // ECMA-340 §12.6.1.2.1 uses the same carrier-period scale as ISO-DEP.
        let response_wait = WaitIndex::new(*wait_index)
            .and_then(|index| ResponseWait::new(index.duration()))
            .ok_or(DepError::UnexpectedFrame)?;
        let framing = if let Some(psl_wait) = psl_wait {
            let reply = self
                .card_reply(&PSL_REQUEST_NFC_A_106, psl_wait)?
                .whole_bytes()?;
            validate_psl_response_nfc_a_106(&reply).map_err(|_| DepError::UnexpectedFrame)?;
            self.apply_settings(firmware, Settings::TypeA(CrcCheck::Reader))?;
            Framing::NfcA106
        } else {
            Framing::NfcF
        };
        Ok(PassiveDepLink {
            reader: self,
            identity,
            response_wait,
            framing,
            pni: Some(0),
        })
    }
}

impl<T: Transport> PassiveDepLink<'_, T> {
    /// Exact peer identifier checked during activation.
    pub fn peer_identity(&self) -> [u8; 10] {
        self.identity
    }

    /// Send one unchained request, checking the complete response and PNI.
    /// An oversized payload leaves the selection usable. A malformed response
    /// or timeout consumes the selection without replay.
    pub fn exchange(&mut self, payload: &[u8]) -> Result<Vec<u8>, DepError<T::Error>> {
        let pni = self.pni.ok_or(DepError::SessionUnavailable)?;
        let frame = encode_information(self.framing, Direction::Request, pni, payload)?;
        self.pni = None;
        let reply = self
            .reader
            .card_reply(&frame, self.response_wait)?
            .whole_bytes()?;
        let data = decode_information(self.framing, Direction::Response, pni, &reply)?;
        self.pni = Some((pni + 1) & 3);
        Ok(data.to_vec())
    }

    /// One explicit Release. Only the exact RLS_RES is accepted. A failure
    /// also revokes the link; neither Release nor a request may be repeated.
    pub fn release(&mut self) -> Result<(), DepError<T::Error>> {
        self.pni.take().ok_or(DepError::SessionUnavailable)?;
        let request = self.framing.release(Direction::Request);
        let reply = self
            .reader
            .card_reply(&request, self.response_wait)?
            .whole_bytes()?;
        self.framing
            .decode_release(Direction::Response, &reply)
            .map_err(|_| DepError::UnexpectedFrame)
    }

    /// Reinitialize to RF-off readiness, independently of protocol success.
    /// This consumes the session even on failure. If reinitialization fails,
    /// the reader requires initialization before another session can start.
    ///
    /// A single call is valid:
    /// ```
    /// use port100::{reader::{Error, PassiveDepLink}, transport::Transport};
    /// fn finish_once<T: Transport>(link: PassiveDepLink<'_, T>) -> Result<(), Error<T::Error>> {
    ///     link.finish()
    /// }
    /// ```
    /// The first result cannot authorize a second call on the same link:
    /// ```compile_fail,E0382
    /// use port100::{reader::{Error, PassiveDepLink}, transport::Transport};
    /// fn finish_twice<T: Transport>(link: PassiveDepLink<'_, T>) -> Result<(), Error<T::Error>> {
    ///     let _first = link.finish();
    ///     link.finish()
    /// }
    /// ```
    pub fn finish(self) -> Result<(), Error<T::Error>> {
        self.reader.initialize().map(|_| ())
    }
}
