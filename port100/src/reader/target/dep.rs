//! Bounded passive NFC-F DEP target, based on the RC-S380/S 0111/0006
//! paired-reader captures. This subset does not implement LLCP, PSL,
//! retransmission, chaining, DID/NAD, active mode, or NFC-A activation.
use super::{
    BitRate, Error, Radio, Reader, TargetLink, TargetReply, TargetWait, Transport, felica_code,
};
use crate::dep_frame::{Direction, Framing};
use alloc::vec::Vec;
use core::mem;

use super::super::dep_profile::{
    DepError, LOCAL_PP, decode_information, encode_information, nfcid3, require_supported_firmware,
    supports_peer_parameters,
};

/// Validated event from the selected peer, with no RF length/header bytes.
#[derive(Debug, PartialEq, Eq)]
pub enum DepTargetEvent {
    /// One unchained DEP_REQ with the expected PNI.
    Request(Vec<u8>),
    /// A valid RLS_REQ; reply separately with [`PassiveDepTarget::release`].
    Release,
}

#[derive(Debug)]
enum Phase {
    Prepared,
    Pending(Vec<u8>),
    Reply(u8),
    Release,
    Revoked,
}

/// Exclusive passive NFC-DEP session at one NFC-F rate. Only the observed
/// no-DID/no-NAD, no-general-bytes activation profile is admitted. All failed
/// transfers revoke the session; finish remains a separate recovery boundary.
#[derive(Debug)]
pub struct PassiveDepTarget<'r, T: Transport> {
    link: TargetLink<'r, T>,
    rate: BitRate,
    identity: [u8; 10],
    next_pni: u8,
    phase: Phase,
}

impl<T: Transport> Reader<T> {
    /// Prepare an NFC-F DEP target after initialization. Only the observed
    /// firmware 0111, option-60 0006 is currently admitted. The advertised
    /// NFCID2 is 01 FE followed by `suffix`; the profile uses that NFCID2
    /// followed by two zero bytes as NFCID3. Call `activate` to await ATR_REQ.
    pub fn listen_passive_dep(
        &mut self,
        rate: BitRate,
        suffix: [u8; 6],
    ) -> Result<PassiveDepTarget<'_, T>, DepError<T::Error>> {
        let (firmware, _) = self.ready()?;
        require_supported_firmware(firmware)?;
        let identity = nfcid3(suffix);
        let mut activation = [0; 24];
        activation[6..14].copy_from_slice(&identity[..8]);
        activation[14..].fill(0xff);
        let link = self.prepare_target(Radio::FelicaReader(rate), activation)?;
        Ok(PassiveDepTarget {
            link,
            rate,
            identity,
            next_pni: 0,
            phase: Phase::Prepared,
        })
    }
}

impl<T: Transport> PassiveDepTarget<'_, T> {
    fn checked(&self, reply: TargetReply, activated: bool) -> Result<Vec<u8>, DepError<T::Error>> {
        if reply.status != 0 {
            return Err(Error::RfStatus(reply.status).into());
        }
        if reply.rate != felica_code(self.rate) || reply.activated != Some(activated) {
            return Err(DepError::UnexpectedFrame);
        }
        Ok(reply.data)
    }

    /// Receive and validate ATR_REQ, then send ATR_RES while arming reception
    /// of the first DEP_REQ or RLS_REQ in the same reader transaction.
    pub fn activate(&mut self, wait: TargetWait) -> Result<(), DepError<T::Error>> {
        if !matches!(self.phase, Phase::Prepared) {
            return Err(DepError::SessionUnavailable);
        }
        self.phase = Phase::Revoked;
        let reply = self
            .link
            .exchange(true, wait.0, &[], super::ReplyMode::Host)?;
        let atr = self.checked(reply, true)?;
        let [17, 0xd4, 0, attributes @ ..] = atr.as_slice() else {
            return Err(DepError::UnexpectedFrame);
        };
        let Some((peer, [0, 0, 0, pp])) = attributes.split_first_chunk::<10>() else {
            return Err(DepError::UnexpectedFrame);
        };
        if *peer != self.identity || !supports_peer_parameters(*pp) {
            return Err(DepError::UnexpectedFrame);
        }
        let mut response = [0; 18];
        response[..3].copy_from_slice(&[18, 0xd5, 1]);
        response[3..13].copy_from_slice(&self.identity);
        response[13..].copy_from_slice(&[0, 0, 0, 8, LOCAL_PP]);
        let reply = self
            .link
            .exchange(false, wait.0, &response, super::ReplyMode::Host)?;
        self.phase = Phase::Pending(self.checked(reply, false)?);
        Ok(())
    }

    /// Take the frame already received in the preceding combined exchange.
    /// Unsupported frames revoke the link without responding or retrying.
    pub fn receive(&mut self) -> Result<DepTargetEvent, DepError<T::Error>> {
        if !matches!(self.phase, Phase::Pending(_)) {
            return Err(DepError::SessionUnavailable);
        }
        let Phase::Pending(frame) = mem::replace(&mut self.phase, Phase::Revoked) else {
            unreachable!()
        };
        if Framing::NfcF
            .decode_release(Direction::Request, &frame)
            .is_ok()
        {
            self.phase = Phase::Release;
            return Ok(DepTargetEvent::Release);
        }
        let payload = decode_information(Framing::NfcF, Direction::Request, self.next_pni, &frame)?;
        self.phase = Phase::Reply(self.next_pni);
        Ok(DepTargetEvent::Request(payload.to_vec()))
    }

    /// Answer one request and arm reception of the next one atomically at
    /// the reader. An oversized payload leaves the response pending. A timeout
    /// or malformed reply leaves delivery uncertain.
    pub fn respond_and_wait(
        &mut self,
        payload: &[u8],
        wait: TargetWait,
    ) -> Result<(), DepError<T::Error>> {
        let Phase::Reply(pni) = self.phase else {
            return Err(DepError::SessionUnavailable);
        };
        let frame = encode_information(Framing::NfcF, Direction::Response, pni, payload)?;
        self.phase = Phase::Revoked;
        let reply = self
            .link
            .exchange(false, wait.0, &frame, super::ReplyMode::Host)?;
        let pending = self.checked(reply, false)?;
        self.next_pni = (pni + 1) & 3;
        self.phase = Phase::Pending(pending);
        Ok(())
    }

    /// Respond to the validated RLS_REQ exactly once. Success is reader
    /// completion of the RLS_RES send, not proof that the initiator got it.
    pub fn release(&mut self) -> Result<(), DepError<T::Error>> {
        if !matches!(self.phase, Phase::Release) {
            return Err(DepError::SessionUnavailable);
        }
        self.phase = Phase::Revoked;
        let response = Framing::NfcF.release(Direction::Response);
        let reply = self
            .link
            .exchange(false, 0, &response, super::ReplyMode::Host)?;
        if !self.checked(reply, false)?.is_empty() {
            return Err(DepError::UnexpectedFrame);
        }
        Ok(())
    }

    /// Reinitialize to RF-off readiness, independently of protocol Release.
    /// This consumes the session even on failure. If reinitialization fails,
    /// the reader requires initialization before another session can start.
    ///
    /// A single call is valid:
    /// ```
    /// use port100::{reader::{Error, PassiveDepTarget}, transport::Transport};
    /// fn finish_once<T: Transport>(target: PassiveDepTarget<'_, T>) -> Result<(), Error<T::Error>> {
    ///     target.finish()
    /// }
    /// ```
    /// The first result cannot authorize a second call on the same target:
    /// ```compile_fail,E0382
    /// use port100::{reader::{Error, PassiveDepTarget}, transport::Transport};
    /// fn finish_twice<T: Transport>(target: PassiveDepTarget<'_, T>) -> Result<(), Error<T::Error>> {
    ///     let _first = target.finish();
    ///     target.finish()
    /// }
    /// ```
    pub fn finish(self) -> Result<(), Error<T::Error>> {
        self.link.finish()
    }
}
