//! FeliCa Polling, negotiated rate and selected packet exchange.

use super::{
    BitRate, Error, Field, MAX_PACKET_BYTES, RECEIVE_TIMEOUT, Reader, ResponseWait, Settings,
    WHOLE_BYTES,
};
use crate::transport::Transport;
use alloc::vec::Vec;
use felica_packet::{
    PollRequest, PollResponse, PollResponses, ReselectSystem, Selection, SystemCode,
};

impl<T: Transport> Reader<T> {
    /// Poll at 212 kbps and select the first reported card.
    ///
    /// Returns None when no card replies. Use [Self::poll_felica_candidates]
    /// to inspect the responses before selecting one.
    ///
    /// # Errors
    ///
    /// Requires initialization. Returns failures in Polling or the selected
    /// card's RF settings.
    pub fn poll_felica(
        &mut self,
        request: PollRequest,
        wait: ResponseWait,
    ) -> Result<Option<FelicaCard<'_, T>>, Error<T::Error>> {
        self.poll_felica_candidates(request, wait)?
            .map(|poll| poll.select(0))
            .transpose()
    }

    /// Poll at 212 kbps and retain every response reported by the reader in
    /// this exchange. When no card replies, confirms RF off before returning
    /// None. The rate for future exchanges is established when a candidate
    /// is selected.
    ///
    /// # Errors
    ///
    /// Requires initialization. An RF failure or malformed Polling response
    /// requires a field cycle before the next selection. If stopping after
    /// an unanswered Polling fails, returns the stop error and leaves the
    /// field state unknown or requires initialization if the link failed.
    pub fn poll_felica_candidates(
        &mut self,
        request: PollRequest,
        wait: ResponseWait,
    ) -> Result<Option<FelicaPoll<'_, T>>, Error<T::Error>> {
        let session = self.session()?;
        let (field, settings) = (session.field, session.settings);
        if matches!(field, Field::On { cycle: true } | Field::Unknown) {
            self.rf_off()?;
        }
        if settings != Settings::Applied(BitRate::Kbps212) {
            self.apply(BitRate::Kbps212)?;
        }
        // InCommRF switches the field on.
        self.set_field(Field::On { cycle: false });
        let responses = self.in_comm_rf(&request.encode(), wait).and_then(|reply| {
            reply
                .map(|packet| PollResponses::parse(&packet).map_err(Error::FelicaResponse))
                .transpose()
        });
        match responses {
            Ok(Some(responses)) => Ok(Some(FelicaPoll {
                reader: self,
                request,
                responses,
                wait,
            })),
            Ok(None) => {
                self.rf_off()?;
                Ok(None)
            }
            Err(error) => {
                self.require_field_cycle();
                Err(error)
            }
        }
    }

    /// Send one FeliCa packet with InCommRF and return the card's bytes, or
    /// `None` when no reply arrived within `wait`.
    fn in_comm_rf(
        &mut self,
        packet: &[u8],
        wait: ResponseWait,
    ) -> Result<Option<Vec<u8>>, Error<T::Error>> {
        let mut args = Vec::with_capacity(packet.len() + 2);
        args.extend_from_slice(&wait.0.to_le_bytes());
        args.extend_from_slice(packet);
        let response = self.command_waiting(0x04, &args, wait.host_wait(packet))?;
        // The bit count and the card bytes follow the status only when the
        // reader received card bytes.
        let Some((&status, reply)) = response.split_first_chunk::<4>() else {
            return Err(Error::Response("InCommRF length"));
        };
        match (u32::from_le_bytes(status), reply) {
            (0, [] | [_]) | (RECEIVE_TIMEOUT, _) => Ok(None),
            (0, [WHOLE_BYTES, data @ ..]) => Ok(Some(data.to_vec())),
            (0, [bits, ..]) => Err(Error::CardReplyBitCount(*bits)),
            (status, _) => {
                self.require_field_cycle();
                Err(Error::RfStatus(status))
            }
        }
    }

    /// Carry one FeliCa packet of a card selected at `rate`.
    fn felica_exchange(
        &mut self,
        rate: BitRate,
        packet: &[u8],
        wait: ResponseWait,
    ) -> Result<Vec<u8>, Error<T::Error>> {
        let session = self.session()?;
        if !matches!(session.field, Field::On { .. }) || session.settings != Settings::Applied(rate)
        {
            return Err(Error::FieldReset);
        }
        let reply = self.in_comm_rf(packet, wait)?.ok_or(Error::NoResponse)?;
        felica_packet::validate_length(&reply, 2).map_err(Error::FelicaResponse)?;
        Ok(reply)
    }
}

/// Observed Polling responses. The reader remains exclusively borrowed until
/// the caller chooses one candidate or drops the observation.
#[derive(Debug)]
pub struct FelicaPoll<'a, T: Transport> {
    reader: &'a mut Reader<T>,
    request: PollRequest,
    responses: PollResponses,
    wait: ResponseWait,
}

impl<'a, T: Transport> FelicaPoll<'a, T> {
    /// Candidates in the reader's response order.
    pub fn responses(&self) -> &[PollResponse] {
        self.responses.as_slice()
    }

    /// Use the response at this zero-based index for future card commands.
    /// With Request Code 02, use 424 kbps after the reader accepts that rate
    /// if this candidate advertises automatic switching and 424 kbps and
    /// its IC code permits the switch.
    ///
    /// # Errors
    ///
    /// Rejects an out-of-range index or a duplicate IDm before further
    /// transfer. If the settings change fails, no card selection is returned.
    pub fn select(self, index: usize) -> Result<FelicaCard<'a, T>, Error<T::Error>> {
        let observation = self
            .responses
            .candidate(index)
            .map_err(Error::PollingCandidate)?;
        let rate = if self.request.request_code() == 2 && supports_automatic_424(&observation) {
            if let Err(error) = self.reader.apply(BitRate::Kbps424) {
                self.reader.require_field_cycle();
                return Err(error);
            }
            BitRate::Kbps424
        } else {
            BitRate::Kbps212
        };
        Ok(FelicaCard {
            reader: self.reader,
            rate,
            request: self.request,
            observation,
            wait: self.wait,
        })
    }
}

/// Whether request data of request code `02` lets the exchange run at
/// 424 kbps.
fn supports_automatic_424(observation: &PollResponse) -> bool {
    const AUTOMATIC_AND_424: u8 = 0x82;
    // The driver withholds 424 kbps from IC code 0B.
    observation.pmm[1] != 0x0b
        && observation
            .request_data
            .is_some_and(|[_, flags]| flags & AUTOMATIC_AND_424 == AUTOMATIC_AND_424)
}

/// Selected FeliCa card whose operation authority is tied to one reader borrow.
///
/// [`Selection::exchange_packet`] carries one packet with InCommRF at the
/// rate the selection chose and waits as long as the Polling that selected
/// the card; a missing reply is [`Error::NoResponse`].
#[derive(Debug)]
pub struct FelicaCard<'a, T: Transport> {
    reader: &'a mut Reader<T>,
    rate: BitRate,
    request: PollRequest,
    observation: PollResponse,
    wait: ResponseWait,
}

impl<T: Transport> FelicaCard<'_, T> {
    /// The rate of this card's exchanges.
    pub fn rate(&self) -> BitRate {
        self.rate
    }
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
        felica_packet::validate_length(packet, 2).map_err(Error::FelicaRequest)?;
        self.reader.felica_exchange(self.rate, packet, self.wait)
    }

    fn require_field_cycle(&mut self) {
        self.reader.require_field_cycle();
    }
}

impl<T: Transport> ReselectSystem for FelicaCard<'_, T> {
    fn reselect_system(self, system: SystemCode) -> Result<Option<Self>, Self::Error> {
        self.reader.rf_off()?;
        let request = self.request.for_system(system);
        let Some(poll) = self.reader.poll_felica_candidates(request, self.wait)? else {
            return Ok(None);
        };
        match poll
            .responses
            .system_candidate(self.observation.idm, system)
        {
            Ok(Some(index)) => poll.select(index).map(Some),
            Ok(None) => Ok(None),
            Err(error) => Err(Error::SystemMatch(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiation_needs_both_flags_and_an_ic_code_other_than_0b() {
        let response = |ic, flags| PollResponse {
            idm: felica_packet::Idm::new([0; 8]),
            pmm: [0, ic, 0, 0, 0, 0, 0, 0],
            request_data: Some([0, flags]),
        };
        assert!(supports_automatic_424(&response(0x32, 0x83)));
        assert!(!supports_automatic_424(&response(0x32, 0x81)));
        assert!(!supports_automatic_424(&response(0x32, 0x02)));
        assert!(!supports_automatic_424(&response(0x0b, 0x83)));
    }
}
