//! FeliCa Polling and selected packet exchange.

use super::{
    BitRate, Error, Field, MAX_FRAME_BYTES, Reader, Received, ResponseWait, settings::Settings,
};
use crate::transport::Transport;
use alloc::vec::Vec;
use felica_packet::{
    PollRequest, PollResponse, PollResponses, ReselectSystem, Selection, SystemCode,
};

const POLLING_RECEIVE: u8 = 0x03;

impl<T: Transport> Reader<T> {
    /// Poll at the supplied rate and select the first reported card.
    ///
    /// Returns None when no card replies. Use [Self::poll_felica_candidates]
    /// to inspect the responses before selecting one.
    ///
    /// # Errors
    ///
    /// Requires initialization and rejects malformed Polling responses.
    pub fn poll_felica(
        &mut self,
        rate: BitRate,
        request: PollRequest,
        wait: ResponseWait,
    ) -> Result<Option<FelicaCard<'_, T>>, Error<T::Error>> {
        self.poll_felica_candidates(rate, request, wait)?
            .map(|poll| poll.select(0))
            .transpose()
    }

    /// Poll at the supplied rate and retain every response reported by the
    /// reader in this exchange. Returns None when no card replies.
    ///
    /// # Errors
    ///
    /// Requires initialization. Multi-slot Polling must finish restoring
    /// single-packet reception before any candidate can be selected. An RF
    /// failure or malformed response requires a field cycle before reuse.
    pub fn poll_felica_candidates(
        &mut self,
        rate: BitRate,
        request: PollRequest,
        wait: ResponseWait,
    ) -> Result<Option<FelicaPoll<'_, T>>, Error<T::Error>> {
        let settings = Settings::Felica(rate);
        self.configure(settings)?;
        let responses = self
            .receive_polling(settings, request, wait)
            .and_then(|reply| {
                reply
                    .map(|received| {
                        let bytes = received.whole_bytes()?;
                        PollResponses::parse(&bytes).map_err(Error::FelicaResponse)
                    })
                    .transpose()
            });
        match responses {
            Ok(responses) => Ok(responses.map(|responses| FelicaPoll {
                reader: self,
                rate,
                request,
                responses,
                wait,
            })),
            Err(error) => {
                self.require_field_cycle();
                Err(error)
            }
        }
    }

    fn receive_polling(
        &mut self,
        settings: Settings,
        request: PollRequest,
        wait: ResponseWait,
    ) -> Result<Option<Received>, Error<T::Error>> {
        if request.slot_count() == 1 {
            return self.transceive(settings, &request.encode(), wait);
        }

        // The driver enables protocol tag 03 around multi-slot Polling.
        // Leave the field unqualified until the ordinary setting is restored.
        self.set_protocol(&[POLLING_RECEIVE, 1])?;
        let received = self.in_comm_rf(&request.encode(), wait)?;
        self.status_command(0x02, &[POLLING_RECEIVE, 0])?;
        self.set_field(Field::On {
            settings,
            cycle: false,
        });
        Ok(received)
    }

    /// Carry one FeliCa packet and return the card's packet, whose length
    /// byte has been checked.
    fn felica_exchange(
        &mut self,
        settings: Settings,
        packet: &[u8],
        wait: ResponseWait,
    ) -> Result<Option<Vec<u8>>, Error<T::Error>> {
        let Some(received) = self.transceive(settings, packet, wait)? else {
            return Ok(None);
        };
        let packet = received.whole_bytes()?;
        felica_packet::validate_length(&packet, 2).map_err(Error::FelicaResponse)?;
        Ok(Some(packet))
    }
}

/// Observed Polling responses. The reader remains exclusively borrowed until
/// the caller chooses one candidate or drops the observation.
#[derive(Debug)]
pub struct FelicaPoll<'a, T: Transport> {
    reader: &'a mut Reader<T>,
    rate: BitRate,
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
    /// The selection uses the Polling rate and wait.
    ///
    /// # Errors
    ///
    /// Rejects an out-of-range index or a candidate with a duplicate IDm.
    pub fn select(self, index: usize) -> Result<FelicaCard<'a, T>, Error<T::Error>> {
        let observation = self
            .responses
            .candidate(index)
            .map_err(Error::PollingCandidate)?;
        Ok(FelicaCard {
            reader: self.reader,
            rate: self.rate,
            request: self.request,
            observation,
            wait: self.wait,
            usable: true,
        })
    }
}

/// Selected FeliCa card whose operation authority is tied to one reader borrow.
///
/// [`Selection::exchange_packet`] carries one packet with InCommRF and waits
/// as long as the Polling that selected the card; a missing reply is
/// [`Error::NoResponse`]. Any uncertain exchange failure revokes this
/// handle. A new selection must cycle the field (or initialize after a
/// transport failure); a malformed request rejected before send is correctable.
#[derive(Debug)]
pub struct FelicaCard<'a, T: Transport> {
    reader: &'a mut Reader<T>,
    rate: BitRate,
    request: PollRequest,
    observation: PollResponse,
    wait: ResponseWait,
    usable: bool,
}

impl<T: Transport> Selection for FelicaCard<'_, T> {
    type Error = Error<T::Error>;

    fn max_packet_len(&self) -> usize {
        MAX_FRAME_BYTES.min(usize::from(u8::MAX))
    }

    fn poll_request(&self) -> PollRequest {
        self.request
    }

    /// IDm is a session address, not a universal persistent ID.
    fn poll_response(&self) -> &PollResponse {
        &self.observation
    }

    fn exchange_packet(&mut self, packet: &[u8]) -> Result<Vec<u8>, Error<T::Error>> {
        if !self.usable {
            return Err(Error::FieldReset);
        }
        felica_packet::validate_length(packet, 2).map_err(Error::FelicaRequest)?;
        self.usable = false;
        let result = self
            .reader
            .felica_exchange(Settings::Felica(self.rate), packet, self.wait)
            .and_then(|reply| reply.ok_or(Error::NoResponse));
        self.usable = result.is_ok();
        if !self.usable {
            self.reader.require_field_cycle();
        }
        result
    }

    fn require_field_cycle(&mut self) {
        self.reader.require_field_cycle();
    }
}

impl<T: Transport> ReselectSystem for FelicaCard<'_, T> {
    fn reselect_system(self, system: SystemCode) -> Result<Option<Self>, Self::Error> {
        self.reader.rf_off()?;
        let request = self.request.for_system(system);
        let Some(poll) = self
            .reader
            .poll_felica_candidates(self.rate, request, self.wait)?
        else {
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
