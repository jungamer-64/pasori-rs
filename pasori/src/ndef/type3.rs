mod target;

pub use target::{
    MAX_TYPE3_EMULATED_NDEF_BYTES, Type3EmulationError, Type3Event, Type3NdefChange,
    Type3NdefMemory, Type3NdefMemoryError, Type3ReadOnly, Type3Reply, Type3Target,
};

use super::{Error, UpdateStage, WriteError};
use crate::felica::{self, BlockAddress, BlockWrite, Card, MAX_READ_BLOCKS, MAX_WRITE_BLOCKS};
use alloc::vec::Vec;
use felica_packet::{PollRequest, Selection};

/// NFC Forum Type 3 system code.
const SYSTEM: u16 = 0x12fc;

/// Polling for the NFC Forum Type 3 system 12FC without request data, which
/// selects the IDm that [`Type3Tag::new`] accepts.
pub const TYPE3_POLLING: PollRequest = match PollRequest::new(SYSTEM, 0, 0) {
    Ok(request) => request,
    Err(_) => panic!("the NDEF polling request is valid"),
};

const READ_SERVICE: u16 = 0x000b;
const WRITE_SERVICE: u16 = 0x0009;
const BLOCK_BYTES: usize = 16;

/// A selected NFC Forum Type 3 system. Its IDm comes from polling system 12FC.
/// An uncertain exchange, malformed correlated reply, or failed update
/// invalidates this tag handle. A new selection is required; no application
/// packet is replayed.
#[derive(Debug)]
pub struct Type3Tag<S: Selection> {
    card: Card<S>,
    revoked: bool,
}

impl<S: Selection> Type3Tag<S> {
    /// Take a card whose Polling named system 12FC; any other card is
    /// returned unchanged. The NDEF mapping is checked when a message is
    /// accessed.
    pub fn new(card: Card<S>) -> Result<Self, Card<S>> {
        if card.selection().poll_request().system() == SYSTEM {
            Ok(Self {
                card,
                revoked: false,
            })
        } else {
            Err(card)
        }
    }

    /// Read the message from an initialized Type 3 mapping. An empty mapping
    /// returns an empty vector. An interrupted update is reported separately.
    pub fn read_ndef(&mut self) -> Result<Vec<u8>, Error<felica::Error<S::Error>>> {
        let attribute = self.attribute()?;
        let length = attribute.length();
        let mut data = Vec::with_capacity(length);
        let mut blocks = BlockRange::for_bytes(length)?;
        let card_limit = if self.card.selection().poll_response().pmm[1] == felica::LITE_S_IC_CODE {
            4
        } else {
            MAX_READ_BLOCKS
        };
        let limit = usize::from(attribute.0[1]).min(card_limit);
        while !blocks.is_empty() {
            let batch: Vec<_> = blocks.take(limit).map(BlockAddress::first).collect();
            let result = self.card.read_without_encryption(&[READ_SERVICE], &batch);
            let response = result.map_err(|error| self.exchange_failure(error))?;
            for block in response.blocks() {
                data.extend_from_slice(&block[..(length - data.len()).min(BLOCK_BYTES)]);
            }
        }
        Ok(data)
    }

    /// Replace the message in a writable Type 3 mapping. An empty slice
    /// clears it. The tag's write flag stays set until publication succeeds.
    ///
    /// # Errors
    ///
    /// [`WriteError::Preparation`] means no write command was attempted.
    /// Preparation includes reading the attribute block. A malformed or
    /// uncorrelated reply, or an uncertain reader failure, invalidates the
    /// selection. A correlated card rejection leaves it usable.
    /// [`WriteError::Update`] always requires a new selection.
    pub fn write_ndef(
        &mut self,
        message: &[u8],
    ) -> Result<(), WriteError<felica::Error<S::Error>>> {
        let attribute = self.attribute().map_err(WriteError::Preparation)?;
        let capacity = attribute.capacity();
        // Lite-S accepts only one ordinary data block per write. Its two-block
        // form requires the second block to be the authentication MAC.
        let card_limit = if self.card.selection().poll_response().pmm[1] == felica::LITE_S_IC_CODE {
            1
        } else {
            MAX_WRITE_BLOCKS
        };
        let limit = usize::from(attribute.0[2]).min(card_limit);
        if attribute.0[10] != 1 || limit == 0 {
            return Err(WriteError::Preparation(Error::WriteAccess));
        }
        let capacity_error = || {
            WriteError::Preparation(Error::Capacity {
                requested: message.len(),
                available: capacity,
            })
        };
        if message.len() > capacity {
            return Err(capacity_error());
        }
        let encoded_length = Attribute::encode_length(message.len()).ok_or_else(capacity_error)?;
        let mut blocks = BlockRange::for_bytes(message.len()).map_err(WriteError::Preparation)?;
        self.write_attribute(attribute.update_started())
            .map_err(|cause| self.update_failure(UpdateStage::Begin, 0, cause))?;
        let mut written = 0;
        while !blocks.is_empty() {
            // A long block address uses one extra packet byte. Thirteen
            // long-addressed blocks would exceed the FeliCa length field.
            let count = if blocks
                .next()
                .is_some_and(|next| usize::from(next) + limit <= 256)
            {
                limit
            } else {
                limit.min(12)
            };
            let mut end = written;
            let batch: Vec<_> = blocks
                .take(count)
                .map(|block| {
                    let mut data = [0; BLOCK_BYTES];
                    let len = (message.len() - end).min(BLOCK_BYTES);
                    data[..len].copy_from_slice(&message[end..end + len]);
                    end += len;
                    BlockWrite::Data {
                        address: BlockAddress::first(block),
                        data,
                    }
                })
                .collect();
            let result = self.card.write_without_encryption(&[WRITE_SERVICE], &batch);
            result.map_err(|error| {
                let cause = self.exchange_failure(error);
                self.update_failure(UpdateStage::Data, written, cause)
            })?;
            written = end;
        }
        self.write_attribute(attribute.published(encoded_length))
            .map_err(|cause| self.update_failure(UpdateStage::Publish, written, cause))
    }

    fn attribute(&mut self) -> Result<Attribute, Error<felica::Error<S::Error>>> {
        if self.revoked {
            return Err(Error::SelectionUnavailable);
        }
        let result = self
            .card
            .read_without_encryption(&[READ_SERVICE], &[BlockAddress::first(0)]);
        let response = result.map_err(|error| self.exchange_failure(error))?;
        let [block] = response.blocks() else {
            return Err(Error::Layout("Type 3 attribute block count"));
        };
        Attribute::parse(*block)
    }

    fn write_attribute(&mut self, data: [u8; 16]) -> Result<(), Error<felica::Error<S::Error>>> {
        let result = self.card.write_without_encryption(
            &[WRITE_SERVICE],
            &[BlockWrite::Data {
                address: BlockAddress::first(0),
                data,
            }],
        );
        result.map_err(|error| self.exchange_failure(error))
    }

    fn exchange_failure(
        &mut self,
        error: felica::Error<S::Error>,
    ) -> Error<felica::Error<S::Error>> {
        // A request rejected before send, or a correlated card status, is
        // different from an uncertain transfer or an uncorrelated reply.
        if !matches!(
            &error,
            felica::Error::Request(_) | felica::Error::Response(felica::CardError::Status { .. })
        ) {
            self.revoke();
        }
        Error::Exchange(error)
    }

    fn revoke(&mut self) {
        if !self.revoked {
            self.revoked = true;
            self.card.require_new_selection();
        }
    }

    fn update_failure(
        &mut self,
        stage: UpdateStage,
        acknowledged_bytes: usize,
        cause: Error<felica::Error<S::Error>>,
    ) -> WriteError<felica::Error<S::Error>> {
        // Even a correlated card rejection does not undo an earlier Begin
        // or Data command. Honor WriteError::Update's re-selection contract.
        self.revoke();
        WriteError::update(stage, acknowledged_bytes, cause)
    }
}

struct Attribute([u8; 16]);

impl Attribute {
    fn parse<E>(block: [u8; 16]) -> Result<Self, Error<E>> {
        if checksum(&block).to_be_bytes() != block[14..] {
            return Err(Error::Layout("Type 3 attribute checksum"));
        }
        if block[0] >> 4 != 1 {
            return Err(Error::UnsupportedMapping);
        }
        if block[9] == 0x0f {
            return Err(Error::WriteInProgress);
        }
        let attribute = Self(block);
        if block[1] == 0
            || block[5..9] != [0; 4]
            || block[9] != 0
            || block[10] > 1
            || attribute.length() > attribute.capacity()
        {
            return Err(Error::Layout("Type 3 attribute fields"));
        }
        Ok(attribute)
    }

    fn length(&self) -> usize {
        decode_length([self.0[11], self.0[12], self.0[13]])
    }

    fn capacity(&self) -> usize {
        usize::from(u16::from_be_bytes([self.0[3], self.0[4]])) * BLOCK_BYTES
    }

    fn update_started(&self) -> [u8; 16] {
        let mut block = self.0;
        block[9] = 0x0f;
        let checksum = checksum(&block);
        block[14..].copy_from_slice(&checksum.to_be_bytes());
        block
    }

    /// The attribute's 24-bit big-endian length field.
    fn encode_length(length: usize) -> Option<[u8; 3]> {
        match u32::try_from(length).map(u32::to_be_bytes) {
            Ok([0, a, b, c]) => Some([a, b, c]),
            _ => None,
        }
    }

    fn published(self, length: [u8; 3]) -> [u8; 16] {
        let mut block = self.0;
        block[11..14].copy_from_slice(&length);
        let checksum = checksum(&block);
        block[14..].copy_from_slice(&checksum.to_be_bytes());
        block
    }
}

/// The value of a 24-bit big-endian length field.
fn decode_length([high, middle, low]: [u8; 3]) -> usize {
    (usize::from(high) << 16) | usize::from(u16::from_be_bytes([middle, low]))
}

fn checksum(block: &[u8; 16]) -> u16 {
    block[..14].iter().copied().map(u16::from).sum()
}

/// Data blocks 1 through the last block holding the message.
struct BlockRange(core::ops::RangeInclusive<u16>);

impl BlockRange {
    fn for_bytes<E>(length: usize) -> Result<Self, Error<E>> {
        let last = u16::try_from(length.div_ceil(BLOCK_BYTES))
            .map_err(|_| Error::Layout("Type 3 block number"))?;
        Ok(Self(1..=last))
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn next(&self) -> Option<u16> {
        self.0.clone().next()
    }

    fn take(&mut self, limit: usize) -> impl Iterator<Item = u16> {
        self.0.by_ref().take(limit)
    }
}
