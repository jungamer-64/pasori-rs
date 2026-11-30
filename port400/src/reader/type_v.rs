//! Firmware-managed ISO/IEC 15693 inventory and storage-card reads.

use super::{ApduError, Error, Field, Reader, Session, apdu};
use crate::transport::{READ_CAPACITY, Transport};

const TYPE_V_FRAMING: [u8; 10] = apdu::switch_protocol(2, 2);
const TYPE_V_INVENTORY: [u8; 10] = apdu::switch_protocol(2, 3);
const GET_UID: [u8; 5] = [0xff, 0xca, 0, 0, 0];

impl<T: Transport> Reader<T> {
    /// Inventory an ISO/IEC 15693 card at the reader's fixed Type V rate.
    /// A fresh field precedes Inventory, which controls the field itself.
    /// Returns `None` when Inventory reports no card response. A successful
    /// Inventory must be followed by an eight-byte Get Data UID before the
    /// reader grants block access.
    ///
    /// # Errors
    ///
    /// Requires initialization. Setup, USB, device status, and malformed UID
    /// replies are returned as errors. Call [`Self::finish`] to end the
    /// Transparent Session even when Inventory finds no card.
    pub fn poll_type_v(&mut self) -> Result<Option<TypeVCard<'_, T>>, Error<T::Error>> {
        self.rf_off()?;
        // Switching the framing can affect the field. Confirm it off before
        // Inventory, which can activate it without a separate RF-on command.
        self.invalidate_field();
        self.acknowledge(&TYPE_V_FRAMING)?;
        self.rf_off()?;
        self.invalidate_field();
        match self.acknowledge(&TYPE_V_INVENTORY) {
            Err(Error::DeviceApdu(ApduError::ObjectStatus {
                index: 1,
                status: [0x64, 0x01],
            })) => return Ok(None),
            result => result?,
        }
        let uid = self.storage_data(&GET_UID)?;
        self.session = Session::Active(Field::TypeVSelected);
        Ok(Some(TypeVCard { reader: self, uid }))
    }

    fn storage_data<const N: usize>(&mut self, command: &[u8]) -> Result<[u8; N], Error<T::Error>> {
        let mut buffer = [0; READ_CAPACITY];
        let response = self
            .link
            .escape(command, &mut buffer)
            .map_err(Error::Ccid)?;
        let data = apdu::response_body(response).map_err(Error::DeviceApdu)?;
        data.try_into().map_err(|_| Error::ReplyLength(data.len()))
    }
}

/// A Type V card selected by the reader's Inventory operation.
///
/// The selection grants exclusive access to the reader's storage-card
/// mapping for four-byte blocks at addresses `0x00..=0xFF`.
#[derive(Debug)]
pub struct TypeVCard<'a, T: Transport> {
    reader: &'a mut Reader<T>,
    uid: [u8; 8],
}

impl<T: Transport> TypeVCard<'_, T> {
    /// UID in the byte order returned by Get Data.
    pub fn uid(&self) -> [u8; 8] {
        self.uid
    }

    /// Read one four-byte block by its zero-based block number.
    ///
    /// # Errors
    ///
    /// A failed or malformed read revokes block access. Select the card again
    /// before reading another block. The reader does not replay a request.
    pub fn read_block(&mut self, block: u8) -> Result<[u8; 4], Error<T::Error>> {
        if !matches!(self.reader.session, Session::Active(Field::TypeVSelected)) {
            return Err(Error::SelectionInvalid);
        }
        let result = self.reader.storage_data(&[0xff, 0xb0, block, 0, 4]);
        if result.is_err() {
            self.reader.invalidate_field();
        }
        result
    }
}
