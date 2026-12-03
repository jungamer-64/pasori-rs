use super::Error;
use alloc::vec::Vec;
use port400::{reader::TypeVCard, transport::Transport};

const BLOCK_BYTES: usize = 4;
const ADDRESSABLE_BYTES: usize = 256 * BLOCK_BYTES;

/// Read the first NDEF TLV of a selected Port-400 Type V tag.
///
/// Accepts four- and eight-byte capability containers. The complete TLV must
/// fit the Type 5 area declared by the tag and the reader's one-byte block
/// address space. A larger declared area can still contain a readable message.
/// Returns the stored bytes, an empty vector for an empty TLV, or
/// `None` if the readable area ends without an NDEF TLV.
///
/// # Errors
///
/// Returns the reader error if a block exchange fails, or a mapping error
/// for an unsupported capability container, restricted access, invalid TLV,
/// or a required byte outside the reader's address space.
pub fn read_type5<T: Transport>(
    card: &mut TypeVCard<'_, T>,
) -> Result<Option<Vec<u8>>, Error<port400::reader::Error<T::Error>>> {
    let [magic, access, short_size, _] = card.read_block(0).map_err(Error::Exchange)?;
    if !matches!(magic, 0xe1 | 0xe2) || access >> 6 != 1 {
        return Err(Error::UnsupportedMapping);
    }
    if access & 0x0c != 0 {
        return Err(Error::ReadAccess);
    }
    let (start, units) = if short_size == 0 {
        let [_, _, high, low] = card.read_block(1).map_err(Error::Exchange)?;
        (2 * BLOCK_BYTES, u16::from_be_bytes([high, low]))
    } else {
        (BLOCK_BYTES, u16::from(short_size))
    };
    if units == 0 {
        return Err(Error::Layout("Type 5 area size is zero"));
    }

    let mut area = Area {
        card,
        offset: start,
        end: start + usize::from(units) * 8,
        block: None,
    };
    while area.offset < area.end {
        match area.byte()? {
            0x00 => continue,
            0xfe => break,
            tag => {
                let short_length = area.byte()?;
                let length = if short_length == 0xff {
                    let length = u16::from_be_bytes([area.byte()?, area.byte()?]);
                    if length < 0xff {
                        return Err(Error::Layout("Type 5 extended TLV length"));
                    }
                    usize::from(length)
                } else {
                    usize::from(short_length)
                };
                if length > area.end - area.offset {
                    return Err(Error::Layout("Type 5 TLV extends beyond the declared area"));
                }
                let end = area.offset + length;
                if tag == 0x03 {
                    if end > ADDRESSABLE_BYTES {
                        return Err(Error::Address(ADDRESSABLE_BYTES));
                    }
                    return (0..length)
                        .map(|_| area.byte())
                        .collect::<Result<_, _>>()
                        .map(Some);
                }
                area.offset = end;
            }
        }
    }
    Ok(None)
}

struct Area<'borrow, 'reader, T: Transport> {
    card: &'borrow mut TypeVCard<'reader, T>,
    offset: usize,
    end: usize,
    block: Option<(u8, [u8; BLOCK_BYTES])>,
}

impl<T: Transport> Area<'_, '_, T> {
    fn byte(&mut self) -> Result<u8, Error<port400::reader::Error<T::Error>>> {
        if self.offset >= self.end {
            return Err(Error::Layout("Type 5 TLV header ends outside the area"));
        }
        let block =
            u8::try_from(self.offset / BLOCK_BYTES).map_err(|_| Error::Address(self.offset))?;
        let data = match self.block {
            Some((cached, data)) if cached == block => data,
            _ => {
                let data = self.card.read_block(block).map_err(Error::Exchange)?;
                self.block = Some((block, data));
                data
            }
        };
        let byte = data[self.offset % BLOCK_BYTES];
        self.offset += 1;
        Ok(byte)
    }
}
