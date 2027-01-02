use embedded_storage::nor_flash::NorFlash;

use crate::addr::{add_addr, checked_addr, prefix_mut, read_byte};
use crate::error::map_infallible;
use crate::{
    CONFIRMED, COPY_DONE, ERASED, Error, SWAP_TYPE_PERMANENT, SWAP_TYPE_REVERT, SWAP_TYPE_TEST,
};

/// Booty trailer magic (`"BTYT1"` prefix) written at the end of a pending slot.
pub const TRAILER_MAGIC: [u8; 16] = [
    0x42, 0x54, 0x59, 0x54, 0x31, 0x6a, 0x95, 0xa3, 0x5c, 0x39, 0xc6, 0x71, 0x8e, 0x2d, 0xd2, 0x4b,
];

/// Contiguous flash region used as an image slot.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct Slot {
    /// Absolute flash offset where the slot starts.
    pub offset: u32,
    /// Slot length in bytes, including image payload area and trailer.
    pub size: usize,
}

impl Slot {
    /// Create a slot from an absolute offset and byte size.
    pub const fn new(offset: u32, size: usize) -> Self {
        Self { offset, size }
    }

    /// Return the first address after this slot, or `None` on overflow.
    pub fn end(self) -> Option<u32> {
        checked_addr(self.offset, self.size)
    }
}

/// Byte bounds of a slot trailer and its swap-status area.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct TrailerLayout {
    /// Slot that owns the trailer.
    pub slot: Slot,
    /// Trailer length in bytes.
    pub trailer_size: usize,
    /// Length in bytes reserved for the swap-status array at the start of the trailer.
    pub status_size: usize,
}

impl TrailerLayout {
    /// Create a trailer layout for `slot`.
    pub const fn new(slot: Slot, trailer_size: usize, status_size: usize) -> Self {
        Self {
            slot,
            trailer_size,
            status_size,
        }
    }

    /// Return the absolute flash offset where this trailer starts.
    pub fn base<F: NorFlash>(self) -> Result<u32, Error<F::Error>> {
        let rel = self
            .slot
            .size
            .checked_sub(self.trailer_size)
            .ok_or(Error::InvalidLayout)?;
        add_addr(self.slot.offset, rel)
    }

    /// Return the absolute flash offset of the trailer magic.
    pub fn magic_offset<F: NorFlash>(self) -> Result<u32, Error<F::Error>> {
        let trailer_start = self
            .slot
            .size
            .checked_sub(self.trailer_size)
            .ok_or(Error::InvalidLayout)?;
        let magic_offset = self
            .slot
            .size
            .checked_sub(TRAILER_MAGIC.len())
            .ok_or(Error::InvalidLayout)?;
        if magic_offset < trailer_start {
            return Err(Error::InvalidLayout);
        }
        add_addr(self.slot.offset, magic_offset)
    }

    /// Return the absolute flash offset of the image confirmation marker.
    pub fn image_ok_offset<F: NorFlash>(self) -> Result<u32, Error<F::Error>> {
        self.marker_word_offset::<F>(1)
    }

    /// Return the absolute flash offset of the copy-done marker.
    pub fn copy_done_offset<F: NorFlash>(self) -> Result<u32, Error<F::Error>> {
        self.marker_word_offset::<F>(2)
    }

    /// Return the absolute flash offset of the swap-type marker.
    pub fn swap_type_offset<F: NorFlash>(self) -> Result<u32, Error<F::Error>> {
        self.marker_word_offset::<F>(3)
    }

    fn marker_word_offset<F: NorFlash>(
        self,
        words_before_magic: usize,
    ) -> Result<u32, Error<F::Error>> {
        if F::WRITE_SIZE == 0 {
            return Err(Error::InvalidLayout);
        }
        let trailer_start = self
            .slot
            .size
            .checked_sub(self.trailer_size)
            .ok_or(Error::InvalidLayout)?;
        let field_end = self
            .slot
            .size
            .checked_sub(TRAILER_MAGIC.len())
            .ok_or(Error::InvalidLayout)?;
        let field_start = field_end
            .checked_sub(
                words_before_magic
                    .checked_mul(F::WRITE_SIZE)
                    .ok_or(Error::InvalidLayout)?,
            )
            .ok_or(Error::InvalidLayout)?;
        if field_start < trailer_start {
            return Err(Error::InvalidLayout);
        }
        add_addr(self.slot.offset, field_start)
    }

    pub(crate) fn validate<F: NorFlash>(
        self,
        flash: &F,
        scratch: &[u8],
    ) -> Result<(), Error<F::Error>> {
        if F::READ_SIZE == 0
            || F::WRITE_SIZE == 0
            || !F::WRITE_SIZE.is_multiple_of(F::READ_SIZE)
            || !TRAILER_MAGIC.len().is_multiple_of(F::WRITE_SIZE)
            || !self.status_size.is_multiple_of(F::WRITE_SIZE)
        {
            return Err(Error::InvalidLayout);
        }
        let required = required_trailer_len::<F>(self.status_size)?;

        if self.trailer_size < required || self.trailer_size > self.slot.size {
            return Err(Error::InvalidLayout);
        }
        if scratch.len() < marker_buffer_len::<F>() {
            return Err(Error::BufferTooSmall);
        }

        let base = usize::try_from(self.base::<F>()?).map_err(|_| Error::InvalidLayout)?;
        let magic = usize::try_from(self.magic_offset::<F>()?).map_err(|_| Error::InvalidLayout)?;
        let image_ok =
            usize::try_from(self.image_ok_offset::<F>()?).map_err(|_| Error::InvalidLayout)?;
        let copy_done =
            usize::try_from(self.copy_done_offset::<F>()?).map_err(|_| Error::InvalidLayout)?;
        let swap_type =
            usize::try_from(self.swap_type_offset::<F>()?).map_err(|_| Error::InvalidLayout)?;
        let end = usize::try_from(add_addr(self.slot.offset, self.slot.size)?)
            .map_err(|_| Error::InvalidLayout)?;

        if end > flash.capacity()
            || !base.is_multiple_of(F::WRITE_SIZE)
            || !magic.is_multiple_of(F::WRITE_SIZE)
            || !image_ok.is_multiple_of(F::WRITE_SIZE)
            || !copy_done.is_multiple_of(F::WRITE_SIZE)
            || !swap_type.is_multiple_of(F::WRITE_SIZE)
        {
            return Err(Error::InvalidLayout);
        }

        Ok(())
    }
}

/// Minimum scratch-buffer length for trailer marker operations (`max(16, WRITE_SIZE)`).
pub const fn marker_buffer_len<F: NorFlash>() -> usize {
    if TRAILER_MAGIC.len() > F::WRITE_SIZE {
        TRAILER_MAGIC.len()
    } else {
        F::WRITE_SIZE
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) struct TrailerMarkers {
    pub(crate) pending: bool,
    pub(crate) copy_done: bool,
    pub(crate) confirmed: bool,
    pub(crate) swap_type: SwapType,
}

/// Swap request encoded in a slot trailer.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum SwapType {
    /// No swap request is encoded.
    None,
    /// Boot the secondary image once and require application confirmation.
    Test,
    /// Boot the secondary image permanently after swapping.
    Permanent,
    /// Revert an unconfirmed test image to the previous image.
    Revert,
}

impl SwapType {
    pub(crate) const fn marker(self) -> Option<u8> {
        match self {
            Self::None => None,
            Self::Test => Some(SWAP_TYPE_TEST),
            Self::Permanent => Some(SWAP_TYPE_PERMANENT),
            Self::Revert => Some(SWAP_TYPE_REVERT),
        }
    }
}

pub(crate) fn encode_pending_marker(
    buffer: &mut [u8],
) -> Result<(), Error<core::convert::Infallible>> {
    let buffer = prefix_mut(buffer, TRAILER_MAGIC.len())?;
    buffer.copy_from_slice(&TRAILER_MAGIC);
    Ok(())
}

pub(crate) fn encode_copy_done_marker(
    buffer: &mut [u8],
) -> Result<(), Error<core::convert::Infallible>> {
    encode_bool_marker(buffer, COPY_DONE)
}

pub(crate) fn encode_confirmed_marker(
    buffer: &mut [u8],
) -> Result<(), Error<core::convert::Infallible>> {
    encode_bool_marker(buffer, CONFIRMED)
}

pub(crate) fn encode_swap_type_marker(
    buffer: &mut [u8],
    swap_type: SwapType,
) -> Result<(), Error<core::convert::Infallible>> {
    if buffer.is_empty() {
        return Err(Error::BufferTooSmall);
    }

    buffer.fill(ERASED);
    if let Some(marker) = swap_type.marker() {
        let first = buffer.get_mut(0).ok_or(Error::BufferTooSmall)?;
        *first = marker;
    }
    Ok(())
}

fn encode_bool_marker(
    buffer: &mut [u8],
    marker: u8,
) -> Result<(), Error<core::convert::Infallible>> {
    if buffer.is_empty() {
        return Err(Error::BufferTooSmall);
    }

    buffer.fill(ERASED);
    let first = buffer.get_mut(0).ok_or(Error::BufferTooSmall)?;
    *first = marker;
    Ok(())
}

pub(crate) fn decode_pending_marker(
    buffer: &[u8],
) -> Result<bool, Error<core::convert::Infallible>> {
    if buffer.len() != TRAILER_MAGIC.len() {
        return Err(Error::InvalidLayout);
    }

    if buffer.iter().all(|byte| *byte == ERASED) {
        Ok(false)
    } else if buffer == TRAILER_MAGIC {
        Ok(true)
    } else {
        Err(Error::InvalidStatus)
    }
}

// Copy-done is written only after all sectors swap, immediately before pending
// magic; tolerating a torn magic write avoids misclassifying an unconfirmed
// swap as corrupt and skipping revert.
pub(crate) fn decode_pending_after_copy_done(buffer: &[u8]) -> bool {
    !buffer.iter().all(|byte| *byte == ERASED)
}

pub(crate) fn decode_copy_done_marker(
    buffer: &[u8],
) -> Result<bool, Error<core::convert::Infallible>> {
    if buffer.is_empty() {
        return Err(Error::InvalidLayout);
    }
    // Written only after every sector is swapped; any non-erased byte means
    // completion so torn non-ECC writes resume instead of entering cleanup.
    Ok(!buffer.iter().all(|byte| *byte == ERASED))
}

pub(crate) fn decode_confirmed_marker(
    buffer: &[u8],
) -> Result<bool, Error<core::convert::Infallible>> {
    decode_bool_marker(buffer, CONFIRMED)
}

// Under copy_done (Permanent finalize), tolerate a torn non-ECC write of
// CONFIRMED while rejecting 0x00 erase artifacts and dirty padding bytes.
pub(crate) fn decode_confirmed_after_copy_done(
    buffer: &[u8],
) -> Result<bool, Error<core::convert::Infallible>> {
    if buffer.is_empty() {
        return Err(Error::InvalidLayout);
    }
    let first = read_byte(buffer, 0)?;
    let rest_erased = buffer
        .get(1..)
        .ok_or(Error::InvalidLayout)?
        .iter()
        .all(|&byte| byte == ERASED);
    if !rest_erased {
        return Err(Error::InvalidStatus);
    }
    if first == ERASED {
        Ok(false)
    } else if first & CONFIRMED != 0 {
        Ok(true)
    } else {
        Err(Error::InvalidStatus)
    }
}

pub(crate) fn decode_swap_type_marker(
    buffer: &[u8],
) -> Result<SwapType, Error<core::convert::Infallible>> {
    if buffer.is_empty() {
        return Err(Error::InvalidLayout);
    }

    if buffer.iter().all(|byte| *byte == ERASED) {
        Ok(SwapType::None)
    } else if buffer
        .get(1..)
        .ok_or(Error::InvalidLayout)?
        .iter()
        .all(|byte| *byte == ERASED)
    {
        match read_byte(buffer, 0)? {
            SWAP_TYPE_TEST => Ok(SwapType::Test),
            SWAP_TYPE_PERMANENT => Ok(SwapType::Permanent),
            SWAP_TYPE_REVERT => Ok(SwapType::Revert),
            _ => Err(Error::InvalidStatus),
        }
    } else {
        Err(Error::InvalidStatus)
    }
}

fn decode_bool_marker(buffer: &[u8], marker: u8) -> Result<bool, Error<core::convert::Infallible>> {
    if buffer.is_empty() {
        return Err(Error::InvalidLayout);
    }

    if buffer.iter().all(|byte| *byte == ERASED) {
        Ok(false)
    } else if read_byte(buffer, 0)? == marker
        && buffer
            .get(1..)
            .ok_or(Error::InvalidLayout)?
            .iter()
            .all(|byte| *byte == ERASED)
    {
        Ok(true)
    } else {
        Err(Error::InvalidStatus)
    }
}

pub(crate) fn read_trailer_markers<F: NorFlash>(
    flash: &mut F,
    trailer: TrailerLayout,
    scratch: &mut [u8],
) -> Result<TrailerMarkers, Error<F::Error>> {
    trailer.validate(flash, scratch)?;

    let copy_done = read_copy_done_marker(flash, trailer, scratch)?;
    Ok(TrailerMarkers {
        pending: read_pending_marker(flash, trailer, copy_done, scratch)?,
        copy_done,
        confirmed: read_confirmed_marker(flash, trailer, copy_done, scratch)?,
        swap_type: read_swap_type_marker(flash, trailer, scratch)?,
    })
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum TrailerClass {
    Erased,
    Valid(TrailerMarkers),
    Corrupt,
}

impl TrailerClass {
    pub(crate) const fn markers(self) -> Option<TrailerMarkers> {
        match self {
            Self::Valid(markers) => Some(markers),
            Self::Erased => Some(ERASED_MARKERS),
            Self::Corrupt => None,
        }
    }

    pub(crate) const fn is_corrupt(self) -> bool {
        matches!(self, Self::Corrupt)
    }
}

const ERASED_MARKERS: TrailerMarkers = TrailerMarkers {
    pending: false,
    copy_done: false,
    confirmed: false,
    swap_type: SwapType::None,
};

pub(crate) fn read_trailer_class<F: NorFlash>(
    flash: &mut F,
    trailer: TrailerLayout,
    scratch: &mut [u8],
) -> Result<TrailerClass, Error<F::Error>> {
    match read_trailer_markers(flash, trailer, scratch) {
        Ok(markers) => {
            if markers.pending
                || markers.copy_done
                || markers.confirmed
                || markers.swap_type != SwapType::None
            {
                Ok(TrailerClass::Valid(markers))
            } else {
                Ok(TrailerClass::Erased)
            }
        }
        Err(Error::InvalidStatus) => Ok(TrailerClass::Corrupt),
        Err(error) => Err(error),
    }
}

pub(crate) fn mark_pending<F: NorFlash>(
    flash: &mut F,
    trailer: TrailerLayout,
    scratch: &mut [u8],
) -> Result<(), Error<F::Error>> {
    trailer.validate(flash, scratch)?;
    let offset = trailer.magic_offset::<F>()?;
    let copy_done = read_copy_done_marker(flash, trailer, scratch)?;
    let word = prefix_mut(scratch, TRAILER_MAGIC.len())?;
    flash.read(offset, word).map_err(Error::Flash)?;
    // Skip rewriting a torn or complete pending magic during finalize resume.
    if copy_done && decode_pending_after_copy_done(word) {
        return Ok(());
    }
    if word.iter().any(|&byte| byte != ERASED) {
        return Err(Error::InvalidStatus);
    }
    encode_pending_marker(word).map_err(map_infallible)?;
    flash.write(offset, word).map_err(Error::Flash)
}

pub(crate) fn mark_copy_done<F: NorFlash>(
    flash: &mut F,
    trailer: TrailerLayout,
    scratch: &mut [u8],
) -> Result<(), Error<F::Error>> {
    trailer.validate(flash, scratch)?;
    let offset = trailer.copy_done_offset::<F>()?;
    let word = prefix_mut(scratch, F::WRITE_SIZE)?;
    flash.read(offset, word).map_err(Error::Flash)?;
    if decode_copy_done_marker(word).map_err(map_infallible)? {
        return Ok(());
    }
    encode_copy_done_marker(word).map_err(map_infallible)?;
    flash.write(offset, word).map_err(Error::Flash)
}

pub(crate) fn mark_confirmed<F: NorFlash>(
    flash: &mut F,
    trailer: TrailerLayout,
    scratch: &mut [u8],
) -> Result<(), Error<F::Error>> {
    trailer.validate(flash, scratch)?;
    let copy_done = read_copy_done_marker(flash, trailer, scratch)?;
    let word = prefix_mut(scratch, F::WRITE_SIZE)?;
    let offset = trailer.image_ok_offset::<F>()?;
    flash.read(offset, word).map_err(Error::Flash)?;
    let already = if copy_done {
        decode_confirmed_after_copy_done(word)
    } else {
        decode_confirmed_marker(word)
    }
    .map_err(map_infallible)?;
    if already {
        return Ok(());
    }
    encode_confirmed_marker(word).map_err(map_infallible)?;
    flash.write(offset, word).map_err(Error::Flash)
}

/// Write a swap-type marker word into an erased marker slot in `trailer`.
///
/// Rejects [`SwapType::None`] or an already-programmed word with [`Error::InvalidStatus`]; requires `scratch.len() >= marker_buffer_len::<F>()`.
pub fn mark_swap_type<F: NorFlash>(
    flash: &mut F,
    trailer: TrailerLayout,
    swap_type: SwapType,
    scratch: &mut [u8],
) -> Result<(), Error<F::Error>> {
    trailer.validate(flash, scratch)?;
    if swap_type == SwapType::None {
        return Err(Error::InvalidStatus);
    }
    let offset = trailer.swap_type_offset::<F>()?;
    let word = prefix_mut(scratch, F::WRITE_SIZE)?;
    // Refuse to overwrite an already-programmed word (protects ECC flash and
    // prevents silent 1->0 bit transitions such as Revert -> Test).
    flash.read(offset, word).map_err(Error::Flash)?;
    if word.iter().any(|&byte| byte != ERASED) {
        return Err(Error::InvalidStatus);
    }
    encode_swap_type_marker(word, swap_type).map_err(map_infallible)?;
    flash.write(offset, word).map_err(Error::Flash)
}

pub(crate) fn erase_trailer<F: NorFlash>(
    flash: &mut F,
    trailer: TrailerLayout,
    scratch: &mut [u8],
) -> Result<(), Error<F::Error>> {
    let (from, to) = trailer_erase_range(flash, trailer, scratch)?;
    flash.erase(from, to).map_err(Error::Flash)
}

fn trailer_erase_range<F: NorFlash>(
    flash: &mut F,
    trailer: TrailerLayout,
    scratch: &mut [u8],
) -> Result<(u32, u32), Error<F::Error>> {
    trailer.validate(flash, scratch)?;
    if F::ERASE_SIZE == 0 || !trailer.trailer_size.is_multiple_of(F::ERASE_SIZE) {
        return Err(Error::InvalidLayout);
    }

    let from = trailer.base::<F>()?;
    let to = add_addr(trailer.slot.offset, trailer.slot.size)?;
    let from_usize = usize::try_from(from).map_err(|_| Error::InvalidLayout)?;
    let to_usize = usize::try_from(to).map_err(|_| Error::InvalidLayout)?;
    if !from_usize.is_multiple_of(F::ERASE_SIZE) || !to_usize.is_multiple_of(F::ERASE_SIZE) {
        return Err(Error::InvalidLayout);
    }
    Ok((from, to))
}

pub(crate) fn erase_trailer_unless_blank<F: NorFlash>(
    flash: &mut F,
    trailer: TrailerLayout,
    scratch: &mut [u8],
) -> Result<(), Error<F::Error>> {
    let (from, to) = trailer_erase_range(flash, trailer, scratch)?;
    // trailer.validate guarantees scratch >= marker_buffer_len >= WRITE_SIZE >= READ_SIZE > 0.
    let step = scratch.len() / F::READ_SIZE * F::READ_SIZE;
    let mut at = from;
    while at < to {
        let remaining = usize::try_from(to - at).map_err(|_| Error::InvalidLayout)?;
        let len = step.min(remaining);
        let bytes = prefix_mut(scratch, len)?;
        flash.read(at, bytes).map_err(Error::Flash)?;
        if bytes.iter().any(|byte| *byte != ERASED) {
            return flash.erase(from, to).map_err(Error::Flash);
        }
        at = add_addr(at, len)?;
    }
    Ok(())
}

fn read_pending_marker<F: NorFlash>(
    flash: &mut F,
    trailer: TrailerLayout,
    copy_done: bool,
    scratch: &mut [u8],
) -> Result<bool, Error<F::Error>> {
    let word = prefix_mut(scratch, TRAILER_MAGIC.len())?;
    flash
        .read(trailer.magic_offset::<F>()?, word)
        .map_err(Error::Flash)?;
    if copy_done {
        return Ok(decode_pending_after_copy_done(word));
    }
    decode_pending_marker(word).map_err(map_infallible)
}

fn read_confirmed_marker<F: NorFlash>(
    flash: &mut F,
    trailer: TrailerLayout,
    copy_done: bool,
    scratch: &mut [u8],
) -> Result<bool, Error<F::Error>> {
    let offset = trailer.image_ok_offset::<F>()?;
    let word = prefix_mut(scratch, F::WRITE_SIZE)?;
    flash.read(offset, word).map_err(Error::Flash)?;
    if copy_done {
        decode_confirmed_after_copy_done(word).map_err(map_infallible)
    } else {
        decode_confirmed_marker(word).map_err(map_infallible)
    }
}

fn read_copy_done_marker<F: NorFlash>(
    flash: &mut F,
    trailer: TrailerLayout,
    scratch: &mut [u8],
) -> Result<bool, Error<F::Error>> {
    let offset = trailer.copy_done_offset::<F>()?;
    let word = prefix_mut(scratch, F::WRITE_SIZE)?;
    flash.read(offset, word).map_err(Error::Flash)?;
    decode_copy_done_marker(word).map_err(map_infallible)
}

fn read_swap_type_marker<F: NorFlash>(
    flash: &mut F,
    trailer: TrailerLayout,
    scratch: &mut [u8],
) -> Result<SwapType, Error<F::Error>> {
    let offset = trailer.swap_type_offset::<F>()?;
    let word = prefix_mut(scratch, F::WRITE_SIZE)?;
    flash.read(offset, word).map_err(Error::Flash)?;
    decode_swap_type_marker(word).map_err(map_infallible)
}

pub(crate) fn status_entry_len<F: NorFlash>() -> Result<usize, Error<F::Error>> {
    F::WRITE_SIZE.checked_mul(2).ok_or(Error::InvalidLayout)
}

pub(crate) fn required_trailer_len<F: NorFlash>(
    status_size: usize,
) -> Result<usize, Error<F::Error>> {
    let fixed_fields = TRAILER_MAGIC
        .len()
        .checked_add(F::WRITE_SIZE.checked_mul(3).ok_or(Error::InvalidLayout)?)
        .ok_or(Error::InvalidLayout)?;
    status_size
        .checked_add(fixed_fields)
        .ok_or(Error::InvalidLayout)
}

#[cfg(test)]
mod tests {
    use crate::test_support::{FlashError, MemFlash, SECTOR, WRITE};
    use crate::{CONFIRMED, ERASED, Error};
    use embedded_storage::nor_flash::{ErrorType, ReadNorFlash};

    use super::*;

    #[test]
    fn trailer_magic_is_booty_specific_and_nor_safe() {
        const MCUBOOT_TRAILER_MAGIC: [u8; 16] = [
            0x77, 0xc2, 0x95, 0xf3, 0x60, 0xd2, 0xef, 0x7f, 0x35, 0x52, 0x50, 0x0f, 0x2c, 0xb6,
            0x79, 0x80,
        ];
        assert_ne!(TRAILER_MAGIC, MCUBOOT_TRAILER_MAGIC);
        assert!(TRAILER_MAGIC.iter().all(|&b| b != 0x00 && b != ERASED));
    }

    #[test]
    fn locates_slot_end_and_trailer_fields() {
        let slot = Slot::new(128, SECTOR * 6);
        assert_eq!(slot.end(), Some(128 + SECTOR as u32 * 6));
        assert_eq!(Slot::new(u32::MAX, 1).end(), None);
        assert_eq!(marker_buffer_len::<MemFlash<512>>(), TRAILER_MAGIC.len());

        let trailer = TrailerLayout::new(slot, SECTOR * 3, WRITE * 4);
        assert_eq!(trailer.base::<MemFlash<512>>(), Ok(128 + SECTOR as u32 * 3));
        assert_eq!(
            trailer.magic_offset::<MemFlash<512>>(),
            Ok(128 + SECTOR as u32 * 6 - TRAILER_MAGIC.len() as u32)
        );
        assert_eq!(
            trailer.image_ok_offset::<MemFlash<512>>(),
            Ok(128 + SECTOR as u32 * 6 - TRAILER_MAGIC.len() as u32 - WRITE as u32)
        );
        assert_eq!(
            trailer.copy_done_offset::<MemFlash<512>>(),
            Ok(128 + SECTOR as u32 * 6 - TRAILER_MAGIC.len() as u32 - 2 * WRITE as u32)
        );
        assert_eq!(
            trailer.swap_type_offset::<MemFlash<512>>(),
            Ok(128 + SECTOR as u32 * 6 - TRAILER_MAGIC.len() as u32 - 3 * WRITE as u32)
        );

        let oversized = TrailerLayout::new(Slot::new(128, SECTOR * 2), SECTOR * 3, 0);
        assert_eq!(oversized.base::<MemFlash<512>>(), Err(Error::InvalidLayout));
        assert_eq!(
            oversized.swap_type_offset::<MemFlash<512>>(),
            Err(Error::InvalidLayout)
        );

        let tiny_trailer = TrailerLayout::new(slot, 16, 0);
        assert_eq!(
            tiny_trailer.image_ok_offset::<MemFlash<512>>(),
            Err(Error::InvalidLayout)
        );
    }

    #[test]
    fn encodes_decodes_and_classifies_all_trailer_markers() {
        let mut pending = [ERASED; 16];
        let mut copy_done = [ERASED; WRITE];
        let mut confirmed = [ERASED; WRITE];
        let mut swap_type = [ERASED; WRITE];

        assert_eq!(decode_pending_marker(&pending), Ok(false));
        assert_eq!(decode_copy_done_marker(&copy_done), Ok(false));
        assert_eq!(decode_confirmed_marker(&confirmed), Ok(false));
        assert_eq!(decode_swap_type_marker(&swap_type), Ok(SwapType::None));

        encode_pending_marker(&mut pending).unwrap();
        encode_copy_done_marker(&mut copy_done).unwrap();
        encode_confirmed_marker(&mut confirmed).unwrap();
        encode_swap_type_marker(&mut swap_type, SwapType::Test).unwrap();

        assert_eq!(decode_pending_marker(&pending), Ok(true));
        assert_eq!(decode_copy_done_marker(&copy_done), Ok(true));
        assert_eq!(decode_confirmed_marker(&confirmed), Ok(true));
        assert_eq!(decode_swap_type_marker(&swap_type), Ok(SwapType::Test));

        assert_eq!(
            decode_pending_marker(&[ERASED; 15]),
            Err(Error::InvalidLayout)
        );
        let mut corrupt_magic = TRAILER_MAGIC;
        corrupt_magic[0] = 0;
        assert_eq!(
            decode_pending_marker(&corrupt_magic),
            Err(Error::InvalidStatus)
        );
        assert!(decode_pending_after_copy_done(&corrupt_magic));
        assert!(!decode_pending_after_copy_done(&[ERASED; 16]));
        assert_eq!(decode_copy_done_marker(&[]), Err(Error::InvalidLayout));
        assert_eq!(decode_confirmed_marker(&[]), Err(Error::InvalidLayout));
        assert_eq!(
            decode_confirmed_marker(&[CONFIRMED, 0, ERASED, ERASED]),
            Err(Error::InvalidStatus)
        );
        assert_eq!(decode_swap_type_marker(&[]), Err(Error::InvalidLayout));
        assert_eq!(
            decode_swap_type_marker(&[0, ERASED, ERASED, ERASED]),
            Err(Error::InvalidStatus)
        );
        assert_eq!(
            decode_swap_type_marker(&[SWAP_TYPE_TEST, 0, ERASED, ERASED]),
            Err(Error::InvalidStatus)
        );

        let trailer = TrailerLayout::new(Slot::new(0, SECTOR * 6), SECTOR * 3, WRITE * 4);
        let mut flash = MemFlash::<256>::new();
        let mut scratch = [0; SECTOR];
        assert_eq!(
            read_trailer_class(&mut flash, trailer, &mut scratch),
            Ok(TrailerClass::Erased)
        );
        mark_pending(&mut flash, trailer, &mut scratch).unwrap();
        assert_eq!(
            mark_pending(&mut flash, trailer, &mut scratch),
            Err(Error::InvalidStatus)
        );
        mark_copy_done(&mut flash, trailer, &mut scratch).unwrap();
        // Idempotent under copy_done.
        mark_copy_done(&mut flash, trailer, &mut scratch).unwrap();
        mark_pending(&mut flash, trailer, &mut scratch).unwrap();
        mark_confirmed(&mut flash, trailer, &mut scratch).unwrap();
        mark_confirmed(&mut flash, trailer, &mut scratch).unwrap();
        mark_swap_type(&mut flash, trailer, SwapType::Test, &mut scratch).unwrap();
        assert_eq!(
            read_trailer_class(&mut flash, trailer, &mut scratch),
            Ok(TrailerClass::Valid(TrailerMarkers {
                pending: true,
                copy_done: true,
                confirmed: true,
                swap_type: SwapType::Test,
            }))
        );

        erase_trailer_unless_blank(&mut flash, trailer, &mut scratch).unwrap();
        assert_eq!(
            read_trailer_class(&mut flash, trailer, &mut scratch),
            Ok(TrailerClass::Erased)
        );
        erase_trailer_unless_blank(&mut flash, trailer, &mut scratch).unwrap();

        flash.program_erased(trailer.magic_offset::<MemFlash<256>>().unwrap(), &[0; 16]);
        assert_eq!(
            read_trailer_class(&mut flash, trailer, &mut scratch),
            Ok(TrailerClass::Corrupt)
        );
    }

    #[test]
    fn encodes_writes_and_protects_swap_type_markers() {
        assert_eq!(
            encode_swap_type_marker(&mut [], SwapType::Test),
            Err(Error::BufferTooSmall)
        );
        let mut buf = [0u8; WRITE];
        encode_swap_type_marker(&mut buf, SwapType::None).unwrap();
        assert_eq!(buf, [ERASED; WRITE]);

        let trailer = TrailerLayout::new(Slot::new(0, SECTOR * 6), SECTOR * 3, WRITE * 4);
        let mut flash = MemFlash::<256>::new();
        let mut scratch = [0; SECTOR];
        assert_eq!(
            mark_swap_type(&mut flash, trailer, SwapType::None, &mut scratch),
            Err(Error::InvalidStatus)
        );

        for (swap_type, expected_first) in [
            (SwapType::Test, SWAP_TYPE_TEST),
            (SwapType::Permanent, SWAP_TYPE_PERMANENT),
            (SwapType::Revert, SWAP_TYPE_REVERT),
        ] {
            let mut flash = MemFlash::<256>::new();
            mark_swap_type(&mut flash, trailer, swap_type, &mut scratch).unwrap();
            let off = trailer.swap_type_offset::<MemFlash<256>>().unwrap() as usize;
            assert_eq!(flash.bytes[off], expected_first);
            assert!(
                flash.bytes[off + 1..off + WRITE]
                    .iter()
                    .all(|&b| b == ERASED)
            );
            assert_eq!(
                mark_swap_type(&mut flash, trailer, SwapType::Test, &mut scratch),
                Err(Error::InvalidStatus)
            );
        }
    }

    #[test]
    fn rejects_invalid_trailer_layouts_and_short_scratch() {
        let mut flash = MemFlash::<256>::new();
        let mut scratch = [0; SECTOR];

        let too_small = TrailerLayout::new(Slot::new(0, SECTOR * 6), SECTOR, WRITE * 4);
        assert_eq!(
            mark_swap_type(&mut flash, too_small, SwapType::Test, &mut scratch),
            Err(Error::InvalidLayout)
        );

        let exceeds_slot = TrailerLayout::new(Slot::new(0, SECTOR * 2), SECTOR * 3, 0);
        assert_eq!(
            mark_swap_type(&mut flash, exceeds_slot, SwapType::Test, &mut scratch),
            Err(Error::InvalidLayout)
        );

        let oob = TrailerLayout::new(Slot::new(0, 512), SECTOR * 3, WRITE * 4);
        assert_eq!(
            mark_swap_type(&mut flash, oob, SwapType::Test, &mut scratch),
            Err(Error::InvalidLayout)
        );

        let valid = TrailerLayout::new(Slot::new(0, SECTOR * 6), SECTOR * 3, WRITE * 4);
        assert_eq!(
            mark_swap_type(&mut flash, valid, SwapType::Test, &mut [0; 15]),
            Err(Error::BufferTooSmall)
        );

        struct BadFlash<const R: usize, const W: usize>;
        impl<const R: usize, const W: usize> ErrorType for BadFlash<R, W> {
            type Error = FlashError;
        }
        impl<const R: usize, const W: usize> ReadNorFlash for BadFlash<R, W> {
            const READ_SIZE: usize = R;
            fn read(&mut self, _: u32, _: &mut [u8]) -> Result<(), Self::Error> {
                unreachable!()
            }
            fn capacity(&self) -> usize {
                512
            }
        }
        impl<const R: usize, const W: usize> NorFlash for BadFlash<R, W> {
            const WRITE_SIZE: usize = W;
            const ERASE_SIZE: usize = SECTOR;
            fn erase(&mut self, _: u32, _: u32) -> Result<(), Self::Error> {
                unreachable!()
            }
            fn write(&mut self, _: u32, _: &[u8]) -> Result<(), Self::Error> {
                unreachable!()
            }
        }
        assert_eq!(marker_buffer_len::<BadFlash<1, 32>>(), 32);
        assert_eq!(
            valid.swap_type_offset::<BadFlash<1, 0>>(),
            Err(Error::InvalidLayout)
        );
        assert_eq!(
            mark_swap_type(&mut BadFlash::<1, 0>, valid, SwapType::Test, &mut scratch),
            Err(Error::InvalidLayout)
        );
        assert_eq!(
            mark_swap_type(&mut BadFlash::<1, 32>, valid, SwapType::Test, &mut [0; 32]),
            Err(Error::InvalidLayout)
        );
        assert_eq!(
            mark_swap_type(&mut BadFlash::<3, 4>, valid, SwapType::Test, &mut scratch),
            Err(Error::InvalidLayout)
        );
    }
}
