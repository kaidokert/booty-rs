use embedded_storage::nor_flash::NorFlash;

use crate::addr::{add_addr, prefix_mut, read_byte, sector_addr};
use crate::trailer::{Slot, TRAILER_MAGIC, TrailerLayout, status_entry_len};
use crate::{ERASED, Error, NEW_INSTALLED, OLD_SAVED};

/// Flash layout for the offset-swap sector exchange.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct OffsetSwapLayout {
    /// Primary slot that normally boots.
    pub primary: Slot,
    /// Secondary slot that receives the offset-written upgrade image.
    pub secondary: Slot,
    /// Erase-sector size in bytes.
    pub sector_size: usize,
    /// Number of payload sectors exchanged by the swap.
    pub sector_count: usize,
    /// Trailer length in bytes at the end of each slot.
    pub trailer_size: usize,
}

impl OffsetSwapLayout {
    /// Create an offset-swap layout.
    pub const fn new(
        primary: Slot,
        secondary: Slot,
        sector_size: usize,
        sector_count: usize,
        trailer_size: usize,
    ) -> Self {
        Self {
            primary,
            secondary,
            sector_size,
            sector_count,
            trailer_size,
        }
    }

    /// Return the byte length of the swap-status array for this layout.
    pub fn status_len<F: NorFlash>(self) -> Result<usize, Error<F::Error>> {
        self.sector_count
            .checked_mul(status_entry_len::<F>()?)
            .ok_or(Error::InvalidLayout)
    }

    /// Return the absolute flash offset of the primary slot status array.
    pub fn status_base<F: NorFlash>(self) -> Result<u32, Error<F::Error>> {
        self.primary_trailer().base::<F>()
    }

    pub(crate) fn secondary_status_base<F: NorFlash>(self) -> Result<u32, Error<F::Error>> {
        self.secondary_trailer_with_status::<F>()?.base::<F>()
    }

    pub(crate) const fn primary_trailer(self) -> TrailerLayout {
        TrailerLayout::new(self.primary, self.trailer_size, 0)
    }

    /// Return the primary trailer layout including offset-swap status bytes.
    #[doc(hidden)]
    pub fn primary_trailer_with_status<F: NorFlash>(
        self,
    ) -> Result<TrailerLayout, Error<F::Error>> {
        Ok(TrailerLayout::new(
            self.primary,
            self.trailer_size,
            self.status_len::<F>()?,
        ))
    }

    /// Return the secondary trailer layout including offset-swap status bytes.
    #[doc(hidden)]
    pub fn secondary_trailer_with_status<F: NorFlash>(
        self,
    ) -> Result<TrailerLayout, Error<F::Error>> {
        Ok(TrailerLayout::new(
            self.secondary,
            self.trailer_size,
            self.status_len::<F>()?,
        ))
    }

    fn swappable_len(self) -> Result<usize, Error<core::convert::Infallible>> {
        if self.sector_count == 0 || self.sector_size == 0 {
            return Err(Error::InvalidLayout);
        }
        self.sector_count
            .checked_mul(self.sector_size)
            .ok_or(Error::InvalidLayout)
    }

    /// Return the swappable primary image area `(offset, size)` before the trailer.
    pub fn primary_image_area(self) -> Result<(u32, usize), Error<core::convert::Infallible>> {
        let swappable = self.swappable_len()?;
        let usable = self
            .primary
            .size
            .checked_sub(self.trailer_size)
            .ok_or(Error::InvalidLayout)?;
        if swappable > usable {
            return Err(Error::InvalidLayout);
        }
        let _ = add_addr(self.primary.offset, swappable)?;
        Ok((self.primary.offset, swappable))
    }

    /// Return the swappable secondary area `(offset, size)` for a newly staged offset image.
    ///
    /// Upgrade images start one erase sector after `secondary.offset`.
    pub fn secondary_offset_image_area(
        self,
    ) -> Result<(u32, usize), Error<core::convert::Infallible>> {
        let swappable = self.swappable_len()?;
        let offset = add_addr(self.secondary.offset, self.sector_size)?;
        let usable = self
            .secondary
            .size
            .checked_sub(self.sector_size)
            .and_then(|size| size.checked_sub(self.trailer_size))
            .ok_or(Error::InvalidLayout)?;
        if swappable > usable {
            return Err(Error::InvalidLayout);
        }
        let _ = add_addr(offset, swappable)?;
        Ok((offset, swappable))
    }

    /// Return the swappable secondary area `(offset, size)` holding the saved old primary image.
    pub fn secondary_revert_image_area(
        self,
    ) -> Result<(u32, usize), Error<core::convert::Infallible>> {
        let swappable = self.swappable_len()?;
        let usable = self
            .secondary
            .size
            .checked_sub(self.sector_size)
            .and_then(|size| size.checked_sub(self.trailer_size))
            .ok_or(Error::InvalidLayout)?;
        if swappable > usable {
            return Err(Error::InvalidLayout);
        }
        let _ = add_addr(self.secondary.offset, swappable)?;
        Ok((self.secondary.offset, swappable))
    }

    pub(crate) fn validate<F: NorFlash>(
        self,
        flash: &F,
        buffer: &[u8],
    ) -> Result<(), Error<F::Error>> {
        if F::READ_SIZE == 0
            || F::WRITE_SIZE == 0
            || F::ERASE_SIZE == 0
            || !F::WRITE_SIZE.is_multiple_of(F::READ_SIZE)
            || !TRAILER_MAGIC.len().is_multiple_of(F::WRITE_SIZE)
            || self.sector_size == 0
            || self.sector_count == 0
            || self.sector_size != F::ERASE_SIZE
            || !self.sector_size.is_multiple_of(F::WRITE_SIZE)
            || !self.trailer_size.is_multiple_of(F::ERASE_SIZE)
            || self.trailer_size
                < crate::trailer::required_trailer_len::<F>(self.status_len::<F>()?)?
        {
            return Err(Error::InvalidLayout);
        }
        if buffer.len() < F::WRITE_SIZE {
            return Err(Error::BufferTooSmall);
        }

        let primary_payload = self
            .sector_count
            .checked_mul(self.sector_size)
            .ok_or(Error::InvalidLayout)?;
        let secondary_payload = self
            .sector_count
            .checked_add(1)
            .and_then(|sectors| sectors.checked_mul(self.sector_size))
            .ok_or(Error::InvalidLayout)?;

        let primary_required = primary_payload
            .checked_add(self.trailer_size)
            .ok_or(Error::InvalidLayout)?;
        let secondary_required = secondary_payload
            .checked_add(self.trailer_size)
            .ok_or(Error::InvalidLayout)?;

        if self.primary.size < primary_required || self.secondary.size < secondary_required {
            return Err(Error::InvalidLayout);
        }

        let primary_start =
            usize::try_from(self.primary.offset).map_err(|_| Error::InvalidLayout)?;
        let secondary_start =
            usize::try_from(self.secondary.offset).map_err(|_| Error::InvalidLayout)?;
        let primary_end_u32 = add_addr(self.primary.offset, self.primary.size)?;
        let secondary_end_u32 = add_addr(self.secondary.offset, self.secondary.size)?;
        let primary_end = usize::try_from(primary_end_u32).map_err(|_| Error::InvalidLayout)?;
        let secondary_end = usize::try_from(secondary_end_u32).map_err(|_| Error::InvalidLayout)?;
        if primary_end > flash.capacity()
            || secondary_end > flash.capacity()
            || (self.primary.offset < secondary_end_u32 && self.secondary.offset < primary_end_u32)
            || !primary_start.is_multiple_of(F::ERASE_SIZE)
            || !secondary_start.is_multiple_of(F::ERASE_SIZE)
            || !self.primary.size.is_multiple_of(F::ERASE_SIZE)
            || !self.secondary.size.is_multiple_of(F::ERASE_SIZE)
        {
            return Err(Error::InvalidLayout);
        }

        let status_base =
            usize::try_from(self.status_base::<F>()?).map_err(|_| Error::InvalidLayout)?;
        if !status_base.is_multiple_of(F::WRITE_SIZE) {
            return Err(Error::InvalidLayout);
        }

        Ok(())
    }

    pub(crate) fn primary_sector<E>(self, index: usize) -> Result<u32, Error<E>> {
        sector_addr(self.primary.offset, index, self.sector_size)
    }

    pub(crate) fn secondary_sector<E>(self, index: usize) -> Result<u32, Error<E>> {
        sector_addr(self.secondary.offset, index, self.sector_size)
    }

    pub(crate) fn secondary_source_sector<E>(self, index: usize) -> Result<u32, Error<E>> {
        let source = index.checked_add(1).ok_or(Error::InvalidLayout)?;
        self.secondary_sector(source)
    }
}

/// Summary of a completed or resumed swap operation.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct SwapOutcome {
    /// Number of sectors found complete or completed during this call.
    pub sectors_completed: usize,
}

/// Durable per-sector progress state for offset swap.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum SectorStatus {
    /// No status markers have been written for this sector.
    Pending,
    /// The old primary sector has been saved into the secondary slot.
    OldSaved,
    /// The new secondary sector has been installed into the primary slot.
    Complete,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum StatusClass {
    Empty,
    InProgress,
    Complete,
    Corrupt,
}

impl StatusClass {
    pub(crate) const fn is_corrupt(self) -> bool {
        matches!(self, Self::Corrupt)
    }

    pub(crate) const fn is_in_progress(self) -> bool {
        matches!(self, Self::InProgress)
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum StatusStep {
    OldSaved,
    NewInstalled,
}

impl StatusStep {
    const fn index(self) -> usize {
        match self {
            Self::OldSaved => 0,
            Self::NewInstalled => 1,
        }
    }

    const fn marker(self) -> u8 {
        match self {
            Self::OldSaved => OLD_SAVED,
            Self::NewInstalled => NEW_INSTALLED,
        }
    }
}

/// Execute or resume the offset-swap sector exchange.
///
/// Start new swaps with an erased ledger (preserve on resume); `sector_buffer` needs at least `WRITE_SIZE` bytes.
pub fn swap_using_offset<F: NorFlash>(
    flash: &mut F,
    layout: OffsetSwapLayout,
    sector_buffer: &mut [u8],
) -> Result<SwapOutcome, Error<F::Error>> {
    exchange(flash, layout, sector_buffer, false)
}

pub(crate) fn reverse_offset_swap<F: NorFlash>(
    flash: &mut F,
    layout: OffsetSwapLayout,
    sector_buffer: &mut [u8],
) -> Result<SwapOutcome, Error<F::Error>> {
    exchange(flash, layout, sector_buffer, true)
}

fn exchange<F: NorFlash>(
    flash: &mut F,
    layout: OffsetSwapLayout,
    scratch: &mut [u8],
    reverse: bool,
) -> Result<SwapOutcome, Error<F::Error>> {
    layout.validate(flash, scratch)?;
    let base = if reverse {
        layout.secondary_status_base::<F>()?
    } else {
        layout.status_base::<F>()?
    };
    let count = layout.sector_count;
    let sector_at = |step: usize| {
        if reverse {
            count
                .checked_sub(step.checked_add(1).ok_or(Error::InvalidLayout)?)
                .ok_or(Error::InvalidLayout)
        } else {
            Ok(step)
        }
    };

    // Only `Complete*, OldSaved?, Pending*` in copy order is resumable; check
    // the full ledger before erasing either slot copy of any sector.
    let mut completed = 0;
    let mut saved = false;
    for step in 0..count {
        match read_sector_status_at(flash, base, count, sector_at(step)?, scratch)? {
            SectorStatus::Pending => {}
            _ if step != completed || saved => return Err(Error::InvalidStatus),
            SectorStatus::Complete => {
                completed = step.checked_add(1).ok_or(Error::InvalidLayout)?;
            }
            SectorStatus::OldSaved => saved = true,
        }
    }

    for step in completed..count {
        let sector = sector_at(step)?;
        let primary = layout.primary_sector(sector)?;
        let lower = layout.secondary_sector(sector)?;
        let upper = layout.secondary_source_sector(sector)?;
        let (backup, source) = if reverse {
            (upper, lower)
        } else {
            (lower, upper)
        };
        if !saved {
            copy_sector(flash, primary, backup, layout.sector_size, scratch)?;
            let word = status_word::<F>(base, sector, StatusStep::OldSaved)?;
            mark_status_at(flash, word, StatusStep::OldSaved, scratch)?;
        }
        saved = false;
        copy_sector(flash, source, primary, layout.sector_size, scratch)?;
        let word = status_word::<F>(base, sector, StatusStep::NewInstalled)?;
        mark_status_at(flash, word, StatusStep::NewInstalled, scratch)?;
    }

    Ok(SwapOutcome {
        sectors_completed: count,
    })
}

/// Read the durable offset-swap status for one sector.
///
/// Requires `scratch.len() >= WRITE_SIZE`; scratch contents are overwritten.
pub fn read_sector_status<F: NorFlash>(
    flash: &mut F,
    layout: OffsetSwapLayout,
    sector: usize,
    scratch: &mut [u8],
) -> Result<SectorStatus, Error<F::Error>> {
    layout.validate(flash, scratch)?;
    if sector >= layout.sector_count {
        return Err(Error::InvalidLayout);
    }

    read_sector_status_at(
        flash,
        layout.status_base::<F>()?,
        layout.sector_count,
        sector,
        scratch,
    )
}

pub(crate) fn read_status_class<F: NorFlash>(
    flash: &mut F,
    layout: OffsetSwapLayout,
    scratch: &mut [u8],
) -> Result<StatusClass, Error<F::Error>> {
    layout.validate(flash, scratch)?;
    read_status_class_at(
        flash,
        layout.status_base::<F>()?,
        layout.sector_count,
        scratch,
        false,
    )
}

pub(crate) fn read_secondary_status_class<F: NorFlash>(
    flash: &mut F,
    layout: OffsetSwapLayout,
    scratch: &mut [u8],
) -> Result<StatusClass, Error<F::Error>> {
    layout.validate(flash, scratch)?;
    read_status_class_at(
        flash,
        layout.secondary_status_base::<F>()?,
        layout.sector_count,
        scratch,
        true,
    )
}

pub(crate) fn read_status_class_at<F: NorFlash>(
    flash: &mut F,
    base: u32,
    sector_count: usize,
    scratch: &mut [u8],
    reverse: bool,
) -> Result<StatusClass, Error<F::Error>> {
    let mut completed = 0;
    let mut saved = false;
    for step in 0..sector_count {
        let sector = if reverse {
            sector_count
                .checked_sub(step.checked_add(1).ok_or(Error::InvalidLayout)?)
                .ok_or(Error::InvalidLayout)?
        } else {
            step
        };
        match read_sector_status_at(flash, base, sector_count, sector, scratch) {
            Ok(SectorStatus::Pending) => {}
            Ok(_) if step != completed || saved => return Ok(StatusClass::Corrupt),
            Ok(SectorStatus::Complete) => {
                completed = step.checked_add(1).ok_or(Error::InvalidLayout)?;
            }
            Ok(SectorStatus::OldSaved) => saved = true,
            Err(Error::InvalidStatus) => return Ok(StatusClass::Corrupt),
            Err(error) => return Err(error),
        }
    }

    if completed == 0 && !saved {
        Ok(StatusClass::Empty)
    } else if completed == sector_count && !saved {
        Ok(StatusClass::Complete)
    } else {
        Ok(StatusClass::InProgress)
    }
}

pub(crate) fn read_sector_status_at<F: NorFlash>(
    flash: &mut F,
    base: u32,
    sector_count: usize,
    sector: usize,
    scratch: &mut [u8],
) -> Result<SectorStatus, Error<F::Error>> {
    if sector >= sector_count {
        return Err(Error::InvalidLayout);
    }
    if scratch.len() < F::WRITE_SIZE {
        return Err(Error::BufferTooSmall);
    }

    let old_saved = read_marker_at(flash, base, sector, StatusStep::OldSaved, scratch)?;
    let new_installed = read_marker_at(flash, base, sector, StatusStep::NewInstalled, scratch)?;

    // Status words are written only after their copy finishes, so any non-erased
    // first byte indicates completion (tolerating torn writes on non-ECC flash).
    match (old_saved != ERASED, new_installed != ERASED) {
        (false, false) => Ok(SectorStatus::Pending),
        (true, false) => Ok(SectorStatus::OldSaved),
        (true, true) => Ok(SectorStatus::Complete),
        (false, true) => Err(Error::InvalidStatus),
    }
}

fn copy_sector<F: NorFlash>(
    flash: &mut F,
    from: u32,
    to: u32,
    sector_size: usize,
    buffer: &mut [u8],
) -> Result<(), Error<F::Error>> {
    let to_end = add_addr(to, sector_size)?;
    flash.erase(to, to_end).map_err(Error::Flash)?;

    // layout.validate guarantees buffer.len() >= WRITE_SIZE > 0.
    let chunk_size = buffer.len() - (buffer.len() % F::WRITE_SIZE);

    let mut copied = 0;
    while copied < sector_size {
        let remaining = sector_size
            .checked_sub(copied)
            .ok_or(Error::InvalidLayout)?;
        let chunk_len = remaining.min(chunk_size);
        let chunk = prefix_mut(buffer, chunk_len)?;
        flash
            .read(add_addr(from, copied)?, chunk)
            .map_err(Error::Flash)?;
        flash
            .write(add_addr(to, copied)?, chunk)
            .map_err(Error::Flash)?;
        copied = copied.checked_add(chunk_len).ok_or(Error::InvalidLayout)?;
    }

    Ok(())
}

fn read_marker_at<F: NorFlash>(
    flash: &mut F,
    base: u32,
    sector: usize,
    step: StatusStep,
    scratch: &mut [u8],
) -> Result<u8, Error<F::Error>> {
    let offset = status_word::<F>(base, sector, step)?;
    let word = prefix_mut(scratch, F::WRITE_SIZE)?;
    flash.read(offset, word).map_err(Error::Flash)?;
    let first = read_byte(word, 0)?;
    // Reject non-erased padding and words whose target marker bit was cleared
    // (such as 0x00 NOR erase pre-program artifacts), while still tolerating
    // torn 1->0 writes of the expected marker on non-ECC flash.
    let padding_dirty = word
        .get(1..)
        .ok_or(Error::InvalidLayout)?
        .iter()
        .any(|&byte| byte != ERASED);
    if padding_dirty || (first != ERASED && (first & step.marker()) == 0) {
        return Err(Error::InvalidStatus);
    }
    Ok(first)
}

#[cfg(test)]
fn mark_status<F: NorFlash>(
    flash: &mut F,
    layout: OffsetSwapLayout,
    sector: usize,
    step: StatusStep,
    scratch: &mut [u8],
) -> Result<(), Error<F::Error>> {
    let offset = status_word::<F>(layout.status_base::<F>()?, sector, step)?;
    mark_status_at(flash, offset, step, scratch)
}

pub(crate) fn mark_status_at<F: NorFlash>(
    flash: &mut F,
    offset: u32,
    step: StatusStep,
    scratch: &mut [u8],
) -> Result<(), Error<F::Error>> {
    let word = prefix_mut(scratch, F::WRITE_SIZE)?;
    word.fill(ERASED);
    let first = word.get_mut(0).ok_or(Error::BufferTooSmall)?;
    *first = step.marker();
    flash.write(offset, word).map_err(Error::Flash)
}

pub(crate) fn status_word<F: NorFlash>(
    base: u32,
    sector: usize,
    step: StatusStep,
) -> Result<u32, Error<F::Error>> {
    let entry_offset = sector
        .checked_mul(status_entry_len::<F>()?)
        .and_then(|base| {
            step.index()
                .checked_mul(F::WRITE_SIZE)
                .and_then(|step_offset| base.checked_add(step_offset))
        })
        .ok_or(Error::InvalidLayout)?;
    add_addr(base, entry_offset)
}

#[cfg(test)]
mod tests {
    use crate::test_support::{FlashError, MemFlash, SECTOR, WRITE};
    use crate::trailer::Slot;
    use embedded_storage::nor_flash::{ErrorType, ReadNorFlash};

    use super::*;

    fn test_layout() -> OffsetSwapLayout {
        OffsetSwapLayout::new(
            Slot::new(0, SECTOR * 5),
            Slot::new((SECTOR * 5) as u32, SECTOR * 6),
            SECTOR,
            2,
            SECTOR * 3,
        )
    }

    #[test]
    fn computes_layout_areas_and_status_offsets() {
        let layout = test_layout();
        assert_eq!(layout.status_len::<MemFlash<256>>(), Ok(WRITE * 2 * 2));
        assert_eq!(
            layout.status_base::<MemFlash<256>>(),
            Ok((SECTOR * 2) as u32)
        );
        assert_eq!(layout.primary_image_area(), Ok((0, SECTOR * 2)));
        assert_eq!(
            layout.secondary_offset_image_area(),
            Ok(((SECTOR * 6) as u32, SECTOR * 2))
        );
        assert_eq!(
            layout.secondary_revert_image_area(),
            Ok(((SECTOR * 5) as u32, SECTOR * 2))
        );
        let p_trailer = layout
            .primary_trailer_with_status::<MemFlash<256>>()
            .unwrap();
        let s_trailer = layout
            .secondary_trailer_with_status::<MemFlash<256>>()
            .unwrap();
        assert_eq!(p_trailer.status_size, WRITE * 4);
        assert_eq!(s_trailer.slot, layout.secondary);

        let padded = OffsetSwapLayout::new(
            Slot::new(0, SECTOR * 6),
            Slot::new((SECTOR * 6) as u32, SECTOR * 7),
            SECTOR,
            2,
            SECTOR * 3,
        );
        assert_eq!(padded.primary_image_area(), Ok((0, SECTOR * 2)));
        assert_eq!(
            padded.secondary_offset_image_area(),
            Ok(((SECTOR * 7) as u32, SECTOR * 2))
        );
        assert_eq!(
            padded.secondary_revert_image_area(),
            Ok(((SECTOR * 6) as u32, SECTOR * 2))
        );

        let undersized = OffsetSwapLayout::new(
            Slot::new(0, SECTOR * 4),
            Slot::new((SECTOR * 4) as u32, SECTOR * 5),
            SECTOR,
            2,
            SECTOR * 3,
        );
        assert_eq!(undersized.primary_image_area(), Err(Error::InvalidLayout));
        assert_eq!(
            undersized.secondary_offset_image_area(),
            Err(Error::InvalidLayout)
        );
        assert_eq!(
            undersized.secondary_revert_image_area(),
            Err(Error::InvalidLayout)
        );
    }

    #[test]
    fn decodes_monotonic_sector_status_and_rejects_corrupt_states() {
        let layout = test_layout();
        let mut flash = MemFlash::<256>::new();
        let mut scratch = [0; SECTOR];

        assert_eq!(
            read_status_class(&mut flash, layout, &mut scratch),
            Ok(StatusClass::Empty)
        );
        assert_eq!(
            read_sector_status(&mut flash, layout, 0, &mut scratch),
            Ok(SectorStatus::Pending)
        );
        assert_eq!(
            read_sector_status(&mut flash, layout, 2, &mut scratch),
            Err(Error::InvalidLayout)
        );
        assert_eq!(
            read_sector_status(&mut flash, layout, 0, &mut [0; WRITE - 1]),
            Err(Error::BufferTooSmall)
        );

        let s0_old = status_word::<MemFlash<256>>(
            layout.status_base::<MemFlash<256>>().unwrap(),
            0,
            StatusStep::OldSaved,
        )
        .unwrap();
        flash.program_erased(s0_old, &[0x7f, ERASED, ERASED, ERASED]);
        assert_eq!(
            read_sector_status(&mut flash, layout, 0, &mut scratch),
            Ok(SectorStatus::OldSaved)
        );
        assert_eq!(
            read_status_class(&mut flash, layout, &mut scratch),
            Ok(StatusClass::InProgress)
        );

        mark_status(
            &mut flash,
            layout,
            0,
            StatusStep::NewInstalled,
            &mut scratch,
        )
        .unwrap();
        assert_eq!(
            read_sector_status(&mut flash, layout, 0, &mut scratch),
            Ok(SectorStatus::Complete)
        );
        assert_eq!(
            read_status_class(&mut flash, layout, &mut scratch),
            Ok(StatusClass::InProgress)
        );

        mark_status(
            &mut flash,
            layout,
            1,
            StatusStep::NewInstalled,
            &mut scratch,
        )
        .unwrap();
        assert_eq!(
            read_sector_status(&mut flash, layout, 1, &mut scratch),
            Err(Error::InvalidStatus)
        );
        assert_eq!(
            read_status_class(&mut flash, layout, &mut scratch),
            Ok(StatusClass::Corrupt)
        );

        let mut flash = MemFlash::<256>::new();
        flash.program_erased(s0_old, &[ERASED, 0x00, ERASED, ERASED]);
        assert_eq!(
            read_sector_status(&mut flash, layout, 0, &mut scratch),
            Err(Error::InvalidStatus)
        );

        for corrupt_word in [[0x00, 0x00, 0x00, 0x00], [0x00, ERASED, ERASED, ERASED]] {
            let mut flash = MemFlash::<256>::new();
            flash.program_erased(s0_old, &corrupt_word);
            assert_eq!(
                read_sector_status(&mut flash, layout, 0, &mut scratch),
                Err(Error::InvalidStatus)
            );
            assert_eq!(
                read_status_class(&mut flash, layout, &mut scratch),
                Ok(StatusClass::Corrupt)
            );
        }

        // Non-monotonic forward ledger (sector 1 complete while sector 0 pending) is Corrupt.
        let mut flash = MemFlash::<256>::new();
        mark_status(&mut flash, layout, 1, StatusStep::OldSaved, &mut scratch).unwrap();
        mark_status(
            &mut flash,
            layout,
            1,
            StatusStep::NewInstalled,
            &mut scratch,
        )
        .unwrap();
        assert_eq!(
            read_status_class(&mut flash, layout, &mut scratch),
            Ok(StatusClass::Corrupt)
        );

        // Forward-ordered ledger in secondary (sector 0 complete, sector 1 pending) is Corrupt for reverse.
        let mut flash = MemFlash::<256>::new();
        let sec_base = layout.secondary_status_base::<MemFlash<256>>().unwrap();
        let sec_s0_old = status_word::<MemFlash<256>>(sec_base, 0, StatusStep::OldSaved).unwrap();
        let sec_s0_new =
            status_word::<MemFlash<256>>(sec_base, 0, StatusStep::NewInstalled).unwrap();
        mark_status_at(&mut flash, sec_s0_old, StatusStep::OldSaved, &mut scratch).unwrap();
        mark_status_at(
            &mut flash,
            sec_s0_new,
            StatusStep::NewInstalled,
            &mut scratch,
        )
        .unwrap();
        assert_eq!(
            read_secondary_status_class(&mut flash, layout, &mut scratch),
            Ok(StatusClass::Corrupt)
        );
    }

    #[test]
    fn rejects_non_monotonic_cross_sector_status_without_mutating_flash() {
        let layout = test_layout();
        let mut scratch = [0u8; SECTOR];

        for second_step in [StatusStep::OldSaved, StatusStep::NewInstalled] {
            let mut flash = MemFlash::<256>::new();
            flash.program_erased(0, &[0x11; SECTOR]);
            flash.program_erased(SECTOR as u32, &[0x22; SECTOR]);
            flash.program_erased((SECTOR * 6) as u32, &[0x33; SECTOR]);
            flash.program_erased((SECTOR * 7) as u32, &[0x44; SECTOR]);
            mark_status(&mut flash, layout, 1, StatusStep::OldSaved, &mut scratch).unwrap();
            if second_step == StatusStep::NewInstalled {
                mark_status(
                    &mut flash,
                    layout,
                    1,
                    StatusStep::NewInstalled,
                    &mut scratch,
                )
                .unwrap();
            }
            let before = flash.bytes;
            assert_eq!(
                swap_using_offset(&mut flash, layout, &mut scratch),
                Err(Error::InvalidStatus)
            );
            assert_eq!(flash.bytes, before);
        }
    }

    #[test]
    fn swaps_reverses_and_resumes_with_small_and_full_buffers() {
        let layout = test_layout();
        let mut flash = MemFlash::<256>::new();
        let primary_s0 = [0x11u8; SECTOR];
        let primary_s1 = [0x22u8; SECTOR];
        let secondary_s0 = [0x33u8; SECTOR];
        let secondary_s1 = [0x44u8; SECTOR];
        flash.program_erased(0, &primary_s0);
        flash.program_erased(SECTOR as u32, &primary_s1);
        flash.program_erased((SECTOR * 6) as u32, &secondary_s0);
        flash.program_erased((SECTOR * 7) as u32, &secondary_s1);

        let mut buf = [0u8; WRITE + 1];
        assert_eq!(
            swap_using_offset(&mut flash, layout, &mut buf),
            Ok(SwapOutcome {
                sectors_completed: 2
            })
        );
        assert_eq!(
            read_status_class(&mut flash, layout, &mut buf),
            Ok(StatusClass::Complete)
        );
        assert_eq!(&flash.bytes[0..SECTOR], &secondary_s0);
        assert_eq!(&flash.bytes[SECTOR..SECTOR * 2], &secondary_s1);
        assert_eq!(&flash.bytes[SECTOR * 5..SECTOR * 6], &primary_s0);
        assert_eq!(&flash.bytes[SECTOR * 6..SECTOR * 7], &primary_s1);

        assert_eq!(
            swap_using_offset(&mut flash, layout, &mut buf),
            Ok(SwapOutcome {
                sectors_completed: 2
            })
        );

        assert_eq!(
            reverse_offset_swap(&mut flash, layout, &mut buf),
            Ok(SwapOutcome {
                sectors_completed: 2
            })
        );
        assert_eq!(
            read_secondary_status_class(&mut flash, layout, &mut buf),
            Ok(StatusClass::Complete)
        );
        assert_eq!(&flash.bytes[0..SECTOR], &primary_s0);
        assert_eq!(&flash.bytes[SECTOR..SECTOR * 2], &primary_s1);
        assert_eq!(&flash.bytes[SECTOR * 6..SECTOR * 7], &secondary_s0);
        assert_eq!(&flash.bytes[SECTOR * 7..SECTOR * 8], &secondary_s1);

        let mut flash = MemFlash::<256>::new();
        flash.program_erased(0, &primary_s0);
        flash.program_erased(SECTOR as u32, &primary_s1);
        flash.program_erased((SECTOR * 5) as u32, &primary_s0);
        flash.program_erased((SECTOR * 6) as u32, &secondary_s0);
        flash.program_erased((SECTOR * 7) as u32, &secondary_s1);
        let mut scratch = [0u8; SECTOR];
        mark_status(&mut flash, layout, 0, StatusStep::OldSaved, &mut scratch).unwrap();
        assert_eq!(
            swap_using_offset(&mut flash, layout, &mut scratch),
            Ok(SwapOutcome {
                sectors_completed: 2
            })
        );
        assert_eq!(&flash.bytes[0..SECTOR], &secondary_s0);
        assert_eq!(&flash.bytes[SECTOR..SECTOR * 2], &secondary_s1);
        assert_eq!(&flash.bytes[SECTOR * 5..SECTOR * 6], &primary_s0);
        assert_eq!(&flash.bytes[SECTOR * 6..SECTOR * 7], &primary_s1);
    }

    #[test]
    fn rejects_invalid_swap_layouts() {
        let mut flash = MemFlash::<256>::new();
        let mut buf = [0u8; SECTOR];

        let overlapping = OffsetSwapLayout::new(
            Slot::new(0, SECTOR * 5),
            Slot::new((SECTOR * 4) as u32, SECTOR * 6),
            SECTOR,
            2,
            SECTOR * 3,
        );
        assert_eq!(
            swap_using_offset(&mut flash, overlapping, &mut buf),
            Err(Error::InvalidLayout)
        );

        let unaligned_slot = OffsetSwapLayout::new(
            Slot::new(WRITE as u32, SECTOR * 5),
            Slot::new((SECTOR * 6) as u32, SECTOR * 6),
            SECTOR,
            2,
            SECTOR * 3,
        );
        assert_eq!(
            swap_using_offset(&mut flash, unaligned_slot, &mut buf),
            Err(Error::InvalidLayout)
        );

        let unaligned_trailer = OffsetSwapLayout::new(
            Slot::new(0, SECTOR * 5),
            Slot::new((SECTOR * 5) as u32, SECTOR * 6),
            SECTOR,
            2,
            SECTOR * 3 - WRITE,
        );
        assert_eq!(
            swap_using_offset(&mut flash, unaligned_trailer, &mut buf),
            Err(Error::InvalidLayout)
        );

        let zero_sectors = OffsetSwapLayout::new(
            Slot::new(0, SECTOR * 5),
            Slot::new((SECTOR * 5) as u32, SECTOR * 6),
            SECTOR,
            0,
            SECTOR * 3,
        );
        assert_eq!(
            swap_using_offset(&mut flash, zero_sectors, &mut buf),
            Err(Error::InvalidLayout)
        );

        let too_small_secondary = OffsetSwapLayout::new(
            Slot::new(0, SECTOR * 5),
            Slot::new((SECTOR * 5) as u32, SECTOR * 5),
            SECTOR,
            2,
            SECTOR * 3,
        );
        assert_eq!(
            swap_using_offset(&mut flash, too_small_secondary, &mut buf),
            Err(Error::InvalidLayout)
        );

        let oob = OffsetSwapLayout::new(
            Slot::new(0, SECTOR * 5),
            Slot::new((SECTOR * 11) as u32, SECTOR * 6),
            SECTOR,
            2,
            SECTOR * 3,
        );
        assert_eq!(
            swap_using_offset(&mut flash, oob, &mut buf),
            Err(Error::InvalidLayout)
        );

        assert_eq!(
            swap_using_offset(&mut flash, test_layout(), &mut [0u8; WRITE - 1]),
            Err(Error::BufferTooSmall)
        );

        struct BadFlash<const R: usize, const W: usize, const E: usize>;
        impl<const R: usize, const W: usize, const E: usize> ErrorType for BadFlash<R, W, E> {
            type Error = FlashError;
        }
        impl<const R: usize, const W: usize, const E: usize> ReadNorFlash for BadFlash<R, W, E> {
            const READ_SIZE: usize = R;
            fn read(&mut self, _: u32, _: &mut [u8]) -> Result<(), Self::Error> {
                unreachable!()
            }
            fn capacity(&self) -> usize {
                512
            }
        }
        impl<const R: usize, const W: usize, const E: usize> NorFlash for BadFlash<R, W, E> {
            const WRITE_SIZE: usize = W;
            const ERASE_SIZE: usize = E;
            fn erase(&mut self, _: u32, _: u32) -> Result<(), Self::Error> {
                unreachable!()
            }
            fn write(&mut self, _: u32, _: &[u8]) -> Result<(), Self::Error> {
                unreachable!()
            }
        }
        assert_eq!(
            swap_using_offset(&mut BadFlash::<1, 32, 32>, test_layout(), &mut [0; 32]),
            Err(Error::InvalidLayout)
        );
        assert_eq!(
            swap_using_offset(&mut BadFlash::<3, 4, 16>, test_layout(), &mut buf),
            Err(Error::InvalidLayout)
        );
    }
}
