//! Dual-storage updates with primary firmware on boot flash and candidate, backup, and trailers on staging flash.

use core::convert::Infallible;
use embedded_storage::nor_flash::{ErrorType, NorFlash, ReadNorFlash};

use crate::Error;
use crate::addr::{add_addr, prefix_mut, sector_addr};
use crate::authentication::ImageVerifier;
use crate::boot::{
    BootAction, BootClasses, BootDecisionInput, BootSlot, PayloadProbe, PreparedBoot,
    PreparedPayloadBoot, UpdateState, clear_committed, decide_boot_action,
    forward_swap_in_progress, has_forward_request, resume_swap_type, update_state_from_classes,
};
use crate::error::map_infallible;
use crate::image::{
    BootTarget, IMAGE_HEADER_SIZE, ImageHasher, ImageInfo, SignatureHasher, TLV_ENTRY_SIZE,
    TLV_INFO_SIZE, read_boot_target, read_payload_probe, validate_authenticated_image_in_area,
};
use crate::staging::write_chunk;
use crate::swap::{
    SectorStatus, StatusClass, StatusStep, SwapOutcome, mark_status_at, read_sector_status_at,
    read_status_class_at, status_word,
};
use crate::trailer::{
    Slot, SwapType, TRAILER_MAGIC, TrailerClass, TrailerLayout, erase_trailer, mark_confirmed,
    mark_copy_done, mark_pending, mark_swap_type, marker_buffer_len, read_trailer_class,
    required_trailer_len,
};

/// Flash device that produced an I/O error.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum StorageError<B, S> {
    /// Boot flash holding the primary image.
    Boot(B),
    /// Staging flash holding the candidate, backup, and trailers.
    Staging(S),
}

/// Error type for two-storage operations over boot flash `B` and staging flash `S`.
pub type TwoStorageError<B, S> =
    Error<StorageError<<B as ErrorType>::Error, <S as ErrorType>::Error>>;

/// Flash layout across separate boot and staging devices.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct TwoStorageLayout {
    /// Primary image slot on the boot flash (whole boot sectors, no trailer).
    pub primary: Slot,
    /// Boot flash erase-sector size in bytes (must equal `B::ERASE_SIZE` and be a multiple of `S::ERASE_SIZE`).
    pub boot_sector_size: usize,
    /// Staging area holding candidate, backup, primary trailer, and secondary trailer sequentially.
    pub staging: Slot,
    /// Length of each trailer in bytes (a multiple of staging erase size).
    pub trailer_size: usize,
}

impl TwoStorageLayout {
    /// Create a two-storage layout.
    pub const fn new(
        primary: Slot,
        boot_sector_size: usize,
        staging: Slot,
        trailer_size: usize,
    ) -> Self {
        Self {
            primary,
            boot_sector_size,
            staging,
            trailer_size,
        }
    }

    /// Return the staging area `(offset, size)` for writing candidate images.
    pub const fn candidate_area(self) -> (u32, usize) {
        (self.staging.offset, self.primary.size)
    }

    /// Return the staging area `(offset, size)` holding the saved previous primary image.
    pub fn backup_area(self) -> Result<(u32, usize), Error<Infallible>> {
        Ok((
            add_addr(self.staging.offset, self.primary.size)?,
            self.primary.size,
        ))
    }

    /// Return the primary trailer layout on the staging flash.
    #[doc(hidden)]
    pub fn primary_trailer<S: NorFlash>(self) -> Result<TrailerLayout, Error<Infallible>> {
        let backup_end = add_addr(self.backup_area()?.0, self.primary.size)?;
        self.trailer_at::<S>(backup_end)
    }

    /// Return the secondary trailer layout on the staging flash.
    #[doc(hidden)]
    pub fn secondary_trailer<S: NorFlash>(self) -> Result<TrailerLayout, Error<Infallible>> {
        let primary = self.primary_trailer::<S>()?;
        self.trailer_at::<S>(add_addr(primary.slot.offset, self.trailer_size)?)
    }

    fn trailer_at<S: NorFlash>(self, offset: u32) -> Result<TrailerLayout, Error<Infallible>> {
        Ok(TrailerLayout::new(
            Slot::new(offset, self.trailer_size),
            self.trailer_size,
            self.status_len::<S>()?,
        ))
    }

    fn sector_count<E>(self) -> Result<usize, Error<E>> {
        self.primary
            .size
            .checked_div(self.boot_sector_size)
            .ok_or(Error::InvalidLayout)
    }

    fn status_len<S: NorFlash>(self) -> Result<usize, Error<Infallible>> {
        self.sector_count()?
            .checked_mul(S::WRITE_SIZE.checked_mul(2).ok_or(Error::InvalidLayout)?)
            .ok_or(Error::InvalidLayout)
    }

    fn sector<E>(self, base: u32, index: usize) -> Result<u32, Error<E>> {
        sector_addr(base, index, self.boot_sector_size)
    }

    fn validate_staging<S: NorFlash>(
        self,
        staging: &S,
        buffer: &[u8],
    ) -> Result<(), Error<S::Error>> {
        let sectors = self.sector_count()?;
        let erase = S::ERASE_SIZE;
        let images = self
            .primary
            .size
            .checked_mul(2)
            .ok_or(Error::InvalidLayout)?;
        let trailers = self
            .trailer_size
            .checked_mul(2)
            .ok_or(Error::InvalidLayout)?;
        let required = images.checked_add(trailers).ok_or(Error::InvalidLayout)?;
        let staging_start =
            usize::try_from(self.staging.offset).map_err(|_| Error::InvalidLayout)?;
        let staging_end = usize::try_from(add_addr(self.staging.offset, self.staging.size)?)
            .map_err(|_| Error::InvalidLayout)?;
        if sectors == 0
            || erase == 0
            || S::WRITE_SIZE == 0
            || !erase.is_multiple_of(S::WRITE_SIZE)
            || !TRAILER_MAGIC.len().is_multiple_of(S::WRITE_SIZE)
            || !self.primary.size.is_multiple_of(self.boot_sector_size)
            || !self.boot_sector_size.is_multiple_of(erase)
            || !self.boot_sector_size.is_multiple_of(S::WRITE_SIZE)
            || !staging_start.is_multiple_of(erase)
            || !self.trailer_size.is_multiple_of(erase)
            || self.trailer_size
                < required_trailer_len::<S>(self.status_len::<S>().map_err(map_infallible)?)?
            || self.staging.size < required
            || staging_end > staging.capacity()
            || S::READ_SIZE != 1
        {
            return Err(Error::InvalidLayout);
        }
        if buffer.len() < marker_buffer_len::<S>() {
            return Err(Error::BufferTooSmall);
        }
        Ok(())
    }

    fn validate<B: NorFlash, S: NorFlash>(
        self,
        boot: &B,
        staging: &S,
        buffer: &[u8],
    ) -> Result<usize, TwoStorageError<B, S>> {
        self.validate_staging(staging, buffer)
            .map_err(staging_error)?;
        let primary_start =
            usize::try_from(self.primary.offset).map_err(|_| Error::InvalidLayout)?;
        let primary_end = usize::try_from(add_addr(self.primary.offset, self.primary.size)?)
            .map_err(|_| Error::InvalidLayout)?;
        if B::ERASE_SIZE == 0
            || B::WRITE_SIZE == 0
            || self.boot_sector_size != B::ERASE_SIZE
            || !primary_start.is_multiple_of(B::ERASE_SIZE)
            || !self.boot_sector_size.is_multiple_of(B::WRITE_SIZE)
            || primary_end > boot.capacity()
            || B::READ_SIZE != 1
        {
            return Err(Error::InvalidLayout);
        }
        let unit = lcm(B::WRITE_SIZE, S::WRITE_SIZE).ok_or(Error::InvalidLayout)?;
        let chunk = buffer
            .len()
            .checked_div(unit)
            .and_then(|units| units.checked_mul(unit))
            .ok_or(Error::InvalidLayout)?;
        if chunk == 0 {
            return Err(Error::BufferTooSmall);
        }
        Ok(chunk)
    }
}

fn gcd(mut a: usize, mut b: usize) -> usize {
    while let Some(rest) = a.checked_rem(b) {
        a = b;
        b = rest;
    }
    a
}

fn lcm(a: usize, b: usize) -> Option<usize> {
    a.checked_div(gcd(a, b))?.checked_mul(b)
}

fn staging_error<B, S>(error: Error<S>) -> Error<StorageError<B, S>> {
    error.map_flash(StorageError::Staging)
}

fn boot_error<B, S>(error: Error<B>) -> Error<StorageError<B, S>> {
    error.map_flash(StorageError::Boot)
}

/// Mark the staged candidate pending for a [`SwapType::Test`] or [`SwapType::Permanent`] update; caller must authorize before calling.
///
/// Requires byte reads, [`UpdateState::Idle`] or [`UpdateState::Confirmed`], and `marker_buffer.len() >= marker_buffer_len::<S>()`.
pub fn request_upgrade<S: NorFlash>(
    staging: &mut S,
    layout: TwoStorageLayout,
    swap_type: SwapType,
    marker_buffer: &mut [u8],
) -> Result<(), Error<S::Error>> {
    if !matches!(swap_type, SwapType::Test | SwapType::Permanent) {
        return Err(Error::InvalidStatus);
    }
    let state = update_state(staging, layout, marker_buffer)?;
    let primary = layout.primary_trailer::<S>().map_err(map_infallible)?;
    let secondary = layout.secondary_trailer::<S>().map_err(map_infallible)?;
    match state {
        UpdateState::Confirmed => {
            clear_committed(staging, primary, secondary, marker_buffer, false)?
        }
        UpdateState::Idle => {
            erase_trailer(staging, primary, marker_buffer)?;
            erase_trailer(staging, secondary, marker_buffer)?;
        }
        _ => return Err(Error::InvalidStatus),
    }
    mark_swap_type(staging, secondary, swap_type, marker_buffer)?;
    mark_pending(staging, secondary, marker_buffer)
}

/// Read the advisory update state from the staging trailers without validating images.
///
/// Requires `marker_buffer.len() >= marker_buffer_len::<S>()`.
pub fn update_state<S: NorFlash>(
    staging: &mut S,
    layout: TwoStorageLayout,
    marker_buffer: &mut [u8],
) -> Result<UpdateState, Error<S::Error>> {
    layout.validate_staging(staging, marker_buffer)?;
    let classes = read_classes(staging, layout, marker_buffer)?;
    Ok(update_state_from_classes(classes))
}

/// Confirm a running test image on staging trailers (idempotent if already confirmed).
///
/// Requires byte reads, `marker_buffer.len() >= marker_buffer_len::<S>()`, and [`UpdateState::RunningTest`] or [`UpdateState::Confirmed`].
pub fn confirm_image<S: NorFlash>(
    staging: &mut S,
    layout: TwoStorageLayout,
    marker_buffer: &mut [u8],
) -> Result<(), Error<S::Error>> {
    match update_state(staging, layout, marker_buffer)? {
        UpdateState::RunningTest => mark_confirmed(
            staging,
            layout.primary_trailer::<S>().map_err(map_infallible)?,
            marker_buffer,
        ),
        UpdateState::Confirmed => Ok(()),
        _ => Err(Error::InvalidStatus),
    }
}

/// Sequential candidate receiver into staging flash that borrows flash per call.
///
/// Caller must serialize transfers, pass the same staging flash on every call, and leave staging trailers and backup untouched until finish or drop.
#[derive(Debug)]
pub struct CandidateReceiver {
    layout: TwoStorageLayout,
    length: usize,
    written: usize,
    failed: bool,
}

impl CandidateReceiver {
    /// Erase the candidate area for a `length`-byte transfer; caller must authorize before calling.
    ///
    /// Requires [`UpdateState::Idle`] or [`UpdateState::Confirmed`] and `marker_buffer.len() >= marker_buffer_len::<S>()`.
    pub fn begin<S: NorFlash>(
        staging: &mut S,
        layout: TwoStorageLayout,
        length: usize,
        marker_buffer: &mut [u8],
    ) -> Result<Self, Error<S::Error>> {
        if !matches!(
            update_state(staging, layout, marker_buffer)?,
            UpdateState::Idle | UpdateState::Confirmed
        ) {
            return Err(Error::InvalidStatus);
        }
        let (offset, capacity) = layout.candidate_area();
        let padded = length
            .checked_next_multiple_of(S::WRITE_SIZE)
            .ok_or(Error::InvalidImage)?;
        if length < IMAGE_HEADER_SIZE + 8 + TLV_INFO_SIZE + TLV_ENTRY_SIZE || padded > capacity {
            return Err(Error::InvalidImage);
        }
        staging
            .erase(offset, add_addr(offset, capacity)?)
            .map_err(Error::Flash)?;
        Ok(Self {
            layout,
            length,
            written: 0,
            failed: false,
        })
    }

    /// Append bytes in order; non-final chunks must be `WRITE_SIZE`-aligned and any error latches the receiver.
    ///
    /// A partial final chunk is padded with `0xFF` in `scratch` (at least `WRITE_SIZE` bytes).
    pub fn write<S: NorFlash>(
        &mut self,
        staging: &mut S,
        bytes: &[u8],
        scratch: &mut [u8],
    ) -> Result<(), Error<S::Error>> {
        if self.failed {
            return Err(Error::InvalidStatus);
        }
        self.failed = true;
        if S::WRITE_SIZE == 0 {
            return Err(Error::InvalidLayout);
        }
        let end = self
            .written
            .checked_add(bytes.len())
            .ok_or(Error::InvalidImage)?;
        if bytes.is_empty()
            || end > self.length
            || (end != self.length && !bytes.len().is_multiple_of(S::WRITE_SIZE))
        {
            return Err(Error::InvalidImage);
        }
        let offset = add_addr(self.layout.candidate_area().0, self.written)?;
        write_chunk(staging, offset, bytes, scratch)?;
        self.written = end;
        self.failed = false;
        Ok(())
    }

    /// Authenticate a staged payload image (`image_size >= 8`), check `probe` with `accept`, and request a test update.
    ///
    /// Rejects [`crate::bootloader::IntegrityOnly`]; `accept` sees `image.offset == layout.primary.offset`, and `scratch` needs `max(IMAGE_HEADER_SIZE, H::HASH_SIZE, 2 + V::MAX_SIGNATURE_SIZE, probe.len, marker_buffer_len::<S>())`.
    pub fn finish_authenticated_payload<S: NorFlash, H: SignatureHasher, V: ImageVerifier>(
        self,
        staging: &mut S,
        scratch: &mut [u8],
        hasher: &mut H,
        verifier: &mut V,
        probe: PayloadProbe,
        accept: impl Fn(&ImageInfo, &[u8]) -> bool,
    ) -> Result<(), Error<S::Error>> {
        if S::READ_SIZE != 1 {
            return Err(Error::InvalidLayout);
        }
        if V::SCHEME.is_none() {
            return Err(Error::InvalidSignature);
        }
        if self.failed || self.written != self.length {
            return Err(Error::InvalidStatus);
        }
        let (offset, _) = self.layout.candidate_area();
        let image = validate_authenticated_image_in_area(
            staging,
            offset,
            self.length,
            scratch,
            hasher,
            verifier,
        )?;
        read_payload_probe(staging, &image, probe, scratch)?;
        let bytes = scratch.get(..probe.len).ok_or(Error::BufferTooSmall)?;
        let image = ImageInfo {
            offset: self.layout.primary.offset,
            ..image
        };
        if !accept(&image, bytes) {
            return Err(Error::PolicyRejected);
        }
        request_upgrade(staging, self.layout, SwapType::Test, scratch)
    }
}

/// Execute pending updates or reverts across boot and staging flash with signature verification.
///
/// Requires byte reads, flash immutability through handoff, and board RAM/executable bounds checks in `validate`; rejects [`crate::bootloader::IntegrityOnly`] and needs `buffer` holding `max(IMAGE_HEADER_SIZE, H::HASH_SIZE, 2 + V::MAX_SIGNATURE_SIZE, marker_buffer_len::<S>(), lcm(B::WRITE_SIZE, S::WRITE_SIZE))`.
pub fn prepare_authenticated_boot<B, S, H, V>(
    boot: &mut B,
    staging: &mut S,
    layout: TwoStorageLayout,
    buffer: &mut [u8],
    hasher: &mut H,
    verifier: &mut V,
    validate: impl Fn(&ImageInfo, &BootTarget) -> bool,
) -> Result<PreparedBoot, TwoStorageError<B, S>>
where
    B: NorFlash,
    S: NorFlash,
    H: SignatureHasher,
    V: ImageVerifier,
{
    if V::SCHEME.is_none() {
        return Err(Error::InvalidSignature);
    }
    let (action, image, target, swap_outcome) = prepare_with_entry(
        boot,
        staging,
        layout,
        buffer,
        hasher,
        verifier,
        &VectorEntry(validate),
    )?;
    Ok(PreparedBoot::new(
        action,
        BootSlot::Primary,
        image,
        target,
        swap_outcome,
    ))
}

/// Execute pending updates or reverts for an authenticated non-vector payload image (`image_size >= 8`).
///
/// Requires byte reads and flash immutability through use; rejects [`crate::bootloader::IntegrityOnly`] and needs `buffer` holding `max(IMAGE_HEADER_SIZE, H::HASH_SIZE, 2 + V::MAX_SIGNATURE_SIZE, probe.len, marker_buffer_len::<S>(), lcm(B::WRITE_SIZE, S::WRITE_SIZE))`.
#[allow(clippy::too_many_arguments)]
pub fn prepare_authenticated_payload_boot<B, S, H, V>(
    boot: &mut B,
    staging: &mut S,
    layout: TwoStorageLayout,
    buffer: &mut [u8],
    hasher: &mut H,
    verifier: &mut V,
    probe: PayloadProbe,
    accept: impl Fn(&ImageInfo, &[u8]) -> bool,
) -> Result<PreparedPayloadBoot, TwoStorageError<B, S>>
where
    B: NorFlash,
    S: NorFlash,
    H: SignatureHasher,
    V: ImageVerifier,
{
    if V::SCHEME.is_none() {
        return Err(Error::InvalidSignature);
    }
    let (action, image, (), swap_outcome) = prepare_with_entry(
        boot,
        staging,
        layout,
        buffer,
        hasher,
        verifier,
        &PayloadEntry { probe, accept },
    )?;
    Ok(PreparedPayloadBoot::new(action, image, swap_outcome))
}

/// Authenticate the primary payload image (`image_size >= 8`) in place without touching trailers.
///
/// Requires byte reads and flash immutability until use; rejects [`crate::bootloader::IntegrityOnly`] and needs `scratch` holding `max(IMAGE_HEADER_SIZE, H::HASH_SIZE, 2 + V::MAX_SIGNATURE_SIZE, probe.len)`.
pub fn authenticate_primary_payload<B, H, V>(
    boot: &mut B,
    layout: TwoStorageLayout,
    scratch: &mut [u8],
    hasher: &mut H,
    verifier: &mut V,
    probe: PayloadProbe,
    accept: impl Fn(&ImageInfo, &[u8]) -> bool,
) -> Result<ImageInfo, Error<B::Error>>
where
    B: ReadNorFlash,
    H: SignatureHasher,
    V: ImageVerifier,
{
    if V::SCHEME.is_none() {
        return Err(Error::InvalidSignature);
    }
    if B::READ_SIZE != 1 {
        return Err(Error::InvalidLayout);
    }
    let image = validate_primary(boot, layout, scratch, hasher, verifier)?;
    let ((), accepted) =
        PayloadEntry { probe, accept }.check(boot, &image, layout.primary.offset, scratch)?;
    if !accepted {
        return Err(Error::PolicyRejected);
    }
    Ok(image)
}

trait Entry {
    type Target;
    fn check<F: ReadNorFlash>(
        &self,
        flash: &mut F,
        image: &ImageInfo,
        primary: u32,
        scratch: &mut [u8],
    ) -> Result<(Self::Target, bool), Error<F::Error>>;
}

struct VectorEntry<P>(P);

impl<P: Fn(&ImageInfo, &BootTarget) -> bool> Entry for VectorEntry<P> {
    type Target = BootTarget;
    fn check<F: ReadNorFlash>(
        &self,
        flash: &mut F,
        image: &ImageInfo,
        primary: u32,
        scratch: &mut [u8],
    ) -> Result<(BootTarget, bool), Error<F::Error>> {
        let staged = read_boot_target(flash, image, scratch)?;
        if staged.initial_stack_pointer == 0
            || staged.initial_stack_pointer & 7 != 0
            || staged.reset_vector & 1 == 0
        {
            return Err(Error::InvalidImage);
        }
        let vector_offset = staged
            .vector_table
            .checked_sub(staged.image_base)
            .ok_or(Error::InvalidImage)?;
        let vector_offset = usize::try_from(vector_offset).map_err(|_| Error::InvalidImage)?;
        let target = BootTarget {
            image_base: primary,
            vector_table: add_addr(primary, vector_offset)?,
            ..staged
        };
        let image = ImageInfo {
            offset: primary,
            ..*image
        };
        let accepted = (self.0)(&image, &target);
        Ok((target, accepted))
    }
}

struct PayloadEntry<P> {
    probe: PayloadProbe,
    accept: P,
}

impl<P: Fn(&ImageInfo, &[u8]) -> bool> Entry for PayloadEntry<P> {
    type Target = ();
    fn check<F: ReadNorFlash>(
        &self,
        flash: &mut F,
        image: &ImageInfo,
        primary: u32,
        scratch: &mut [u8],
    ) -> Result<((), bool), Error<F::Error>> {
        read_payload_probe(flash, image, self.probe, scratch)?;
        let bytes = scratch.get(..self.probe.len).ok_or(Error::BufferTooSmall)?;
        let image = ImageInfo {
            offset: primary,
            ..*image
        };
        Ok(((), (self.accept)(&image, bytes)))
    }
}

type Prepared<T> = (BootAction, ImageInfo, T, Option<SwapOutcome>);

fn prepare_with_entry<B, S, H, V, E>(
    boot: &mut B,
    staging: &mut S,
    layout: TwoStorageLayout,
    buffer: &mut [u8],
    hasher: &mut H,
    verifier: &mut V,
    entry: &E,
) -> Result<Prepared<E::Target>, TwoStorageError<B, S>>
where
    B: NorFlash,
    S: NorFlash,
    H: ImageHasher,
    V: ImageVerifier,
    E: Entry,
{
    let chunk = layout.validate(boot, staging, buffer)?;
    let classes = read_classes(staging, layout, buffer).map_err(staging_error)?;
    let primary_markers = classes.primary_trailer.markers();
    let secondary_markers = classes.secondary_trailer.markers();
    let forward_in_progress = forward_swap_in_progress(classes.primary_status, secondary_markers);
    let reverse_in_progress = classes.reverse_swap_in_progress();

    let resuming_cleanup = classes.cleanup_pending();
    let clear_commit = resuming_cleanup
        || (primary_markers.is_some_and(|m| m.pending && m.confirmed)
            && classes.secondary_trailer == TrailerClass::Erased
            && classes.secondary_status == StatusClass::Empty);

    let action = if clear_commit {
        BootAction::BootPrimary
    } else if classes.cleanup_allowed() {
        checked_primary(boot, layout, buffer, hasher, verifier, entry).map_err(boot_error)?;
        if classes.secondary_needs_erase() {
            erase_trailer(
                staging,
                layout.secondary_trailer::<S>().map_err(map_infallible)?,
                buffer,
            )
            .map_err(staging_error)?;
        }
        if classes.primary_needs_erase() && !primary_markers.is_some_and(|m| m.pending) {
            erase_trailer(
                staging,
                layout.primary_trailer::<S>().map_err(map_infallible)?,
                buffer,
            )
            .map_err(staging_error)?;
        }
        if primary_markers.is_some_and(|m| m.pending && !m.confirmed) {
            BootAction::Revert
        } else {
            BootAction::BootPrimary
        }
    } else if forward_in_progress {
        BootAction::ResumeSwap
    } else {
        decide_boot_action(BootDecisionInput {
            primary: primary_markers.ok_or(Error::InvalidStatus)?,
            secondary: secondary_markers.ok_or(Error::InvalidStatus)?,
        })
        .map_err(map_infallible)?
    };

    // Candidate is never overwritten, so an unstarted resume checks it like a fresh request.
    let not_started =
        action == BootAction::ResumeSwap && classes.primary_status == StatusClass::Empty;
    if not_started || matches!(action, BootAction::SwapTest | BootAction::SwapPermanent) {
        let (offset, size) = layout.candidate_area();
        if !staged_image_accepted(
            staging,
            offset,
            size,
            layout.primary.offset,
            buffer,
            hasher,
            verifier,
            entry,
        )
        .map_err(staging_error)?
        {
            let (image, target) = checked_primary(boot, layout, buffer, hasher, verifier, entry)
                .map_err(boot_error)?;
            if not_started {
                erase_trailer(
                    staging,
                    layout.primary_trailer::<S>().map_err(map_infallible)?,
                    buffer,
                )
                .map_err(staging_error)?;
            }
            erase_trailer(
                staging,
                layout.secondary_trailer::<S>().map_err(map_infallible)?,
                buffer,
            )
            .map_err(staging_error)?;
            return Ok((BootAction::BootPrimary, image, target, None));
        }
        // A torn erase may read blank despite spent ECC; refresh primary
        // trailer after authentication while preserving surviving swap-type.
        if has_forward_request(secondary_markers) {
            erase_trailer(
                staging,
                layout.primary_trailer::<S>().map_err(map_infallible)?,
                buffer,
            )
            .map_err(staging_error)?;
        }
    }

    if action == BootAction::Revert && !reverse_in_progress {
        let (offset, size) = layout.backup_area().map_err(map_infallible)?;
        if !staged_image_accepted(
            staging,
            offset,
            size,
            layout.primary.offset,
            buffer,
            hasher,
            verifier,
            entry,
        )
        .map_err(staging_error)?
        {
            let (image, target) = checked_primary(boot, layout, buffer, hasher, verifier, entry)
                .map_err(boot_error)?;
            return Ok((BootAction::RevertRefused, image, target, None));
        }
    }

    let outcome = match action {
        BootAction::BootPrimary | BootAction::RevertRefused => None,
        BootAction::SwapTest => Some(update_and_finalize(
            boot,
            staging,
            layout,
            SwapType::Test,
            chunk,
            buffer,
        )?),
        BootAction::SwapPermanent => Some(update_and_finalize(
            boot,
            staging,
            layout,
            SwapType::Permanent,
            chunk,
            buffer,
        )?),
        BootAction::Revert => Some(revert_and_finalize(
            boot,
            staging,
            layout,
            reverse_in_progress,
            chunk,
            buffer,
        )?),
        BootAction::ResumeSwap => {
            let swap_type = resume_swap_type(
                primary_markers,
                secondary_markers.ok_or(Error::InvalidStatus)?,
            )?;
            Some(update_and_finalize(
                boot, staging, layout, swap_type, chunk, buffer,
            )?)
        }
    };
    let (image, target) =
        checked_primary(boot, layout, buffer, hasher, verifier, entry).map_err(boot_error)?;
    if clear_commit {
        clear_committed(
            staging,
            layout.primary_trailer::<S>().map_err(map_infallible)?,
            layout.secondary_trailer::<S>().map_err(map_infallible)?,
            buffer,
            resuming_cleanup,
        )
        .map_err(staging_error)?;
    }
    Ok((action, image, target, outcome))
}

fn read_classes<S: NorFlash>(
    staging: &mut S,
    layout: TwoStorageLayout,
    scratch: &mut [u8],
) -> Result<BootClasses, Error<S::Error>> {
    let sectors = layout.sector_count()?;
    let primary = layout.primary_trailer::<S>().map_err(map_infallible)?;
    let secondary = layout.secondary_trailer::<S>().map_err(map_infallible)?;
    Ok(BootClasses {
        primary_trailer: read_trailer_class(staging, primary, scratch)?,
        secondary_trailer: read_trailer_class(staging, secondary, scratch)?,
        primary_status: read_status_class_at(
            staging,
            primary.base::<S>()?,
            sectors,
            scratch,
            false,
        )?,
        secondary_status: read_status_class_at(
            staging,
            secondary.base::<S>()?,
            sectors,
            scratch,
            false,
        )?,
    })
}

fn validate_primary<B: ReadNorFlash, H: ImageHasher, V: ImageVerifier>(
    boot: &mut B,
    layout: TwoStorageLayout,
    scratch: &mut [u8],
    hasher: &mut H,
    verifier: &mut V,
) -> Result<ImageInfo, Error<B::Error>> {
    validate_authenticated_image_in_area(
        boot,
        layout.primary.offset,
        layout.primary.size,
        scratch,
        hasher,
        verifier,
    )
}

fn checked_primary<B: NorFlash, H: ImageHasher, V: ImageVerifier, E: Entry>(
    boot: &mut B,
    layout: TwoStorageLayout,
    scratch: &mut [u8],
    hasher: &mut H,
    verifier: &mut V,
    entry: &E,
) -> Result<(ImageInfo, E::Target), Error<B::Error>> {
    let image = validate_primary(boot, layout, scratch, hasher, verifier)?;
    let (target, accepted) = entry.check(boot, &image, layout.primary.offset, scratch)?;
    if !accepted {
        return Err(Error::PolicyRejected);
    }
    Ok((image, target))
}

#[allow(clippy::too_many_arguments)]
fn staged_image_accepted<S: ReadNorFlash, H: ImageHasher, V: ImageVerifier, E: Entry>(
    staging: &mut S,
    offset: u32,
    size: usize,
    primary: u32,
    scratch: &mut [u8],
    hasher: &mut H,
    verifier: &mut V,
    entry: &E,
) -> Result<bool, Error<S::Error>> {
    let checked =
        validate_authenticated_image_in_area(staging, offset, size, scratch, hasher, verifier)
            .and_then(|image| Ok(entry.check(staging, &image, primary, scratch)?.1));
    match checked {
        Ok(accepted) => Ok(accepted),
        Err(Error::InvalidImage | Error::InvalidHash | Error::InvalidSignature) => Ok(false),
        Err(error) => Err(error),
    }
}

fn update_and_finalize<B: NorFlash, S: NorFlash>(
    boot: &mut B,
    staging: &mut S,
    layout: TwoStorageLayout,
    swap_type: SwapType,
    chunk: usize,
    buffer: &mut [u8],
) -> Result<SwapOutcome, TwoStorageError<B, S>> {
    let sectors = layout.sector_count()?;
    let primary = layout.primary_trailer::<S>().map_err(map_infallible)?;
    let base = primary.base::<S>().map_err(staging_error)?;
    let (candidate, _) = layout.candidate_area();
    let (backup, _) = layout.backup_area().map_err(map_infallible)?;
    for sector in 0..sectors {
        let status =
            read_sector_status_at(staging, base, sectors, sector, buffer).map_err(staging_error)?;
        if status == SectorStatus::Pending {
            copy_region(
                boot,
                StorageError::Boot,
                layout.sector(layout.primary.offset, sector)?,
                staging,
                StorageError::Staging,
                layout.sector(backup, sector)?,
                layout.boot_sector_size,
                chunk,
                buffer,
            )?;
            mark(staging, base, sector, StatusStep::OldSaved, buffer)?;
        }
        if status != SectorStatus::Complete {
            copy_region(
                staging,
                StorageError::Staging,
                layout.sector(candidate, sector)?,
                boot,
                StorageError::Boot,
                layout.sector(layout.primary.offset, sector)?,
                layout.boot_sector_size,
                chunk,
                buffer,
            )?;
            mark(staging, base, sector, StatusStep::NewInstalled, buffer)?;
        }
    }
    mark_copy_done(staging, primary, buffer).map_err(staging_error)?;
    mark_pending(staging, primary, buffer).map_err(staging_error)?;
    if swap_type == SwapType::Permanent {
        mark_confirmed(staging, primary, buffer).map_err(staging_error)?;
    }
    erase_trailer(
        staging,
        layout.secondary_trailer::<S>().map_err(map_infallible)?,
        buffer,
    )
    .map_err(staging_error)?;
    Ok(SwapOutcome {
        sectors_completed: sectors,
    })
}

fn revert_and_finalize<B: NorFlash, S: NorFlash>(
    boot: &mut B,
    staging: &mut S,
    layout: TwoStorageLayout,
    already_in_progress: bool,
    chunk: usize,
    buffer: &mut [u8],
) -> Result<SwapOutcome, TwoStorageError<B, S>> {
    let sectors = layout.sector_count()?;
    let secondary = layout.secondary_trailer::<S>().map_err(map_infallible)?;
    if !already_in_progress {
        erase_trailer(staging, secondary, buffer).map_err(staging_error)?;
    }
    let base = secondary.base::<S>().map_err(staging_error)?;
    let (backup, _) = layout.backup_area().map_err(map_infallible)?;
    for sector in 0..sectors {
        let status =
            read_sector_status_at(staging, base, sectors, sector, buffer).map_err(staging_error)?;
        // Mark before copying so an interruption during sector 0 still reads as in progress.
        if status == SectorStatus::Pending {
            mark(staging, base, sector, StatusStep::OldSaved, buffer)?;
        }
        if status != SectorStatus::Complete {
            copy_region(
                staging,
                StorageError::Staging,
                layout.sector(backup, sector)?,
                boot,
                StorageError::Boot,
                layout.sector(layout.primary.offset, sector)?,
                layout.boot_sector_size,
                chunk,
                buffer,
            )?;
            mark(staging, base, sector, StatusStep::NewInstalled, buffer)?;
        }
    }
    erase_trailer(
        staging,
        layout.primary_trailer::<S>().map_err(map_infallible)?,
        buffer,
    )
    .map_err(staging_error)?;
    erase_trailer(staging, secondary, buffer).map_err(staging_error)?;
    Ok(SwapOutcome {
        sectors_completed: sectors,
    })
}

fn mark<B, S: NorFlash>(
    staging: &mut S,
    base: u32,
    sector: usize,
    step: StatusStep,
    buffer: &mut [u8],
) -> Result<(), Error<StorageError<B, S::Error>>> {
    let offset = status_word::<S>(base, sector, step).map_err(staging_error)?;
    mark_status_at(staging, offset, step, buffer).map_err(staging_error)
}

#[allow(clippy::too_many_arguments)]
fn copy_region<FS: NorFlash, FD: NorFlash, E>(
    source: &mut FS,
    source_error: impl Fn(FS::Error) -> E,
    from: u32,
    dest: &mut FD,
    dest_error: impl Fn(FD::Error) -> E,
    to: u32,
    len: usize,
    chunk: usize,
    buffer: &mut [u8],
) -> Result<(), Error<E>> {
    dest.erase(to, add_addr(to, len)?)
        .map_err(|error| Error::Flash(dest_error(error)))?;
    let mut copied = 0;
    while let Some(remaining) = len.checked_sub(copied).filter(|remaining| *remaining > 0) {
        let bytes = prefix_mut(buffer, remaining.min(chunk))?;
        source
            .read(add_addr(from, copied)?, bytes)
            .map_err(|error| Error::Flash(source_error(error)))?;
        dest.write(add_addr(to, copied)?, bytes)
            .map_err(|error| Error::Flash(dest_error(error)))?;
        copied = copied
            .checked_add(bytes.len())
            .ok_or(Error::InvalidLayout)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{FlashError, MemFlash, SECTOR, WRITE};

    struct DummyFlash<const R: usize, const W: usize, const E: usize, const C: usize>;

    impl<const R: usize, const W: usize, const E: usize, const C: usize> ErrorType
        for DummyFlash<R, W, E, C>
    {
        type Error = FlashError;
    }

    impl<const R: usize, const W: usize, const E: usize, const C: usize> ReadNorFlash
        for DummyFlash<R, W, E, C>
    {
        const READ_SIZE: usize = R;
        fn read(&mut self, _: u32, _: &mut [u8]) -> Result<(), Self::Error> {
            Ok(())
        }
        fn capacity(&self) -> usize {
            C
        }
    }

    impl<const R: usize, const W: usize, const E: usize, const C: usize> NorFlash
        for DummyFlash<R, W, E, C>
    {
        const WRITE_SIZE: usize = W;
        const ERASE_SIZE: usize = E;
        fn erase(&mut self, _: u32, _: u32) -> Result<(), Self::Error> {
            Ok(())
        }
        fn write(&mut self, _: u32, _: &[u8]) -> Result<(), Self::Error> {
            Ok(())
        }
    }

    #[test]
    fn validates_geometry_and_lcm_chunking() {
        assert_eq!(lcm(4, 8), Some(8));
        assert_eq!(lcm(6, 4), Some(12));
        assert_eq!(lcm(usize::MAX, usize::MAX - 1), None);

        let layout = TwoStorageLayout::new(
            Slot::new(0, SECTOR * 2),
            SECTOR,
            Slot::new(0, SECTOR * 10),
            SECTOR * 3,
        );
        let boot = MemFlash::<64>::new();
        let staging = MemFlash::<256>::new();
        assert_eq!(layout.candidate_area(), (0, SECTOR * 2));
        assert_eq!(layout.backup_area(), Ok(((SECTOR * 2) as u32, SECTOR * 2)));
        assert_eq!(layout.validate(&boot, &staging, &[0; 16]), Ok(16));
        assert_eq!(
            layout.validate(&boot, &staging, &[0; 15]),
            Err(Error::BufferTooSmall)
        );

        let bad_boot_sector = TwoStorageLayout::new(
            Slot::new(0, SECTOR * 2),
            SECTOR * 2,
            Slot::new(0, SECTOR * 10),
            SECTOR * 3,
        );
        assert_eq!(
            bad_boot_sector.validate(&boot, &staging, &[0; 16]),
            Err(Error::InvalidLayout)
        );

        let unaligned_primary = TwoStorageLayout::new(
            Slot::new(WRITE as u32, SECTOR * 2),
            SECTOR,
            Slot::new(0, SECTOR * 10),
            SECTOR * 3,
        );
        assert_eq!(
            unaligned_primary.validate(&boot, &staging, &[0; 16]),
            Err(Error::InvalidLayout)
        );

        let tiny_staging = TwoStorageLayout::new(
            Slot::new(0, SECTOR * 2),
            SECTOR,
            Slot::new(0, SECTOR * 4),
            SECTOR * 3,
        );
        assert_eq!(
            tiny_staging.validate(&boot, &staging, &[0; 16]),
            Err(Error::InvalidLayout)
        );

        let zero_sectors = TwoStorageLayout::new(
            Slot::new(0, 0),
            SECTOR,
            Slot::new(0, SECTOR * 10),
            SECTOR * 3,
        );
        assert_eq!(
            zero_sectors.validate(&boot, &staging, &[0; 16]),
            Err(Error::InvalidLayout)
        );

        let unaligned_staging = TwoStorageLayout::new(
            Slot::new(0, SECTOR * 2),
            SECTOR,
            Slot::new(WRITE as u32, SECTOR * 10),
            SECTOR * 3,
        );
        assert_eq!(
            unaligned_staging.validate(&boot, &staging, &[0; 16]),
            Err(Error::InvalidLayout)
        );

        let tiny_trailer = TwoStorageLayout::new(
            Slot::new(0, SECTOR * 2),
            SECTOR,
            Slot::new(0, SECTOR * 10),
            SECTOR,
        );
        assert_eq!(
            tiny_trailer.validate(&boot, &staging, &[0; 16]),
            Err(Error::InvalidLayout)
        );

        let oversized_primary = TwoStorageLayout::new(
            Slot::new(0, SECTOR * 6),
            SECTOR,
            Slot::new(0, SECTOR * 18),
            SECTOR * 3,
        );
        assert_eq!(
            oversized_primary.validate(&boot, &DummyFlash::<1, WRITE, SECTOR, 512>, &[0; 16]),
            Err(Error::InvalidLayout)
        );

        let oversized_staging = TwoStorageLayout::new(
            Slot::new(0, SECTOR * 2),
            SECTOR,
            Slot::new(0, SECTOR * 20),
            SECTOR * 3,
        );
        assert_eq!(
            oversized_staging.validate(&boot, &staging, &[0; 16]),
            Err(Error::InvalidLayout)
        );

        // Staging erase size not a multiple of staging write size must fail validation.
        let bad_erase_write = TwoStorageLayout::new(Slot::new(0, 48), 24, Slot::new(12, 240), 72);
        assert_eq!(
            bad_erase_write.validate(
                &DummyFlash::<1, 8, 24, 64>,
                &DummyFlash::<1, 8, 12, 512>,
                &[0; 32],
            ),
            Err(Error::InvalidLayout)
        );

        // Buffer satisfies staging marker_buffer_len (16) but not lcm(B::WRITE_SIZE=24, S::WRITE_SIZE=16) = 48.
        let lcm_layout = TwoStorageLayout::new(Slot::new(0, 96), 48, Slot::new(0, 512), 144);
        assert_eq!(
            lcm_layout.validate(
                &DummyFlash::<1, 24, 48, 128>,
                &DummyFlash::<1, 16, 16, 512>,
                &[0; 32],
            ),
            Err(Error::BufferTooSmall)
        );
        assert_eq!(
            lcm_layout.validate(
                &DummyFlash::<1, 24, 48, 128>,
                &DummyFlash::<1, 16, 16, 512>,
                &[0; 48],
            ),
            Ok(48)
        );

        assert_eq!(
            layout.validate(&DummyFlash::<2, WRITE, SECTOR, 128>, &staging, &[0; 16],),
            Err(Error::InvalidLayout)
        );
        assert_eq!(
            layout.validate(&boot, &DummyFlash::<2, WRITE, SECTOR, 512>, &[0; 16],),
            Err(Error::InvalidLayout)
        );
        assert_eq!(
            layout.validate(&DummyFlash::<1, 0, SECTOR, 128>, &staging, &[0; 16],),
            Err(Error::InvalidLayout)
        );
        assert_eq!(
            layout.validate(&boot, &DummyFlash::<1, 0, SECTOR, 512>, &[0; 16],),
            Err(Error::InvalidLayout)
        );
        assert_eq!(
            layout.validate(&DummyFlash::<1, WRITE, 0, 128>, &staging, &[0; 16],),
            Err(Error::InvalidLayout)
        );
        assert_eq!(
            layout.validate(&boot, &DummyFlash::<1, WRITE, 0, 512>, &[0; 16],),
            Err(Error::InvalidLayout)
        );

        let mut rx = CandidateReceiver {
            layout,
            length: 64,
            written: 0,
            failed: false,
        };
        assert_eq!(
            rx.write(&mut DummyFlash::<1, 0, SECTOR, 512>, &[0; 4], &mut [0; 16]),
            Err(Error::InvalidLayout)
        );
    }
}
