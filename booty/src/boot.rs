use embedded_storage::nor_flash::{NorFlash, ReadNorFlash};

use crate::Error;
use crate::authentication::{ImageVerifier, IntegrityOnly};
use crate::error::map_infallible;
use crate::image::{
    BootTarget, ImageHasher, ImageInfo, SignatureHasher, read_boot_target, read_payload_probe,
    validate_authenticated_image_in_area,
};
use crate::swap::{
    OffsetSwapLayout, StatusClass, SwapOutcome, read_secondary_status_class, read_status_class,
    reverse_offset_swap, swap_using_offset,
};
use crate::trailer::{
    SwapType, TrailerClass, TrailerLayout, TrailerMarkers, erase_trailer,
    erase_trailer_unless_blank, mark_confirmed, mark_copy_done, mark_pending, mark_swap_type,
    read_trailer_class, read_trailer_markers,
};

/// Action selected from the primary and secondary slot trailers.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum BootAction {
    /// No swap work is required; boot the primary image.
    BootPrimary,
    /// Swap in the secondary image as a test image requiring later confirmation.
    SwapTest,
    /// Swap in the secondary image permanently.
    SwapPermanent,
    /// Revert an unconfirmed test image back to the previous image.
    Revert,
    /// Continue a swap that had already written status markers before reset.
    ResumeSwap,
    /// Revert source was refused, so the unconfirmed primary boots unchanged.
    RevertRefused,
}

/// Slot selected for booting after preparation.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum BootSlot {
    /// Boot the primary slot.
    Primary,
}

/// Validated dual-slot boot result and handoff target.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct PreparedBoot {
    action: BootAction,
    boot_slot: BootSlot,
    image: ImageInfo,
    target: BootTarget,
    swap_outcome: Option<SwapOutcome>,
}

impl PreparedBoot {
    pub(crate) const fn new(
        action: BootAction,
        boot_slot: BootSlot,
        image: ImageInfo,
        target: BootTarget,
        swap_outcome: Option<SwapOutcome>,
    ) -> Self {
        Self {
            action,
            boot_slot,
            image,
            target,
            swap_outcome,
        }
    }

    /// Action performed during boot preparation.
    pub const fn action(&self) -> BootAction {
        self.action
    }

    /// Slot selected for booting.
    pub const fn boot_slot(&self) -> BootSlot {
        self.boot_slot
    }

    /// Validated primary image metadata.
    pub const fn image(&self) -> &ImageInfo {
        &self.image
    }

    /// Validated handoff vectors.
    pub const fn target(&self) -> &BootTarget {
        &self.target
    }

    /// Swap outcome when `action` moved sectors.
    pub const fn swap_outcome(&self) -> Option<SwapOutcome> {
        self.swap_outcome
    }
}

/// Payload bytes read and passed to caller acceptance checks for non-vector images.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct PayloadProbe {
    /// Offset from the start of the payload immediately after the image header.
    pub offset: u32,
    /// Number of bytes to read; may be zero.
    pub len: usize,
}

/// Validated dual-slot boot result for a non-vector payload image.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct PreparedPayloadBoot {
    action: BootAction,
    image: ImageInfo,
    swap_outcome: Option<SwapOutcome>,
}

impl PreparedPayloadBoot {
    pub(crate) const fn new(
        action: BootAction,
        image: ImageInfo,
        swap_outcome: Option<SwapOutcome>,
    ) -> Self {
        Self {
            action,
            image,
            swap_outcome,
        }
    }

    /// Action performed during boot preparation.
    pub const fn action(&self) -> BootAction {
        self.action
    }

    /// Validated primary image metadata.
    pub const fn image(&self) -> &ImageInfo {
        &self.image
    }

    /// Swap outcome when `action` moved sectors.
    pub const fn swap_outcome(&self) -> Option<SwapOutcome> {
        self.swap_outcome
    }
}

/// Validated image and handoff target from a read-only single-image boot.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct PreparedSingleImage {
    image: ImageInfo,
    target: BootTarget,
}

impl PreparedSingleImage {
    /// Checked image metadata.
    pub const fn image(&self) -> &ImageInfo {
        &self.image
    }

    /// Checked handoff vectors.
    pub const fn target(&self) -> &BootTarget {
        &self.target
    }
}

/// Check integrity only on byte-addressable flash; accepts unsigned images.
///
/// Keep flash immutable through handoff; `validate` must enforce board RAM/executable bounds, and `scratch` needs `max(IMAGE_HEADER_SIZE, H::HASH_SIZE)`.
pub fn prepare_single_image_boot<F: ReadNorFlash, H: ImageHasher>(
    flash: &mut F,
    image_offset: u32,
    image_size: usize,
    scratch: &mut [u8],
    hasher: &mut H,
    validate: impl Fn(&ImageInfo, &BootTarget) -> bool,
) -> Result<PreparedSingleImage, Error<F::Error>> {
    prepare(
        flash,
        image_offset,
        image_size,
        scratch,
        hasher,
        &mut IntegrityOnly,
        validate,
    )
}

/// Authenticate one image on byte-addressable flash with a configured signature verifier.
///
/// Keep flash immutable through handoff; `validate` enforces board RAM/executable bounds, `IntegrityOnly` is rejected, and `scratch` needs `max(IMAGE_HEADER_SIZE, H::HASH_SIZE, 2 + V::MAX_SIGNATURE_SIZE)`.
pub fn prepare_authenticated_single_image_boot<
    F: ReadNorFlash,
    H: SignatureHasher,
    V: ImageVerifier,
>(
    flash: &mut F,
    image_offset: u32,
    image_size: usize,
    scratch: &mut [u8],
    hasher: &mut H,
    verifier: &mut V,
    validate: impl Fn(&ImageInfo, &BootTarget) -> bool,
) -> Result<PreparedSingleImage, Error<F::Error>> {
    if V::SCHEME.is_none() {
        return Err(Error::InvalidSignature);
    }
    prepare(
        flash,
        image_offset,
        image_size,
        scratch,
        hasher,
        verifier,
        validate,
    )
}

fn prepare<F: ReadNorFlash, H: ImageHasher, V: ImageVerifier>(
    flash: &mut F,
    image_offset: u32,
    image_size: usize,
    scratch: &mut [u8],
    hasher: &mut H,
    verifier: &mut V,
    validate: impl Fn(&ImageInfo, &BootTarget) -> bool,
) -> Result<PreparedSingleImage, Error<F::Error>> {
    SingleImage {
        flash,
        offset: image_offset,
        commit: &[],
    }
    .check(image_size, scratch, hasher, verifier, validate)
}

// Overlays a withheld first write unit onto flash reads so SlotWriter shares
// the exact same validation path as reset-time boot.
pub(crate) struct SingleImage<'a, F> {
    pub(crate) flash: &'a mut F,
    pub(crate) offset: u32,
    pub(crate) commit: &'a [u8],
}

impl<F: ReadNorFlash> embedded_storage::nor_flash::ErrorType for SingleImage<'_, F> {
    type Error = F::Error;
}

impl<F: ReadNorFlash> ReadNorFlash for SingleImage<'_, F> {
    const READ_SIZE: usize = F::READ_SIZE;

    fn capacity(&self) -> usize {
        self.flash.capacity()
    }

    fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
        self.flash.read(offset, bytes)?;
        let read_start = u64::from(offset);
        let read_end = read_start.saturating_add(bytes.len() as u64);
        let commit_start = u64::from(self.offset);
        let commit_end = commit_start.saturating_add(self.commit.len() as u64);
        let overlap_start = read_start.max(commit_start);
        let overlap_end = read_end.min(commit_end);
        if overlap_start < overlap_end {
            let dst_off = (overlap_start - read_start) as usize;
            let src_off = (overlap_start - commit_start) as usize;
            let len = (overlap_end - overlap_start) as usize;
            if let (Some(dst), Some(src)) = (
                bytes.get_mut(dst_off..dst_off + len),
                self.commit.get(src_off..src_off + len),
            ) {
                dst.copy_from_slice(src);
            }
        }
        Ok(())
    }
}

impl<F: ReadNorFlash> SingleImage<'_, F> {
    pub(crate) fn check<H: ImageHasher, V: ImageVerifier>(
        mut self,
        image_size: usize,
        scratch: &mut [u8],
        hasher: &mut H,
        verifier: &mut V,
        validate: impl Fn(&ImageInfo, &BootTarget) -> bool,
    ) -> Result<PreparedSingleImage, Error<F::Error>> {
        let image_offset = self.offset;
        if F::READ_SIZE != 1 {
            return Err(Error::InvalidLayout);
        }
        let image = validate_authenticated_image_in_area(
            &mut self,
            image_offset,
            image_size,
            scratch,
            hasher,
            verifier,
        )?;
        let target = read_boot_target(&mut self, &image, scratch)?;
        if target.initial_stack_pointer == 0
            || target.initial_stack_pointer & 7 != 0
            || target.reset_vector & 1 == 0
        {
            return Err(Error::InvalidImage);
        }
        if !validate(&image, &target) {
            return Err(Error::PolicyRejected);
        }
        Ok(PreparedSingleImage { image, target })
    }
}

/// Application-facing advisory update state derived from slot trailers and status ledgers.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum UpdateState {
    /// No pending update, running test image, active ledger, or corrupt state.
    Idle,
    /// A test upgrade is staged in the secondary slot.
    PendingTest,
    /// A permanent upgrade is staged in the secondary slot.
    PendingPermanent,
    /// The primary slot contains an unconfirmed test image.
    RunningTest,
    /// The primary slot contains a confirmed image with persistent confirmed markers.
    Confirmed,
    /// A forward swap has started or reached copy-complete finalization.
    SwapInProgress,
    /// A revert has started or reached copy-complete finalization.
    RevertInProgress,
    /// Trailer or status corruption exists and bootloader recovery is required.
    CorruptState,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) struct BootDecisionInput {
    pub(crate) primary: TrailerMarkers,
    pub(crate) secondary: TrailerMarkers,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) struct BootClasses {
    pub(crate) primary_trailer: TrailerClass,
    pub(crate) secondary_trailer: TrailerClass,
    pub(crate) primary_status: StatusClass,
    pub(crate) secondary_status: StatusClass,
}

pub(crate) fn decide_boot_action(
    input: BootDecisionInput,
) -> Result<BootAction, Error<core::convert::Infallible>> {
    if input.primary.pending && !input.primary.confirmed {
        return Ok(BootAction::Revert);
    }

    if input.primary.pending && input.primary.confirmed {
        return Ok(BootAction::BootPrimary);
    }

    if input.secondary.pending {
        match input.secondary.swap_type {
            SwapType::None | SwapType::Revert => Err(Error::InvalidStatus),
            SwapType::Test => Ok(BootAction::SwapTest),
            SwapType::Permanent => Ok(BootAction::SwapPermanent),
        }
    } else if input.primary.swap_type != SwapType::None
        || input.primary.copy_done
        || input.secondary.swap_type != SwapType::None
        || input.secondary.copy_done
    {
        Ok(BootAction::ResumeSwap)
    } else {
        Ok(BootAction::BootPrimary)
    }
}

// The secondary confirmation word alone commits cleanup across a torn
// primary erase. Never reuse a possibly torn ECC word, even if it reads blank.
pub(crate) fn clear_committed<F: NorFlash>(
    flash: &mut F,
    primary: TrailerLayout,
    secondary: TrailerLayout,
    scratch: &mut [u8],
    resuming: bool,
) -> Result<(), Error<F::Error>> {
    if !resuming {
        erase_trailer(flash, secondary, scratch)?;
        mark_confirmed(flash, secondary, scratch)?;
    }
    erase_trailer(flash, primary, scratch)?;
    erase_trailer(flash, secondary, scratch)
}

/// Mark the secondary slot pending for a [`SwapType::Test`] or [`SwapType::Permanent`] upgrade.
///
/// Requires [`UpdateState::Idle`] or [`UpdateState::Confirmed`]; needs `marker_buffer.len() >= marker_buffer_len::<F>()`.
pub fn request_upgrade<F: NorFlash>(
    flash: &mut F,
    layout: OffsetSwapLayout,
    swap_type: SwapType,
    marker_buffer: &mut [u8],
) -> Result<(), Error<F::Error>> {
    if !matches!(swap_type, SwapType::Test | SwapType::Permanent) {
        return Err(Error::InvalidStatus);
    }
    let primary = layout.primary_trailer_with_status::<F>()?;
    let secondary = layout.secondary_trailer_with_status::<F>()?;
    match update_state(flash, layout, marker_buffer)? {
        UpdateState::Confirmed => clear_committed(flash, primary, secondary, marker_buffer, false)?,
        UpdateState::Idle => {
            erase_trailer_unless_blank(flash, primary, marker_buffer)?;
            erase_trailer_unless_blank(flash, secondary, marker_buffer)?;
        }
        _ => return Err(Error::InvalidStatus),
    }
    mark_swap_type(flash, secondary, swap_type, marker_buffer)?;
    mark_pending(flash, secondary, marker_buffer)
}

/// Read the current application-facing update state without validating image bytes.
///
/// Requires `marker_buffer.len() >= marker_buffer_len::<F>()`.
#[inline(never)]
pub fn update_state<F: NorFlash>(
    flash: &mut F,
    layout: OffsetSwapLayout,
    marker_buffer: &mut [u8],
) -> Result<UpdateState, Error<F::Error>> {
    let classes = read_boot_classes(flash, layout, marker_buffer)?;
    Ok(update_state_from_classes(classes))
}

/// Confirm a running test image so the next reset does not revert it (idempotent if already confirmed).
///
/// Rejects states other than [`UpdateState::RunningTest`] and [`UpdateState::Confirmed`] with [`Error::InvalidStatus`]; requires `marker_buffer.len() >= marker_buffer_len::<F>()`.
pub fn confirm_image<F: NorFlash>(
    flash: &mut F,
    layout: OffsetSwapLayout,
    marker_buffer: &mut [u8],
) -> Result<(), Error<F::Error>> {
    match update_state(flash, layout, marker_buffer)? {
        UpdateState::RunningTest => mark_confirmed(
            flash,
            layout.primary_trailer_with_status::<F>()?,
            marker_buffer,
        ),
        UpdateState::Confirmed => Ok(()),
        _ => Err(Error::InvalidStatus),
    }
}

/// Execute pending swaps or reverts and validate integrity only; accepts unsigned images.
///
/// Keep flash immutable from return through handoff; requires byte reads and `sector_buffer` holding `max(IMAGE_HEADER_SIZE, H::HASH_SIZE, marker_buffer_len::<F>())`.
pub fn prepare_boot<F: NorFlash, H: ImageHasher>(
    flash: &mut F,
    layout: OffsetSwapLayout,
    sector_buffer: &mut [u8],
    hasher: &mut H,
) -> Result<PreparedBoot, Error<F::Error>> {
    prepare_boot_with_validator(flash, layout, sector_buffer, hasher, |_, _| true)
}

/// Execute pending swaps or reverts with integrity and board RAM/executable checks in `validate`; accepts unsigned images.
///
/// Requires byte reads and flash immutability through handoff; `validate` checks primary-slot bounds and `sector_buffer` holds `max(IMAGE_HEADER_SIZE, H::HASH_SIZE, marker_buffer_len::<F>())`.
pub fn prepare_boot_with_validator<F: NorFlash, H: ImageHasher>(
    flash: &mut F,
    layout: OffsetSwapLayout,
    sector_buffer: &mut [u8],
    hasher: &mut H,
    validate: impl Fn(&ImageInfo, &BootTarget) -> bool,
) -> Result<PreparedBoot, Error<F::Error>> {
    prepare_vectors_boot(
        flash,
        layout,
        sector_buffer,
        hasher,
        &mut IntegrityOnly,
        validate,
    )
}

/// Execute pending swaps or reverts with signature verification and board RAM/executable checks in `validate`.
///
/// Requires byte reads and flash immutability through handoff; rejects [`IntegrityOnly`], checks primary-slot bounds in `validate`, and needs `max(IMAGE_HEADER_SIZE, H::HASH_SIZE, 2 + V::MAX_SIGNATURE_SIZE, marker_buffer_len::<F>())` bytes.
pub fn prepare_authenticated_boot<F: NorFlash, H: SignatureHasher, V: ImageVerifier>(
    flash: &mut F,
    layout: OffsetSwapLayout,
    sector_buffer: &mut [u8],
    hasher: &mut H,
    verifier: &mut V,
    validate: impl Fn(&ImageInfo, &BootTarget) -> bool,
) -> Result<PreparedBoot, Error<F::Error>> {
    if V::SCHEME.is_none() {
        return Err(Error::InvalidSignature);
    }
    prepare_vectors_boot(flash, layout, sector_buffer, hasher, verifier, validate)
}

fn prepare_vectors_boot<F: NorFlash, H: ImageHasher, V: ImageVerifier>(
    flash: &mut F,
    layout: OffsetSwapLayout,
    sector_buffer: &mut [u8],
    hasher: &mut H,
    verifier: &mut V,
    validate: impl Fn(&ImageInfo, &BootTarget) -> bool,
) -> Result<PreparedBoot, Error<F::Error>> {
    let Prepared {
        action,
        image,
        target,
        swap_outcome,
    } = prepare_with_entry(
        flash,
        layout,
        sector_buffer,
        hasher,
        verifier,
        &VectorEntry(validate),
    )?;
    Ok(PreparedBoot {
        action,
        boot_slot: BootSlot::Primary,
        image,
        target,
        swap_outcome,
    })
}

/// Authenticate the primary slot's payload image (`image_size >= 8`) in place without modifying flash.
///
/// Rejects [`IntegrityOnly`]; requires byte reads, flash immutability until use, and `scratch` holding `max(IMAGE_HEADER_SIZE, H::HASH_SIZE, 2 + V::MAX_SIGNATURE_SIZE, probe.len)`.
pub fn authenticate_payload_image<F: ReadNorFlash, H: SignatureHasher, V: ImageVerifier>(
    flash: &mut F,
    layout: OffsetSwapLayout,
    scratch: &mut [u8],
    hasher: &mut H,
    verifier: &mut V,
    probe: PayloadProbe,
    accept: impl Fn(&ImageInfo, &[u8]) -> bool,
) -> Result<ImageInfo, Error<F::Error>> {
    if F::READ_SIZE != 1 {
        return Err(Error::InvalidLayout);
    }
    if V::SCHEME.is_none() {
        return Err(Error::InvalidSignature);
    }
    let (offset, usable) = layout.primary_image_area().map_err(map_infallible)?;
    let image =
        validate_authenticated_image_in_area(flash, offset, usable, scratch, hasher, verifier)?;
    let ((), accepted) = PayloadEntry { probe, accept }.check(flash, &image, scratch)?;
    if !accepted {
        return Err(Error::PolicyRejected);
    }
    Ok(image)
}

/// Execute pending swaps or reverts for an authenticated non-vector payload image (`image_size >= 8`).
///
/// Requires byte reads and flash immutability through use; rejects [`IntegrityOnly`] and needs `max(IMAGE_HEADER_SIZE, H::HASH_SIZE, 2 + V::MAX_SIGNATURE_SIZE, probe.len, marker_buffer_len::<F>())` bytes.
pub fn prepare_authenticated_payload_boot<F: NorFlash, H: SignatureHasher, V: ImageVerifier>(
    flash: &mut F,
    layout: OffsetSwapLayout,
    sector_buffer: &mut [u8],
    hasher: &mut H,
    verifier: &mut V,
    probe: PayloadProbe,
    accept: impl Fn(&ImageInfo, &[u8]) -> bool,
) -> Result<PreparedPayloadBoot, Error<F::Error>> {
    if V::SCHEME.is_none() {
        return Err(Error::InvalidSignature);
    }
    let Prepared {
        action,
        image,
        swap_outcome,
        ..
    } = prepare_with_entry(
        flash,
        layout,
        sector_buffer,
        hasher,
        verifier,
        &PayloadEntry { probe, accept },
    )?;
    Ok(PreparedPayloadBoot {
        action,
        image,
        swap_outcome,
    })
}

pub(crate) fn prepare_with_entry<
    F: NorFlash,
    H: ImageHasher,
    V: ImageVerifier,
    E: EntryCheck<F>,
>(
    flash: &mut F,
    layout: OffsetSwapLayout,
    sector_buffer: &mut [u8],
    hasher: &mut H,
    verifier: &mut V,
    entry: &E,
) -> Result<Prepared<E::Target>, Error<F::Error>> {
    if F::READ_SIZE != 1 {
        return Err(Error::InvalidLayout);
    }
    let classes = read_boot_classes(flash, layout, sector_buffer)?;
    let primary_markers = classes.primary_trailer.markers();
    let secondary_markers = classes.secondary_trailer.markers();
    let forward_in_progress = forward_swap_in_progress(classes.primary_status, secondary_markers);
    let reverse_in_progress = classes.reverse_swap_in_progress();

    let resuming_cleanup = classes.cleanup_pending();
    let clear_commit = resuming_cleanup
        || (primary_markers.is_some_and(|m| m.pending && m.confirmed)
            && classes.secondary_trailer == TrailerClass::Erased
            && classes.secondary_status == StatusClass::Empty);

    let mut action = if clear_commit {
        BootAction::BootPrimary
    } else if classes.cleanup_allowed()
        && primary_markers.is_some_and(|m| m.pending && !m.confirmed)
    {
        // A torn request erase can accompany a rejected install. Check the backup first.
        BootAction::Revert
    } else if classes.cleanup_allowed() {
        cleanup_corrupt_state(
            flash,
            layout,
            classes,
            sector_buffer,
            hasher,
            verifier,
            entry,
        )?;
        BootAction::BootPrimary
    } else if forward_in_progress {
        BootAction::ResumeSwap
    } else {
        let primary_markers = primary_markers.ok_or(Error::InvalidStatus)?;
        let secondary_markers = secondary_markers.ok_or(Error::InvalidStatus)?;
        decide_boot_action(BootDecisionInput {
            primary: primary_markers,
            secondary: secondary_markers,
        })
        .map_err(map_infallible)?
    };

    if let Some(check) = forward_candidate_check(action, classes.primary_status) {
        if let Some(primary) =
            check_forward_candidate(flash, layout, sector_buffer, hasher, verifier, entry, check)?
        {
            return Ok(primary);
        }
        // A torn erase may read blank despite spent ECC; refresh primary
        // trailer after authentication while preserving surviving swap-type.
        if has_forward_request(secondary_markers) {
            erase_trailer(
                flash,
                layout.primary_trailer_with_status::<F>()?,
                sector_buffer,
            )?;
        }
    }

    if let Some(kind) = forward_type(action, primary_markers, secondary_markers)? {
        let outcome = swap_using_offset(flash, layout, sector_buffer)?;
        let checked = checked_primary(flash, layout, sector_buffer, hasher, verifier, entry);
        let accepted = installed_or_rejected(checked)?;
        finalize_install(
            flash,
            layout.primary_trailer_with_status::<F>()?,
            layout.secondary_trailer_with_status::<F>()?,
            kind,
            accepted.is_some(),
            sector_buffer,
        )?;
        if let Some((image, target)) = accepted {
            return Ok(Prepared {
                action,
                image,
                target,
                swap_outcome: Some(outcome),
            });
        }
        action = BootAction::Revert;
    }

    if action == BootAction::Revert && !reverse_in_progress {
        let source =
            validate_secondary_revert_image(flash, layout, sector_buffer, hasher, verifier)
                .and_then(|image| entry.check(flash, &image, sector_buffer));
        let accepted = match source {
            Ok((_, accepted)) => accepted,
            Err(Error::InvalidImage | Error::InvalidHash | Error::InvalidSignature) => false,
            Err(error) => return Err(error),
        };
        if !accepted {
            let (image, target) =
                checked_primary(flash, layout, sector_buffer, hasher, verifier, entry)?;
            return Ok(Prepared {
                action: BootAction::RevertRefused,
                image,
                target,
                swap_outcome: None,
            });
        }
    }

    let swap_outcome = if action == BootAction::Revert {
        Some(revert_and_finalize(
            flash,
            &layout,
            reverse_in_progress,
            sector_buffer,
        )?)
    } else {
        None
    };
    let (image, target) = checked_primary(flash, layout, sector_buffer, hasher, verifier, entry)?;
    if clear_commit {
        clear_committed(
            flash,
            layout.primary_trailer_with_status::<F>()?,
            layout.secondary_trailer_with_status::<F>()?,
            sector_buffer,
            resuming_cleanup,
        )?;
    }
    Ok(Prepared {
        action,
        image,
        target,
        swap_outcome,
    })
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum ForwardCandidateCheck {
    Fresh,
    UnstartedResume,
}

fn forward_candidate_check(
    action: BootAction,
    status: StatusClass,
) -> Option<ForwardCandidateCheck> {
    match (action, status) {
        (BootAction::SwapTest | BootAction::SwapPermanent, _) => Some(ForwardCandidateCheck::Fresh),
        // Both slots are intact until OldSaved is committed.
        (BootAction::ResumeSwap, StatusClass::Empty) => {
            Some(ForwardCandidateCheck::UnstartedResume)
        }
        _ => None,
    }
}

fn check_forward_candidate<F: NorFlash, H: ImageHasher, V: ImageVerifier, E: EntryCheck<F>>(
    flash: &mut F,
    layout: OffsetSwapLayout,
    scratch: &mut [u8],
    hasher: &mut H,
    verifier: &mut V,
    entry: &E,
    check: ForwardCandidateCheck,
) -> Result<Option<Prepared<E::Target>>, Error<F::Error>> {
    let candidate = validate_secondary_upgrade_image(flash, layout, scratch, hasher, verifier)
        .and_then(|image| entry.check(flash, &image, scratch));
    match candidate {
        Ok((_, true)) => return Ok(None),
        Ok((_, false))
        | Err(Error::InvalidImage | Error::InvalidHash | Error::InvalidSignature) => {}
        Err(error) => return Err(error),
    }

    let image = validate_primary_image(flash, layout, scratch, hasher, verifier)?;
    let (target, accepted) = entry.check(flash, &image, scratch)?;
    if !accepted {
        return Err(Error::PolicyRejected);
    }
    // Clear an interrupted request so it cannot later install an unrelated image.
    if check == ForwardCandidateCheck::UnstartedResume {
        erase_trailer_unless_blank(flash, layout.primary_trailer_with_status::<F>()?, scratch)?;
    }
    erase_trailer(flash, layout.secondary_trailer_with_status::<F>()?, scratch)?;
    Ok(Some(Prepared {
        action: BootAction::BootPrimary,
        image,
        target,
        swap_outcome: None,
    }))
}

pub(crate) struct Prepared<T> {
    pub(crate) action: BootAction,
    pub(crate) image: ImageInfo,
    pub(crate) target: T,
    pub(crate) swap_outcome: Option<SwapOutcome>,
}

pub(crate) trait EntryCheck<F: ReadNorFlash> {
    type Target;
    fn check(
        &self,
        flash: &mut F,
        image: &ImageInfo,
        scratch: &mut [u8],
    ) -> Result<(Self::Target, bool), Error<F::Error>>;
}

struct VectorEntry<P>(P);

impl<F: ReadNorFlash, P: Fn(&ImageInfo, &BootTarget) -> bool> EntryCheck<F> for VectorEntry<P> {
    type Target = BootTarget;
    fn check(
        &self,
        flash: &mut F,
        image: &ImageInfo,
        scratch: &mut [u8],
    ) -> Result<(BootTarget, bool), Error<F::Error>> {
        let target = read_boot_target(flash, image, scratch)?;
        if target.initial_stack_pointer == 0
            || target.initial_stack_pointer & 7 != 0
            || target.reset_vector & 1 == 0
        {
            return Err(Error::InvalidImage);
        }
        let accepted = self.0(image, &target);
        Ok((target, accepted))
    }
}

struct PayloadEntry<P> {
    probe: PayloadProbe,
    accept: P,
}

impl<F: ReadNorFlash, P: Fn(&ImageInfo, &[u8]) -> bool> EntryCheck<F> for PayloadEntry<P> {
    type Target = ();
    fn check(
        &self,
        flash: &mut F,
        image: &ImageInfo,
        scratch: &mut [u8],
    ) -> Result<((), bool), Error<F::Error>> {
        read_payload_probe(flash, image, self.probe, scratch)?;
        let bytes = scratch.get(..self.probe.len).ok_or(Error::BufferTooSmall)?;
        Ok(((), (self.accept)(image, bytes)))
    }
}

fn read_boot_classes<F: NorFlash>(
    flash: &mut F,
    layout: OffsetSwapLayout,
    scratch: &mut [u8],
) -> Result<BootClasses, Error<F::Error>> {
    let primary = layout.primary_trailer_with_status::<F>()?;
    let secondary = layout.secondary_trailer_with_status::<F>()?;
    Ok(BootClasses {
        primary_trailer: read_trailer_class(flash, primary, scratch)?,
        secondary_trailer: read_trailer_class(flash, secondary, scratch)?,
        primary_status: read_status_class(flash, layout, scratch)?,
        secondary_status: read_secondary_status_class(flash, layout, scratch)?,
    })
}

/// Read the trailer-derived boot action without modifying flash.
///
/// Requires `marker_buffer.len() >= marker_buffer_len::<F>()`.
pub fn read_boot_action<F: NorFlash>(
    flash: &mut F,
    primary: TrailerLayout,
    secondary: TrailerLayout,
    marker_buffer: &mut [u8],
) -> Result<BootAction, Error<F::Error>> {
    let secondary = read_trailer_markers(flash, secondary, marker_buffer)?;
    if cleanup_marker(secondary) {
        return Ok(BootAction::BootPrimary);
    }
    let primary = read_trailer_markers(flash, primary, marker_buffer)?;
    decide_boot_action(BootDecisionInput { primary, secondary }).map_err(map_infallible)
}

pub(crate) fn forward_type<E>(
    action: BootAction,
    primary: Option<TrailerMarkers>,
    secondary: Option<TrailerMarkers>,
) -> Result<Option<SwapType>, Error<E>> {
    match action {
        BootAction::SwapTest => Ok(Some(SwapType::Test)),
        BootAction::SwapPermanent => Ok(Some(SwapType::Permanent)),
        BootAction::ResumeSwap => {
            resume_swap_type(primary, secondary.ok_or(Error::InvalidStatus)?).map(Some)
        }
        BootAction::BootPrimary | BootAction::Revert | BootAction::RevertRefused => Ok(None),
    }
}

// Keep the completed ledger and live request on I/O or backend errors so reset retries verification.
pub(crate) fn installed_or_rejected<T, E>(
    checked: Result<T, Error<E>>,
) -> Result<Option<T>, Error<E>> {
    match checked {
        Ok(value) => Ok(Some(value)),
        Err(
            Error::InvalidImage
            | Error::InvalidHash
            | Error::InvalidSignature
            | Error::PolicyRejected,
        ) => Ok(None),
        Err(error) => Err(error),
    }
}

pub(crate) fn finalize_install<F: NorFlash>(
    flash: &mut F,
    primary: TrailerLayout,
    secondary: TrailerLayout,
    kind: SwapType,
    accepted: bool,
    scratch: &mut [u8],
) -> Result<(), Error<F::Error>> {
    // A rejected install must remain revertible across reset, even for a permanent request.
    mark_copy_done(flash, primary, scratch)?;
    mark_pending(flash, primary, scratch)?;
    if accepted && kind == SwapType::Permanent {
        mark_confirmed(flash, primary, scratch)?;
    }
    erase_trailer(flash, secondary, scratch)
}

fn checked_primary<F: NorFlash, H: ImageHasher, V: ImageVerifier, E: EntryCheck<F>>(
    flash: &mut F,
    layout: OffsetSwapLayout,
    sector_buffer: &mut [u8],
    hasher: &mut H,
    verifier: &mut V,
    entry: &E,
) -> Result<(ImageInfo, E::Target), Error<F::Error>> {
    let image = validate_primary_image(flash, layout, sector_buffer, hasher, verifier)?;
    let (target, accepted) = entry.check(flash, &image, sector_buffer)?;
    if !accepted {
        return Err(Error::PolicyRejected);
    }
    Ok((image, target))
}

fn validate_primary_image<F: NorFlash, H: ImageHasher, V: ImageVerifier>(
    flash: &mut F,
    layout: OffsetSwapLayout,
    scratch: &mut [u8],
    hasher: &mut H,
    verifier: &mut V,
) -> Result<ImageInfo, Error<F::Error>> {
    let (offset, usable) = layout.primary_image_area().map_err(map_infallible)?;
    validate_authenticated_image_in_area(flash, offset, usable, scratch, hasher, verifier)
}

fn validate_secondary_upgrade_image<F: NorFlash, H: ImageHasher, V: ImageVerifier>(
    flash: &mut F,
    layout: OffsetSwapLayout,
    scratch: &mut [u8],
    hasher: &mut H,
    verifier: &mut V,
) -> Result<ImageInfo, Error<F::Error>> {
    let (offset, usable) = layout
        .secondary_offset_image_area()
        .map_err(map_infallible)?;
    validate_authenticated_image_in_area(flash, offset, usable, scratch, hasher, verifier)
}

fn validate_secondary_revert_image<F: NorFlash, H: ImageHasher, V: ImageVerifier>(
    flash: &mut F,
    layout: OffsetSwapLayout,
    scratch: &mut [u8],
    hasher: &mut H,
    verifier: &mut V,
) -> Result<ImageInfo, Error<F::Error>> {
    let (offset, usable) = layout
        .secondary_revert_image_area()
        .map_err(map_infallible)?;
    validate_authenticated_image_in_area(flash, offset, usable, scratch, hasher, verifier)
}

fn revert_and_finalize<F: NorFlash>(
    flash: &mut F,
    layout: &OffsetSwapLayout,
    already_in_progress: bool,
    sector_buffer: &mut [u8],
) -> Result<SwapOutcome, Error<F::Error>> {
    if !already_in_progress {
        erase_trailer_unless_blank(
            flash,
            layout.secondary_trailer_with_status::<F>()?,
            sector_buffer,
        )?;
    }
    let outcome = reverse_offset_swap(flash, *layout, sector_buffer)?;
    erase_trailer(
        flash,
        layout.primary_trailer_with_status::<F>()?,
        sector_buffer,
    )?;
    erase_trailer(
        flash,
        layout.secondary_trailer_with_status::<F>()?,
        sector_buffer,
    )?;
    Ok(outcome)
}

// A torn secondary erase can look like copy-done alongside a complete primary
// ledger; only a surviving swap-type identifies an active forward swap.
pub(crate) fn has_forward_request(markers: Option<TrailerMarkers>) -> bool {
    markers.is_some_and(|m| matches!(m.swap_type, SwapType::Test | SwapType::Permanent))
}

pub(crate) fn forward_swap_in_progress(
    primary_status: StatusClass,
    secondary_markers: Option<TrailerMarkers>,
) -> bool {
    matches!(
        primary_status,
        StatusClass::InProgress | StatusClass::Complete
    ) && has_forward_request(secondary_markers)
}

fn cleanup_corrupt_state<F: NorFlash, H: ImageHasher, V: ImageVerifier, E: EntryCheck<F>>(
    flash: &mut F,
    layout: OffsetSwapLayout,
    classes: BootClasses,
    scratch: &mut [u8],
    hasher: &mut H,
    verifier: &mut V,
    entry: &E,
) -> Result<(), Error<F::Error>> {
    let image = validate_primary_image(flash, layout, scratch, hasher, verifier)?;
    let (_, accepted) = entry.check(flash, &image, scratch)?;
    if !accepted {
        return Err(Error::PolicyRejected);
    }
    // Retire a stale request before losing the evidence of an interrupted swap.
    if classes.secondary_needs_erase() {
        erase_trailer(flash, layout.secondary_trailer_with_status::<F>()?, scratch)?;
    }
    // Preserve finalized trials until revert completes and confirmed images
    // until the secondary cleanup marker is durable.
    if classes.primary_needs_erase()
        && !classes.primary_trailer.markers().is_some_and(|m| m.pending)
    {
        erase_trailer(flash, layout.primary_trailer_with_status::<F>()?, scratch)?;
    }
    Ok(())
}

fn cleanup_marker(m: TrailerMarkers) -> bool {
    m.confirmed && !trailer_has_swap_state(m)
}

impl BootClasses {
    pub(crate) fn cleanup_pending(self) -> bool {
        match self.secondary_status {
            StatusClass::Empty => self.secondary_trailer.markers().is_some_and(cleanup_marker),
            // A completed reverse log survives until the primary trailer is
            // erased. Its torn forward log cannot describe a new transaction.
            StatusClass::Complete => {
                self.secondary_trailer == TrailerClass::Erased && !self.reverse_swap_in_progress()
            }
            _ => false,
        }
    }

    pub(crate) fn reverse_swap_in_progress(self) -> bool {
        !self.secondary_trailer.is_corrupt()
            && matches!(
                self.secondary_status,
                StatusClass::InProgress | StatusClass::Complete
            )
            && self
                .primary_trailer
                .markers()
                .is_some_and(|m| m.pending && !m.confirmed)
    }

    pub(crate) fn primary_needs_erase(self) -> bool {
        let forward =
            forward_swap_in_progress(self.primary_status, self.secondary_trailer.markers());
        self.primary_trailer.is_corrupt()
            || self.primary_status.is_corrupt()
            || (!forward
                && self.primary_status != StatusClass::Empty
                && self.primary_trailer == TrailerClass::Erased)
            || (!forward
                && matches!(
                    self.primary_trailer,
                    TrailerClass::Valid(m)
                        if m.swap_type != SwapType::None || (m.copy_done && !m.pending)
                ))
    }

    pub(crate) fn corrupt_state_needs_cleanup(self) -> bool {
        self.primary_needs_erase() || self.secondary_needs_erase()
    }

    pub(crate) fn secondary_needs_erase(self) -> bool {
        self.secondary_trailer.is_corrupt()
            || (self.primary_status.is_corrupt()
                && has_forward_request(self.secondary_trailer.markers()))
            || self.secondary_status.is_corrupt()
            || (!self.reverse_swap_in_progress() && self.secondary_status != StatusClass::Empty)
            || matches!(
                self.secondary_trailer,
                TrailerClass::Valid(
                    TrailerMarkers {
                        pending: true,
                        swap_type: SwapType::None,
                        ..
                    } | TrailerMarkers {
                        swap_type: SwapType::Revert,
                        ..
                    } | TrailerMarkers {
                        copy_done: true,
                        ..
                    }
                )
            )
    }

    // Permit cleanup only when no swap is resumable; a finalized swap with a
    // torn multi-unit marker write still relies on its status ledger to resume.
    pub(crate) fn cleanup_allowed(self) -> bool {
        self.corrupt_state_needs_cleanup()
            && !self.primary_status.is_in_progress()
            && !forward_swap_in_progress(self.primary_status, self.secondary_trailer.markers())
            && !self.reverse_swap_in_progress()
    }
}

pub(crate) fn update_state_from_classes(classes: BootClasses) -> UpdateState {
    let primary_markers = classes.primary_trailer.markers();
    let secondary_markers = classes.secondary_trailer.markers();
    if forward_swap_in_progress(classes.primary_status, secondary_markers) {
        return UpdateState::SwapInProgress;
    }
    if classes.reverse_swap_in_progress() {
        return UpdateState::RevertInProgress;
    }
    // Application staging must not erase the cleanup marker before reset.
    if classes.cleanup_pending() || classes.corrupt_state_needs_cleanup() {
        return UpdateState::CorruptState;
    }

    let Some(primary) = primary_markers else {
        return UpdateState::CorruptState;
    };
    let Some(secondary) = secondary_markers else {
        return UpdateState::CorruptState;
    };

    if primary.pending && !primary.confirmed {
        return UpdateState::RunningTest;
    }
    if primary.pending && primary.confirmed {
        return UpdateState::Confirmed;
    }
    if secondary.pending {
        return match secondary.swap_type {
            SwapType::Test => UpdateState::PendingTest,
            SwapType::Permanent => UpdateState::PendingPermanent,
            SwapType::None | SwapType::Revert => UpdateState::CorruptState,
        };
    }
    // A request interrupted before writing pending magic still carries its swap type.
    match secondary.swap_type {
        SwapType::Test => UpdateState::PendingTest,
        SwapType::Permanent => UpdateState::PendingPermanent,
        SwapType::None | SwapType::Revert => UpdateState::Idle,
    }
}

fn trailer_has_swap_state(markers: TrailerMarkers) -> bool {
    markers.pending || markers.copy_done || markers.swap_type != SwapType::None
}

pub(crate) fn resume_swap_type<E>(
    primary: Option<TrailerMarkers>,
    secondary: TrailerMarkers,
) -> Result<SwapType, Error<E>> {
    let primary_type = primary.map(|markers| markers.swap_type);
    if matches!(secondary.swap_type, SwapType::Test | SwapType::Permanent) {
        Ok(secondary.swap_type)
    } else if let Some(swap_type @ (SwapType::Test | SwapType::Permanent)) = primary_type {
        Ok(swap_type)
    } else {
        Err(Error::InvalidStatus)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{MemFlash, SECTOR, WRITE};
    use crate::trailer::{Slot, SwapType, TrailerLayout, TrailerMarkers};

    const ERASED_MARKERS: TrailerMarkers = TrailerMarkers {
        pending: false,
        copy_done: false,
        confirmed: false,
        swap_type: SwapType::None,
    };

    const ACTIVE_PRIMARY: TrailerMarkers = TrailerMarkers {
        pending: false,
        copy_done: false,
        confirmed: true,
        swap_type: SwapType::None,
    };

    #[test]
    fn single_image_overlay_handles_cross_boundary_and_partial_reads() {
        let mut flash = MemFlash::<32>::new();
        flash.bytes.fill(0xaa);
        let commit = [0x11, 0x22, 0x33, 0x44];
        let mut view = SingleImage {
            flash: &mut flash,
            offset: 8,
            commit: &commit,
        };

        let mut buf = [0u8; 8];
        view.read(6, &mut buf).unwrap();
        assert_eq!(buf, [0xaa, 0xaa, 0x11, 0x22, 0x33, 0x44, 0xaa, 0xaa]);

        let mut mid = [0u8; 4];
        view.read(10, &mut mid).unwrap();
        assert_eq!(mid, [0x33, 0x44, 0xaa, 0xaa]);

        let mut after = [0u8; 4];
        view.read(12, &mut after).unwrap();
        assert_eq!(after, [0xaa; 4]);
    }

    #[test]
    fn checks_forward_candidates_until_sector_progress_is_recorded() {
        assert_eq!(
            forward_candidate_check(BootAction::ResumeSwap, StatusClass::Empty),
            Some(ForwardCandidateCheck::UnstartedResume)
        );
        for status in [StatusClass::InProgress, StatusClass::Complete] {
            assert_eq!(
                forward_candidate_check(BootAction::ResumeSwap, status),
                None
            );
        }
        for action in [BootAction::SwapTest, BootAction::SwapPermanent] {
            assert_eq!(
                forward_candidate_check(action, StatusClass::Empty),
                Some(ForwardCandidateCheck::Fresh)
            );
        }
    }

    #[test]
    fn decides_boot_actions_and_update_states_across_classes() {
        assert_eq!(
            decide_boot_action(BootDecisionInput {
                primary: ERASED_MARKERS,
                secondary: ERASED_MARKERS,
            }),
            Ok(BootAction::BootPrimary)
        );
        assert_eq!(
            decide_boot_action(BootDecisionInput {
                primary: TrailerMarkers {
                    pending: true,
                    copy_done: true,
                    confirmed: true,
                    swap_type: SwapType::None,
                },
                secondary: TrailerMarkers {
                    pending: true,
                    copy_done: false,
                    confirmed: false,
                    swap_type: SwapType::Permanent,
                },
            }),
            Ok(BootAction::BootPrimary)
        );
        assert_eq!(
            decide_boot_action(BootDecisionInput {
                primary: ACTIVE_PRIMARY,
                secondary: TrailerMarkers {
                    pending: true,
                    copy_done: false,
                    confirmed: false,
                    swap_type: SwapType::Test,
                },
            }),
            Ok(BootAction::SwapTest)
        );
        assert_eq!(
            decide_boot_action(BootDecisionInput {
                primary: ACTIVE_PRIMARY,
                secondary: TrailerMarkers {
                    pending: true,
                    copy_done: false,
                    confirmed: false,
                    swap_type: SwapType::Permanent,
                },
            }),
            Ok(BootAction::SwapPermanent)
        );
        assert_eq!(
            decide_boot_action(BootDecisionInput {
                primary: TrailerMarkers {
                    pending: true,
                    copy_done: false,
                    confirmed: false,
                    swap_type: SwapType::None,
                },
                secondary: ERASED_MARKERS,
            }),
            Ok(BootAction::Revert)
        );
        assert_eq!(
            decide_boot_action(BootDecisionInput {
                primary: TrailerMarkers {
                    copy_done: true,
                    ..ACTIVE_PRIMARY
                },
                secondary: ERASED_MARKERS,
            }),
            Ok(BootAction::ResumeSwap)
        );
        assert_eq!(
            decide_boot_action(BootDecisionInput {
                primary: ACTIVE_PRIMARY,
                secondary: TrailerMarkers {
                    pending: true,
                    ..ERASED_MARKERS
                },
            }),
            Err(Error::InvalidStatus)
        );
        assert_eq!(
            resume_swap_type::<()>(
                Some(TrailerMarkers {
                    swap_type: SwapType::Test,
                    ..ERASED_MARKERS
                }),
                ERASED_MARKERS,
            ),
            Ok(SwapType::Test)
        );
        assert_eq!(
            resume_swap_type::<()>(None, ERASED_MARKERS),
            Err(Error::InvalidStatus)
        );

        // Orphan status ledgers and stray markers classify as CorruptState, not Idle.
        let orphan_primary = BootClasses {
            primary_trailer: TrailerClass::Erased,
            secondary_trailer: TrailerClass::Erased,
            primary_status: StatusClass::Complete,
            secondary_status: StatusClass::Empty,
        };
        assert_eq!(
            update_state_from_classes(orphan_primary),
            UpdateState::CorruptState
        );
        assert!(orphan_primary.cleanup_allowed());

        let torn_secondary_erase = BootClasses {
            primary_trailer: TrailerClass::Valid(TrailerMarkers {
                pending: true,
                copy_done: true,
                confirmed: false,
                swap_type: SwapType::None,
            }),
            secondary_trailer: TrailerClass::Corrupt,
            primary_status: StatusClass::Complete,
            secondary_status: StatusClass::InProgress,
        };
        assert!(!torn_secondary_erase.reverse_swap_in_progress());
        assert!(torn_secondary_erase.cleanup_allowed());
        assert_eq!(
            update_state_from_classes(torn_secondary_erase),
            UpdateState::CorruptState
        );
    }

    #[test]
    fn reads_boot_action_from_flash_backed_trailers() {
        let primary = TrailerLayout::new(Slot::new(0, SECTOR * 6), SECTOR * 3, WRITE * 4);
        let secondary = TrailerLayout::new(
            Slot::new(SECTOR as u32 * 6, SECTOR * 6),
            SECTOR * 3,
            WRITE * 4,
        );
        let mut flash = MemFlash::<256>::new();
        let mut scratch = [0; SECTOR];

        assert_eq!(
            read_boot_action(&mut flash, primary, secondary, &mut scratch),
            Ok(BootAction::BootPrimary)
        );

        mark_pending(&mut flash, secondary, &mut scratch).unwrap();
        mark_swap_type(&mut flash, secondary, SwapType::Permanent, &mut scratch).unwrap();

        assert_eq!(
            read_boot_action(&mut flash, primary, secondary, &mut scratch),
            Ok(BootAction::SwapPermanent)
        );
    }
}
