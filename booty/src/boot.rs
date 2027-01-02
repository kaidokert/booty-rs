use embedded_storage::nor_flash::ReadNorFlash;

use crate::Error;
use crate::authentication::{ImageVerifier, IntegrityOnly};
use crate::image::{
    BootTarget, ImageHasher, ImageInfo, read_boot_target, validate_authenticated_image_in_area,
};

/// Validated image and handoff target from a read-only single-image boot.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct PreparedSingleImage {
    /// Validated image metadata.
    pub image: ImageInfo,
    /// Vector-table information for platform-specific handoff.
    pub target: BootTarget,
}

/// Validate one image on byte-addressable flash (`READ_SIZE = 1`) using integrity checks only.
///
/// Enforces Cortex-M vector invariants (non-zero 8-byte-aligned SP, non-erased Thumb reset vector) and `validate`; `scratch` must hold at least `max(IMAGE_HEADER_SIZE, H::HASH_SIZE)`.
pub fn prepare_single_image_boot<F: ReadNorFlash, H: ImageHasher>(
    flash: &mut F,
    image_offset: u32,
    image_size: usize,
    scratch: &mut [u8],
    hasher: &mut H,
    validate: impl Fn(&ImageInfo, &BootTarget) -> bool,
) -> Result<PreparedSingleImage, Error<F::Error>> {
    prepare_authenticated_single_image_boot(
        flash,
        image_offset,
        image_size,
        scratch,
        hasher,
        &mut IntegrityOnly,
        validate,
    )
}

/// Validate one image on byte-addressable flash (`READ_SIZE = 1`) with an explicit authentication policy.
///
/// Enforces Cortex-M vector invariants and `validate`; `scratch` must hold at least `max(IMAGE_HEADER_SIZE, H::HASH_SIZE, 2 + V::MAX_SIGNATURE_SIZE)` and flash must stay immutable until handoff.
pub fn prepare_authenticated_single_image_boot<
    F: ReadNorFlash,
    H: ImageHasher,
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
    if F::READ_SIZE != 1 {
        return Err(Error::InvalidLayout);
    }
    let image = validate_authenticated_image_in_area(
        flash,
        image_offset,
        image_size,
        scratch,
        hasher,
        verifier,
    )?;
    let target = read_boot_target(flash, &image, scratch)?;
    // Architectural Cortex-M handoff invariants; board RAM/flash bounds remain in `validate`.
    if target.initial_stack_pointer == 0
        || target.initial_stack_pointer & 7 != 0
        || target.reset_vector & 1 == 0
        || !validate(&image, &target)
    {
        return Err(Error::InvalidImage);
    }
    Ok(PreparedSingleImage { image, target })
}
