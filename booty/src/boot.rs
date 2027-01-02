use embedded_storage::nor_flash::ReadNorFlash;

use crate::Error;
use crate::authentication::{ImageVerifier, IntegrityOnly};
use crate::image::{
    BootTarget, ImageHasher, ImageInfo, SignatureHasher, read_boot_target,
    validate_authenticated_image_in_area,
};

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

/// Check integrity only. This accepts unsigned images.
///
/// Keep flash immutable from the first read through handoff.
/// `validate` must check the stack pointer against board RAM and the reset
/// address against the image's allowed executable region.
///
/// Requires byte reads and at least `max(IMAGE_HEADER_SIZE, H::HASH_SIZE)` scratch bytes.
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

/// Require a signature over the digest specified by the verifier's scheme.
///
/// Keep flash immutable from the first read through handoff.
/// `validate` must check the stack pointer against board RAM and the reset
/// address against the image's allowed executable region.
///
/// Requires byte reads and at least
/// `max(IMAGE_HEADER_SIZE, H::HASH_SIZE, 2 + V::MAX_SIGNATURE_SIZE)` scratch bytes.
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
