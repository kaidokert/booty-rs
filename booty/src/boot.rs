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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::MemFlash;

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
}
