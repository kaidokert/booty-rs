//! Authenticated execute-from-RAM boot with second-pass verification over the RAM copy.

use embedded_storage::nor_flash::{ErrorType, NorFlash, ReadNorFlash};

use crate::addr::{add_addr, read_u32};
use crate::authentication::ImageVerifier;
use crate::boot::{BootAction, EntryCheck, Prepared, prepare_with_entry};
use crate::error::map_infallible;
use crate::image::{
    BootTarget, ImageInfo, SignatureHasher, read_boot_target, validate_authenticated_image_in_area,
};
use crate::swap::{OffsetSwapLayout, SwapOutcome};
use crate::{ERASED_U32, Error};

/// RAM destination that receives a payload linked at `base`.
pub struct RamDestination<'a> {
    /// Linked load address corresponding to `ram[0]`.
    pub base: u32,
    /// Destination RAM buffer for the payload (without the image header).
    pub ram: &'a mut [u8],
}

/// Validated execute-from-RAM boot result and handoff target.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct PreparedRamBoot {
    action: BootAction,
    image: ImageInfo,
    swap_outcome: Option<SwapOutcome>,
    target: BootTarget,
}

impl PreparedRamBoot {
    /// Action performed during boot preparation.
    pub const fn action(&self) -> BootAction {
        self.action
    }

    /// Validated primary image metadata at its flash offset.
    pub const fn image(&self) -> &ImageInfo {
        &self.image
    }

    /// Swap outcome when `action` moved sectors.
    pub const fn swap_outcome(&self) -> Option<SwapOutcome> {
        self.swap_outcome
    }

    /// Entry target for the RAM copy (`vector_table == destination.base`).
    pub const fn target(&self) -> &BootTarget {
        &self.target
    }
}

/// Authenticate, load into `destination.ram`, and re-authenticate a RAM-executed image.
///
/// Policy sees primary flash offsets and the RAM vector address, including during staging and rollback.
/// Requires byte reads, `destination.ram` immutability through handoff, and board RAM/executable bounds checks in `accept`; rejects [`crate::bootloader::IntegrityOnly`], scrubs the loaded payload prefix on copy or second-pass failure, and needs `sector_buffer` holding `max(IMAGE_HEADER_SIZE, H::HASH_SIZE, 2 + V::MAX_SIGNATURE_SIZE, marker_buffer_len::<F>())`.
pub fn prepare_authenticated_ram_boot<F: NorFlash, H: SignatureHasher, V: ImageVerifier>(
    flash: &mut F,
    layout: OffsetSwapLayout,
    sector_buffer: &mut [u8],
    hasher: &mut H,
    verifier: &mut V,
    destination: RamDestination<'_>,
    accept: impl Fn(&ImageInfo, &BootTarget) -> bool,
) -> Result<PreparedRamBoot, Error<F::Error>> {
    if V::SCHEME.is_none() {
        return Err(Error::InvalidSignature);
    }
    if F::READ_SIZE != 1 {
        return Err(Error::InvalidLayout);
    }
    let RamDestination { base, ram } = destination;
    add_addr(base, ram.len())?;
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
        &RamEntry {
            primary: layout.primary.offset,
            base,
            capacity: ram.len(),
            accept: &accept,
        },
    )?;

    let payload_offset = add_addr(image.offset, usize::from(image.header.header_size))?;
    let payload = ram
        .get_mut(..payload_len(&image)?)
        .ok_or(Error::InvalidImage)?;
    if let Err(error) = flash.read(payload_offset, payload) {
        payload.fill(0);
        return Err(Error::Flash(error));
    }

    let result = verify_loaded_copy(
        flash,
        layout,
        &image,
        base,
        payload_offset,
        payload,
        sector_buffer,
        hasher,
        verifier,
        &accept,
    );
    match result {
        Ok(target) => Ok(PreparedRamBoot {
            action,
            image,
            swap_outcome,
            target,
        }),
        Err(error) => {
            payload.fill(0);
            Err(error)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_loaded_copy<F: NorFlash, H: SignatureHasher, V: ImageVerifier>(
    flash: &mut F,
    layout: OffsetSwapLayout,
    image: &ImageInfo,
    base: u32,
    payload_offset: u32,
    payload: &[u8],
    sector_buffer: &mut [u8],
    hasher: &mut H,
    verifier: &mut V,
    accept: &impl Fn(&ImageInfo, &BootTarget) -> bool,
) -> Result<BootTarget, Error<F::Error>> {
    let (offset, usable) = layout.primary_image_area().map_err(map_infallible)?;
    let mut copy = LoadedCopy {
        flash,
        payload_offset,
        payload_end: add_addr(payload_offset, payload.len())?,
        payload,
    };
    let loaded = validate_authenticated_image_in_area(
        &mut copy,
        offset,
        usable,
        sector_buffer,
        hasher,
        verifier,
    )?;
    if loaded != *image {
        return Err(Error::InvalidImage);
    }
    let target = ram_target(base, image, copy.payload)?;
    if !accept(image, &target) {
        return Err(Error::PolicyRejected);
    }
    Ok(target)
}

fn payload_len<E>(image: &ImageInfo) -> Result<usize, Error<E>> {
    usize::try_from(image.header.image_size).map_err(|_| Error::InvalidImage)
}

fn ram_target<E>(base: u32, image: &ImageInfo, payload: &[u8]) -> Result<BootTarget, Error<E>> {
    add_addr(base, payload.len())?;
    let vectors = payload.get(..8).ok_or(Error::InvalidImage)?;
    let (stack, reset) = vectors.split_at_checked(4).ok_or(Error::InvalidImage)?;
    let initial_stack_pointer = read_u32(stack)?;
    let reset_vector = read_u32(reset)?;
    if initial_stack_pointer == 0
        || initial_stack_pointer == ERASED_U32
        || initial_stack_pointer & 7 != 0
        || reset_vector == ERASED_U32
        || reset_vector & 1 == 0
    {
        return Err(Error::InvalidImage);
    }
    Ok(BootTarget {
        image_base: image.offset,
        vector_table: base,
        initial_stack_pointer,
        reset_vector,
    })
}

struct RamEntry<'a, P> {
    primary: u32,
    base: u32,
    capacity: usize,
    accept: &'a P,
}

impl<F: ReadNorFlash, P: Fn(&ImageInfo, &BootTarget) -> bool> EntryCheck<F> for RamEntry<'_, P> {
    type Target = ();
    fn check(
        &self,
        flash: &mut F,
        image: &ImageInfo,
        scratch: &mut [u8],
    ) -> Result<((), bool), Error<F::Error>> {
        if image.header.load_addr != self.base || payload_len(image)? > self.capacity {
            return Ok(((), false));
        }
        let in_slot = read_boot_target(flash, image, scratch)?;
        if in_slot.initial_stack_pointer == 0
            || in_slot.initial_stack_pointer & 7 != 0
            || in_slot.reset_vector & 1 == 0
        {
            return Err(Error::InvalidImage);
        }
        let target = BootTarget {
            image_base: self.primary,
            vector_table: self.base,
            ..in_slot
        };
        let installed = ImageInfo {
            offset: self.primary,
            ..*image
        };
        Ok(((), (self.accept)(&installed, &target)))
    }
}

// Replaces payload bytes in flash reads with the loaded RAM copy so the second
// authentication hashes the exact payload bytes that will execute.
struct LoadedCopy<'a, F> {
    flash: &'a mut F,
    payload_offset: u32,
    payload_end: u32,
    payload: &'a [u8],
}

impl<F: ReadNorFlash> ErrorType for LoadedCopy<'_, F> {
    type Error = F::Error;
}

impl<F: ReadNorFlash> ReadNorFlash for LoadedCopy<'_, F> {
    const READ_SIZE: usize = 1;

    fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
        let read_start = u64::from(offset);
        let read_end = read_start.saturating_add(bytes.len() as u64);
        let pay_start = u64::from(self.payload_offset);
        let pay_end = u64::from(self.payload_end);

        if read_end <= pay_start || read_start >= pay_end {
            return self.flash.read(offset, bytes);
        }

        let leading = usize::try_from(pay_start.saturating_sub(read_start))
            .unwrap_or(bytes.len())
            .min(bytes.len());
        if let Some(head) = bytes.get_mut(..leading)
            && !head.is_empty()
        {
            self.flash.read(offset, head)?;
        }

        let rest = bytes.get_mut(leading..).unwrap_or(&mut []);
        let overlap_start = read_start.max(pay_start);
        let overlap_end = read_end.min(pay_end);
        let overlap_len = usize::try_from(overlap_end - overlap_start)
            .unwrap_or(rest.len())
            .min(rest.len());
        let src_off = usize::try_from(overlap_start - pay_start).unwrap_or(self.payload.len());
        if let (Some(mid), Some(src)) = (
            rest.get_mut(..overlap_len),
            self.payload
                .get(src_off..src_off.saturating_add(overlap_len)),
        ) {
            for (dst, &byte) in mid.iter_mut().zip(src) {
                *dst = byte;
            }
        }
        if let Some(tail) = rest.get_mut(overlap_len..)
            && !tail.is_empty()
        {
            self.flash.read(self.payload_end, tail)?;
        }
        Ok(())
    }

    fn capacity(&self) -> usize {
        self.flash.capacity()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::{ImageHeader, ImageVersion};
    use crate::test_support::MemFlash;

    #[test]
    fn loaded_copy_overlays_only_payload_range_without_rereading_it() {
        let mut flash = MemFlash::<64>::new();
        flash.bytes[..16].fill(0x11);
        flash.bytes[16..32].fill(0xee);
        flash.bytes[32..48].fill(0x33);
        let ram_payload = [0x22u8; 16];
        let mut view = LoadedCopy {
            flash: &mut flash,
            payload_offset: 16,
            payload_end: 32,
            payload: &ram_payload,
        };
        assert_eq!(view.capacity(), 64);

        let mut all = [0u8; 48];
        view.read(0, &mut all).unwrap();
        assert_eq!(&all[..16], &[0x11; 16]);
        assert_eq!(&all[16..32], &[0x22; 16]);
        assert_eq!(&all[32..48], &[0x33; 16]);

        let mut before = [0u8; 8];
        view.read(0, &mut before).unwrap();
        assert_eq!(before, [0x11; 8]);

        let mut after = [0u8; 8];
        view.read(32, &mut after).unwrap();
        assert_eq!(after, [0x33; 8]);

        let mut cross_head = [0u8; 16];
        view.read(8, &mut cross_head).unwrap();
        assert_eq!(&cross_head[..8], &[0x11; 8]);
        assert_eq!(&cross_head[8..], &[0x22; 8]);

        let mut interior = [0u8; 8];
        view.read(18, &mut interior).unwrap();
        assert_eq!(interior, [0x22; 8]);

        let mut cross_tail = [0u8; 12];
        view.read(24, &mut cross_tail).unwrap();
        assert_eq!(&cross_tail[..8], &[0x22; 8]);
        assert_eq!(&cross_tail[8..], &[0x33; 4]);

        let mut empty = [];
        view.read(20, &mut empty).unwrap();
    }

    #[test]
    fn ram_target_enforces_address_bounds_and_cortex_m_vectors() {
        let info = ImageInfo {
            offset: 0,
            header: ImageHeader {
                load_addr: 0x2000_0000,
                header_size: 32,
                protected_tlv_size: 0,
                image_size: 16,
                flags: 0,
                version: ImageVersion {
                    major: 1,
                    minor: 0,
                    revision: 0,
                    build: 0,
                },
            },
            total_size: 60,
        };
        let mut payload = [0u8; 16];
        payload[0..4].copy_from_slice(&0x2000_1000u32.to_le_bytes());
        payload[4..8].copy_from_slice(&0x2000_0011u32.to_le_bytes());
        let ok = ram_target::<()>(0x2000_0000, &info, &payload).unwrap();
        assert_eq!(ok.vector_table, 0x2000_0000);
        assert_eq!(ok.initial_stack_pointer, 0x2000_1000);
        assert_eq!(ok.reset_vector, 0x2000_0011);

        assert_eq!(
            ram_target::<()>(u32::MAX - 8, &info, &payload),
            Err(Error::InvalidLayout)
        );
        assert_eq!(
            ram_target::<()>(0x2000_0000, &info, &payload[..4]),
            Err(Error::InvalidImage)
        );

        for (sp, reset) in [
            (0u32, 0x2000_0011u32),
            (ERASED_U32, 0x2000_0011),
            (0x2000_1004, 0x2000_0011),
            (0x2000_1000, ERASED_U32),
            (0x2000_1000, 0x2000_0010),
        ] {
            payload[0..4].copy_from_slice(&sp.to_le_bytes());
            payload[4..8].copy_from_slice(&reset.to_le_bytes());
            assert_eq!(
                ram_target::<()>(0x2000_0000, &info, &payload),
                Err(Error::InvalidImage)
            );
        }
    }
}
