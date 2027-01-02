//! Transport-independent sequential secondary-slot reception.

use embedded_storage::nor_flash::NorFlash;

use crate::addr::{add_addr, copy_prefix, prefix, prefix_mut};
use crate::authentication::{ImageVerifier, IntegrityOnly};
use crate::boot::{PayloadProbe, UpdateState, request_upgrade, update_state};
use crate::error::map_infallible;
use crate::image::{
    BootTarget, IMAGE_HEADER_SIZE, ImageHasher, ImageInfo, SignatureHasher, TLV_ENTRY_SIZE,
    TLV_INFO_SIZE, read_boot_target, read_payload_probe, validate_authenticated_image_in_area,
};
use crate::swap::OffsetSwapLayout;
use crate::trailer::SwapType;
use crate::{ERASED, Error};

pub(crate) fn write_chunk<F: NorFlash>(
    flash: &mut F,
    at: u32,
    body: &[u8],
    scratch: &mut [u8],
) -> Result<(), Error<F::Error>> {
    let remainder = body
        .len()
        .checked_rem(F::WRITE_SIZE)
        .ok_or(Error::InvalidLayout)?;
    let aligned = body
        .len()
        .checked_sub(remainder)
        .ok_or(Error::InvalidImage)?;
    let tail = body.get(aligned..).ok_or(Error::BufferTooSmall)?;
    if !tail.is_empty() && scratch.len() < F::WRITE_SIZE {
        return Err(Error::BufferTooSmall);
    }
    if aligned != 0 {
        flash
            .write(at, prefix(body, aligned)?)
            .map_err(Error::Flash)?;
    }
    if !tail.is_empty() {
        let word = prefix_mut(scratch, F::WRITE_SIZE)?;
        word.fill(ERASED);
        copy_prefix(word, tail)?;
        flash
            .write(add_addr(at, aligned)?, word)
            .map_err(Error::Flash)?;
    }
    Ok(())
}

/// Secondary-slot receiver for applications sharing flash between chunks.
///
/// Use the same flash on every call. Reserve both slots and their trailers
/// for this transfer until finish or drop. Prefer [`StagedUpdate`] for an
/// exclusive borrow.
#[derive(Debug)]
pub struct UpdateReceiver {
    layout: OffsetSwapLayout,
    offset: u32,
    length: usize,
    written: usize,
    failed: bool,
}

impl UpdateReceiver {
    /// Erase the secondary slot for an explicitly sized transfer; caller must authorize before calling.
    ///
    /// Requires byte reads, [`UpdateState::Idle`] or [`UpdateState::Confirmed`], and `scratch.len() >= marker_buffer_len::<F>()`.
    pub fn begin<F: NorFlash>(
        flash: &mut F,
        layout: OffsetSwapLayout,
        length: usize,
        scratch: &mut [u8],
    ) -> Result<Self, Error<F::Error>> {
        if F::READ_SIZE != 1 {
            return Err(Error::InvalidLayout);
        }
        layout.validate(flash, scratch)?;
        let (offset, capacity) = layout
            .secondary_offset_image_area()
            .map_err(map_infallible)?;
        let padded = length
            .checked_next_multiple_of(F::WRITE_SIZE)
            .ok_or(Error::InvalidImage)?;
        if length < IMAGE_HEADER_SIZE + 8 + TLV_INFO_SIZE + TLV_ENTRY_SIZE || padded > capacity {
            return Err(Error::InvalidImage);
        }
        if !matches!(
            update_state(flash, layout, scratch)?,
            UpdateState::Idle | UpdateState::Confirmed
        ) {
            return Err(Error::InvalidStatus);
        }
        let secondary_end = add_addr(layout.secondary.offset, layout.secondary.size)?;
        flash
            .erase(layout.secondary.offset, secondary_end)
            .map_err(Error::Flash)?;
        Ok(Self {
            layout,
            offset,
            length,
            written: 0,
            failed: false,
        })
    }

    /// Append bytes in order; non-final chunks must be `WRITE_SIZE`-aligned and any error latches the receiver.
    ///
    /// A partial final chunk is padded with `0xFF` in `scratch` (at least `WRITE_SIZE` bytes).
    pub fn write<F: NorFlash>(
        &mut self,
        flash: &mut F,
        bytes: &[u8],
        scratch: &mut [u8],
    ) -> Result<(), Error<F::Error>> {
        if self.failed {
            return Err(Error::InvalidStatus);
        }
        self.failed = true;
        let end = self
            .written
            .checked_add(bytes.len())
            .ok_or(Error::InvalidImage)?;
        if bytes.is_empty()
            || end > self.length
            || (end != self.length && !bytes.len().is_multiple_of(F::WRITE_SIZE))
        {
            return Err(Error::InvalidImage);
        }
        write_chunk(flash, add_addr(self.offset, self.written)?, bytes, scratch)?;
        self.written = end;
        self.failed = false;
        Ok(())
    }

    /// Check integrity only, then request a test upgrade; accepts unsigned images.
    ///
    /// `scratch` needs `max(IMAGE_HEADER_SIZE, H::HASH_SIZE, marker_buffer_len::<F>())`.
    pub fn finish<F: NorFlash, H: ImageHasher>(
        self,
        flash: &mut F,
        scratch: &mut [u8],
        hasher: &mut H,
    ) -> Result<(), Error<F::Error>> {
        self.finish_with_validator(flash, scratch, hasher, |_, _| true)
    }

    /// Check integrity and board RAM/executable bounds in `validate`, then request a test upgrade; accepts unsigned images.
    ///
    /// `scratch` needs `max(IMAGE_HEADER_SIZE, H::HASH_SIZE, marker_buffer_len::<F>())`; `validate` checks primary-slot bounds even though `image.offset`/`target.image_base` refer to secondary.
    pub fn finish_with_validator<F: NorFlash, H: ImageHasher>(
        self,
        flash: &mut F,
        scratch: &mut [u8],
        hasher: &mut H,
        validate: impl Fn(&ImageInfo, &BootTarget) -> bool,
    ) -> Result<(), Error<F::Error>> {
        self.finish_vectors(flash, scratch, hasher, &mut IntegrityOnly, validate)
    }

    /// Authenticate the staged image and check board RAM/executable bounds in `validate`, then request a test upgrade.
    ///
    /// Rejects [`IntegrityOnly`]; `scratch` needs `max(IMAGE_HEADER_SIZE, H::HASH_SIZE, 2 + V::MAX_SIGNATURE_SIZE, marker_buffer_len::<F>())` and `validate` checks primary-slot bounds.
    pub fn finish_authenticated<F: NorFlash, H: SignatureHasher, V: ImageVerifier>(
        self,
        flash: &mut F,
        scratch: &mut [u8],
        hasher: &mut H,
        verifier: &mut V,
        validate: impl Fn(&ImageInfo, &BootTarget) -> bool,
    ) -> Result<(), Error<F::Error>> {
        if V::SCHEME.is_none() {
            return Err(Error::InvalidSignature);
        }
        self.finish_vectors(flash, scratch, hasher, verifier, validate)
    }

    /// Authenticate a non-vector payload image (`image_size >= 8`), check `probe` bytes with `accept`, then request a test upgrade.
    ///
    /// Rejects [`IntegrityOnly`]; `scratch` needs `max(IMAGE_HEADER_SIZE, H::HASH_SIZE, 2 + V::MAX_SIGNATURE_SIZE, probe.len, marker_buffer_len::<F>())`.
    pub fn finish_authenticated_payload<F: NorFlash, H: SignatureHasher, V: ImageVerifier>(
        self,
        flash: &mut F,
        scratch: &mut [u8],
        hasher: &mut H,
        verifier: &mut V,
        probe: PayloadProbe,
        accept: impl Fn(&ImageInfo, &[u8]) -> bool,
    ) -> Result<(), Error<F::Error>> {
        if F::READ_SIZE != 1 {
            return Err(Error::InvalidLayout);
        }
        if V::SCHEME.is_none() {
            return Err(Error::InvalidSignature);
        }
        if self.failed || self.written != self.length {
            return Err(Error::InvalidStatus);
        }
        let image = validate_authenticated_image_in_area(
            flash,
            self.offset,
            self.length,
            scratch,
            hasher,
            verifier,
        )?;
        read_payload_probe(flash, &image, probe, scratch)?;
        let bytes = scratch.get(..probe.len).ok_or(Error::BufferTooSmall)?;
        if !accept(&image, bytes) {
            return Err(Error::PolicyRejected);
        }
        request_upgrade(flash, self.layout, SwapType::Test, scratch)
    }

    fn finish_vectors<F: NorFlash, H: ImageHasher, V: ImageVerifier>(
        self,
        flash: &mut F,
        scratch: &mut [u8],
        hasher: &mut H,
        verifier: &mut V,
        validate: impl Fn(&ImageInfo, &BootTarget) -> bool,
    ) -> Result<(), Error<F::Error>> {
        if F::READ_SIZE != 1 {
            return Err(Error::InvalidLayout);
        }
        if self.failed || self.written != self.length {
            return Err(Error::InvalidStatus);
        }
        let image = validate_authenticated_image_in_area(
            flash,
            self.offset,
            self.length,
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
        request_upgrade(flash, self.layout, SwapType::Test, scratch)
    }
}

/// Exclusive secondary-slot image receiver holding a mutable flash borrow for the transfer.
pub struct StagedUpdate<'a, F: NorFlash> {
    flash: &'a mut F,
    receiver: UpdateReceiver,
}

impl<'a, F: NorFlash> StagedUpdate<'a, F> {
    /// Erase the secondary slot for an explicitly sized transfer, as [`UpdateReceiver::begin`].
    pub fn begin(
        flash: &'a mut F,
        layout: OffsetSwapLayout,
        length: usize,
        scratch: &mut [u8],
    ) -> Result<Self, Error<F::Error>> {
        let receiver = UpdateReceiver::begin(flash, layout, length, scratch)?;
        Ok(Self { flash, receiver })
    }

    /// Append bytes in order, as [`UpdateReceiver::write`].
    pub fn write(&mut self, bytes: &[u8], scratch: &mut [u8]) -> Result<(), Error<F::Error>> {
        self.receiver.write(self.flash, bytes, scratch)
    }

    /// Check integrity only and request a test upgrade, as [`UpdateReceiver::finish`].
    pub fn finish<H: ImageHasher>(
        self,
        scratch: &mut [u8],
        hasher: &mut H,
    ) -> Result<(), Error<F::Error>> {
        self.receiver.finish(self.flash, scratch, hasher)
    }

    /// Check integrity and board entry policy, then request a test upgrade, as [`UpdateReceiver::finish_with_validator`].
    pub fn finish_with_validator<H: ImageHasher>(
        self,
        scratch: &mut [u8],
        hasher: &mut H,
        validate: impl Fn(&ImageInfo, &BootTarget) -> bool,
    ) -> Result<(), Error<F::Error>> {
        self.receiver
            .finish_with_validator(self.flash, scratch, hasher, validate)
    }

    /// Authenticate the staged image and request a test upgrade, as [`UpdateReceiver::finish_authenticated`].
    pub fn finish_authenticated<H: SignatureHasher, V: ImageVerifier>(
        self,
        scratch: &mut [u8],
        hasher: &mut H,
        verifier: &mut V,
        validate: impl Fn(&ImageInfo, &BootTarget) -> bool,
    ) -> Result<(), Error<F::Error>> {
        self.receiver
            .finish_authenticated(self.flash, scratch, hasher, verifier, validate)
    }

    /// Authenticate a payload image, check its probe bytes, and request a test upgrade, as [`UpdateReceiver::finish_authenticated_payload`].
    pub fn finish_authenticated_payload<H: SignatureHasher, V: ImageVerifier>(
        self,
        scratch: &mut [u8],
        hasher: &mut H,
        verifier: &mut V,
        probe: PayloadProbe,
        accept: impl Fn(&ImageInfo, &[u8]) -> bool,
    ) -> Result<(), Error<F::Error>> {
        self.receiver
            .finish_authenticated_payload(self.flash, scratch, hasher, verifier, probe, accept)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authentication::{AuthenticationError, TLV_SIGNATURE_TYPE};
    use crate::image::{IMAGE_MAGIC, TLV_HASH_TYPE, TLV_INFO_MAGIC};
    use crate::integrity::Crc32Hasher;
    use crate::test_support::{FlashError, MemFlash, SECTOR, WRITE};
    use crate::trailer::Slot;
    use embedded_storage::nor_flash::{ErrorType, ReadNorFlash};
    use sha2::{Digest, Sha256};

    #[derive(Default)]
    struct TestSha256(Sha256);

    impl ImageHasher for TestSha256 {
        const HASH_SIZE: usize = 32;
        fn reset(&mut self) {
            self.0 = Sha256::new();
        }
        fn update(&mut self, bytes: &[u8]) {
            self.0.update(bytes);
        }
        fn finish(&mut self, output: &mut [u8]) -> Result<(), Error<core::convert::Infallible>> {
            let out = output
                .get_mut(..Self::HASH_SIZE)
                .ok_or(Error::BufferTooSmall)?;
            out.copy_from_slice(&core::mem::take(&mut self.0).finalize());
            Ok(())
        }
    }

    impl SignatureHasher for TestSha256 {}

    struct TestVerifier;

    impl ImageVerifier for TestVerifier {
        const SCHEME: Option<u16> = Some(1);
        const MAX_SIGNATURE_SIZE: usize = 32;
        fn verify(&mut self, digest: &[u8], sig: &[u8]) -> Result<(), AuthenticationError> {
            if sig.len() == digest.len() && sig.iter().zip(digest).all(|(&s, &d)| s == (d ^ 0xa5)) {
                Ok(())
            } else {
                Err(AuthenticationError::Rejected)
            }
        }
    }

    fn test_layout() -> OffsetSwapLayout {
        OffsetSwapLayout::new(
            Slot::new(0, SECTOR * 14),
            Slot::new((SECTOR * 14) as u32, SECTOR * 15),
            SECTOR,
            8,
            SECTOR * 6,
        )
    }

    fn crc_image(stack: u32, reset: u32) -> Vec<u8> {
        let mut bytes = vec![0u8; IMAGE_HEADER_SIZE + 12];
        bytes[0..4].copy_from_slice(&IMAGE_MAGIC.to_le_bytes());
        bytes[8..10].copy_from_slice(&(IMAGE_HEADER_SIZE as u16).to_le_bytes());
        bytes[12..16].copy_from_slice(&12u32.to_le_bytes());
        bytes[IMAGE_HEADER_SIZE..IMAGE_HEADER_SIZE + 4].copy_from_slice(&stack.to_le_bytes());
        bytes[IMAGE_HEADER_SIZE + 4..IMAGE_HEADER_SIZE + 8].copy_from_slice(&reset.to_le_bytes());
        let mut hasher = Crc32Hasher::default();
        hasher.update(&bytes);
        let mut digest = [0u8; 4];
        hasher.finish(&mut digest).unwrap();
        bytes.extend_from_slice(&TLV_INFO_MAGIC.to_le_bytes());
        bytes.extend_from_slice(&12u16.to_le_bytes());
        bytes.extend_from_slice(&[TLV_HASH_TYPE, 0, 4, 0]);
        bytes.extend_from_slice(&digest);
        bytes
    }

    fn sha_image(stack: u32, reset: u32) -> Vec<u8> {
        let mut bytes = vec![0u8; IMAGE_HEADER_SIZE + 12];
        bytes[0..4].copy_from_slice(&IMAGE_MAGIC.to_le_bytes());
        bytes[8..10].copy_from_slice(&(IMAGE_HEADER_SIZE as u16).to_le_bytes());
        bytes[12..16].copy_from_slice(&12u32.to_le_bytes());
        bytes[IMAGE_HEADER_SIZE..IMAGE_HEADER_SIZE + 4].copy_from_slice(&stack.to_le_bytes());
        bytes[IMAGE_HEADER_SIZE + 4..IMAGE_HEADER_SIZE + 8].copy_from_slice(&reset.to_le_bytes());
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        let sig = digest.map(|b| b ^ 0xa5);
        bytes.extend_from_slice(&TLV_INFO_MAGIC.to_le_bytes());
        bytes.extend_from_slice(&(4 + 4 + 32 + 4 + 2 + 32_u16).to_le_bytes());
        bytes.extend_from_slice(&[TLV_HASH_TYPE, 0, 32, 0]);
        bytes.extend_from_slice(&digest);
        bytes.extend_from_slice(&[TLV_SIGNATURE_TYPE, 0, 34, 0, 1, 0]);
        bytes.extend_from_slice(&sig);
        bytes
    }

    #[test]
    fn receiver_enforces_bounds_alignment_latch_and_policy_checks() {
        let layout = test_layout();
        let mut flash = MemFlash::<{ SECTOR * 30 }>::new();
        let mut scratch = [0u8; 96];

        assert_eq!(
            UpdateReceiver::begin(&mut flash, layout, 16, &mut scratch).err(),
            Some(Error::InvalidImage)
        );
        assert_eq!(
            UpdateReceiver::begin(&mut flash, layout, SECTOR * 9, &mut scratch).err(),
            Some(Error::InvalidImage)
        );

        struct WideReadFlash;
        impl ErrorType for WideReadFlash {
            type Error = FlashError;
        }
        impl ReadNorFlash for WideReadFlash {
            const READ_SIZE: usize = 2;
            fn read(&mut self, _: u32, _: &mut [u8]) -> Result<(), Self::Error> {
                unreachable!()
            }
            fn capacity(&self) -> usize {
                SECTOR * 30
            }
        }
        impl NorFlash for WideReadFlash {
            const WRITE_SIZE: usize = WRITE;
            const ERASE_SIZE: usize = SECTOR;
            fn erase(&mut self, _: u32, _: u32) -> Result<(), Self::Error> {
                unreachable!()
            }
            fn write(&mut self, _: u32, _: &[u8]) -> Result<(), Self::Error> {
                unreachable!()
            }
        }
        assert_eq!(
            UpdateReceiver::begin(&mut WideReadFlash, layout, 64, &mut scratch).err(),
            Some(Error::InvalidLayout)
        );

        let mut rx = UpdateReceiver::begin(&mut flash, layout, 64, &mut scratch).unwrap();
        assert_eq!(
            rx.write(&mut flash, &[], &mut scratch),
            Err(Error::InvalidImage)
        );
        assert_eq!(
            rx.write(&mut flash, &[0; WRITE], &mut scratch),
            Err(Error::InvalidStatus)
        );
        assert_eq!(
            rx.finish(&mut flash, &mut scratch, &mut Crc32Hasher::default()),
            Err(Error::InvalidStatus)
        );

        let mut rx = UpdateReceiver::begin(&mut flash, layout, 64, &mut scratch).unwrap();
        assert_eq!(
            rx.write(&mut flash, &[0; 68], &mut scratch),
            Err(Error::InvalidImage)
        );

        let mut rx = UpdateReceiver::begin(&mut flash, layout, 64, &mut scratch).unwrap();
        assert_eq!(
            rx.write(&mut flash, &[0; WRITE + 1], &mut scratch),
            Err(Error::InvalidImage)
        );

        let good = crc_image(0x2000_1000, 0x0800_0101);
        let mut staged = StagedUpdate::begin(&mut flash, layout, good.len(), &mut scratch).unwrap();
        staged.write(&good, &mut scratch).unwrap();
        staged
            .finish(&mut scratch, &mut Crc32Hasher::default())
            .unwrap();
        assert_eq!(
            update_state(&mut flash, layout, &mut scratch),
            Ok(UpdateState::PendingTest)
        );

        let mut flash = MemFlash::<{ SECTOR * 30 }>::new();
        let bad_vec = crc_image(0, 0x0800_0101);
        let mut staged =
            StagedUpdate::begin(&mut flash, layout, bad_vec.len(), &mut scratch).unwrap();
        staged.write(&bad_vec, &mut scratch).unwrap();
        assert_eq!(
            staged.finish_with_validator(&mut scratch, &mut Crc32Hasher::default(), |_, _| true),
            Err(Error::InvalidImage)
        );

        let mut staged = StagedUpdate::begin(&mut flash, layout, good.len(), &mut scratch).unwrap();
        staged.write(&good, &mut scratch).unwrap();
        assert_eq!(
            staged.finish_with_validator(&mut scratch, &mut Crc32Hasher::default(), |_, _| false),
            Err(Error::PolicyRejected)
        );

        let signed = sha_image(0x2000_1000, 0x0800_0101);
        let mut rx = UpdateReceiver::begin(&mut flash, layout, signed.len(), &mut scratch).unwrap();
        rx.write(&mut flash, &signed, &mut scratch).unwrap();
        assert_eq!(
            rx.finish_authenticated(
                &mut flash,
                &mut scratch,
                &mut TestSha256::default(),
                &mut IntegrityOnly,
                |_, _| true,
            ),
            Err(Error::InvalidSignature)
        );

        let mut rx = UpdateReceiver::begin(&mut flash, layout, signed.len(), &mut scratch).unwrap();
        rx.write(&mut flash, &signed, &mut scratch).unwrap();
        assert_eq!(
            rx.finish_authenticated_payload(
                &mut flash,
                &mut scratch,
                &mut TestSha256::default(),
                &mut IntegrityOnly,
                PayloadProbe { offset: 0, len: 4 },
                |_, _| true,
            ),
            Err(Error::InvalidSignature)
        );

        let mut rx = UpdateReceiver::begin(&mut flash, layout, signed.len(), &mut scratch).unwrap();
        rx.write(&mut flash, &signed, &mut scratch).unwrap();
        assert_eq!(
            rx.finish_authenticated_payload(
                &mut flash,
                &mut scratch,
                &mut TestSha256::default(),
                &mut TestVerifier,
                PayloadProbe { offset: 0, len: 4 },
                |_, _| false,
            ),
            Err(Error::PolicyRejected)
        );

        let rx = UpdateReceiver::begin(&mut flash, layout, signed.len(), &mut scratch).unwrap();
        assert_eq!(
            rx.finish_authenticated_payload(
                &mut flash,
                &mut scratch,
                &mut TestSha256::default(),
                &mut TestVerifier,
                PayloadProbe { offset: 0, len: 4 },
                |_, _| true,
            ),
            Err(Error::InvalidStatus)
        );
    }
}
