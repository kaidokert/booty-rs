//! Transport-independent single-slot overwrite with deferred first-unit commit.

use embedded_storage::nor_flash::NorFlash;

use crate::addr::{add_addr, copy_prefix, prefix, prefix_mut};
use crate::authentication::{ImageVerifier, IntegrityOnly};
use crate::boot::SingleImage;
use crate::image::{
    BootTarget, IMAGE_HEADER_SIZE, ImageHasher, ImageInfo, SignatureHasher, TLV_ENTRY_SIZE,
    TLV_INFO_SIZE,
};
use crate::{ERASED, Error};

/// Maximum flash write unit held back until validation succeeds.
pub const MAX_COMMIT_UNIT: usize = IMAGE_HEADER_SIZE;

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

/// Sequential single-slot overwrite that programs the first write unit last.
pub struct SlotWriter<'a, F: NorFlash> {
    flash: &'a mut F,
    offset: u32,
    length: usize,
    written: usize,
    failed: bool,
    commit: [u8; MAX_COMMIT_UNIT],
}

impl<'a, F: NorFlash> SlotWriter<'a, F> {
    /// Erase the erase-aligned pages covering `length` bytes inside `[offset, offset + size)` without rollback.
    ///
    /// Requires byte reads, erased bytes of `0xFF`, and erase pages divisible by `WRITE_SIZE <= MAX_COMMIT_UNIT`.
    pub fn begin(
        flash: &'a mut F,
        offset: u32,
        size: usize,
        length: usize,
    ) -> Result<Self, Error<F::Error>> {
        let slot_end =
            usize::try_from(add_addr(offset, size)?).map_err(|_| Error::InvalidLayout)?;
        let offset_usize = usize::try_from(offset).map_err(|_| Error::InvalidLayout)?;
        if F::READ_SIZE != 1
            || F::WRITE_SIZE == 0
            || F::WRITE_SIZE > MAX_COMMIT_UNIT
            || F::ERASE_SIZE == 0
            || !F::ERASE_SIZE.is_multiple_of(F::WRITE_SIZE)
            || slot_end > flash.capacity()
            || !offset_usize.is_multiple_of(F::ERASE_SIZE)
            || !size.is_multiple_of(F::ERASE_SIZE)
        {
            return Err(Error::InvalidLayout);
        }
        let erase = length
            .checked_next_multiple_of(F::ERASE_SIZE)
            .ok_or(Error::InvalidImage)?;
        // Minimum header, vector pair, and hash TLV framing.
        if length < IMAGE_HEADER_SIZE + 8 + TLV_INFO_SIZE + TLV_ENTRY_SIZE || erase > size {
            return Err(Error::InvalidImage);
        }
        // Invalidate the old header first regardless of multi-page driver erase order.
        let end = add_addr(offset, erase)?;
        let mut page = offset;
        while page < end {
            let next = add_addr(page, F::ERASE_SIZE)?;
            flash.erase(page, next).map_err(Error::Flash)?;
            page = next;
        }
        Ok(Self {
            flash,
            offset,
            length,
            written: 0,
            failed: false,
            commit: [ERASED; MAX_COMMIT_UNIT],
        })
    }

    /// Append bytes in order; non-final chunks must be `WRITE_SIZE`-aligned and any write error latches the writer.
    ///
    /// A partial final chunk is padded with `0xFF` in `scratch` (at least `WRITE_SIZE` bytes).
    pub fn write(&mut self, bytes: &[u8], scratch: &mut [u8]) -> Result<(), Error<F::Error>> {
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
        // Chunks are write-aligned and `length >= WRITE_SIZE`, so chunk 0 covers the commit unit.
        let skip = if self.written == 0 {
            copy_prefix(&mut self.commit, prefix(bytes, F::WRITE_SIZE)?)?;
            F::WRITE_SIZE
        } else {
            0
        };
        let body = bytes.get(skip..).ok_or(Error::InvalidImage)?;
        let at = add_addr(add_addr(self.offset, self.written)?, skip)?;
        write_chunk(self.flash, at, body, scratch)?;
        self.written = end;
        self.failed = false;
        Ok(())
    }

    /// Check integrity and board policy, then program the withheld first write unit.
    ///
    /// Accepts unsigned images; uses the scratch requirements of [`crate::bootloader::prepare_single_image_boot`].
    pub fn finish<H: ImageHasher>(
        self,
        scratch: &mut [u8],
        hasher: &mut H,
        validate: impl Fn(&ImageInfo, &BootTarget) -> bool,
    ) -> Result<(), Error<F::Error>> {
        self.commit_image(scratch, hasher, &mut IntegrityOnly, validate)
    }

    /// Check digest, signature, and board policy before programming the withheld first write unit.
    ///
    /// Rejects [`IntegrityOnly`]; uses the scratch requirements of [`crate::bootloader::prepare_authenticated_single_image_boot`].
    pub fn finish_authenticated<H: SignatureHasher, V: ImageVerifier>(
        self,
        scratch: &mut [u8],
        hasher: &mut H,
        verifier: &mut V,
        validate: impl Fn(&ImageInfo, &BootTarget) -> bool,
    ) -> Result<(), Error<F::Error>> {
        if V::SCHEME.is_none() {
            return Err(Error::InvalidSignature);
        }
        self.commit_image(scratch, hasher, verifier, validate)
    }

    fn commit_image<H: ImageHasher, V: ImageVerifier>(
        self,
        scratch: &mut [u8],
        hasher: &mut H,
        verifier: &mut V,
        validate: impl Fn(&ImageInfo, &BootTarget) -> bool,
    ) -> Result<(), Error<F::Error>> {
        if self.failed || self.written != self.length {
            return Err(Error::InvalidStatus);
        }
        let commit = prefix(&self.commit, F::WRITE_SIZE)?;
        SingleImage {
            flash: self.flash,
            offset: self.offset,
            commit,
        }
        .check(self.length, scratch, hasher, verifier, validate)?;
        self.flash
            .write(self.offset, commit)
            .map_err(Error::Flash)?;
        let stored = prefix_mut(scratch, F::WRITE_SIZE)?;
        self.flash.read(self.offset, stored).map_err(Error::Flash)?;
        if stored != commit {
            return Err(Error::InvalidImage);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authentication::{AuthenticationError, TLV_SIGNATURE_TYPE};
    use crate::boot::{prepare_authenticated_single_image_boot, prepare_single_image_boot};
    use crate::image::{IMAGE_MAGIC, TLV_HASH_TYPE, TLV_INFO_MAGIC};
    use crate::integrity::Crc32Hasher;
    use crate::test_support::{FlashError, MemFlash, SECTOR, WRITE};
    use embedded_storage::nor_flash::{ErrorType, ReadNorFlash};

    fn signed_crc_image(payload_len: usize, with_sig: bool) -> Vec<u8> {
        let mut bytes = vec![0u8; IMAGE_HEADER_SIZE + payload_len];
        bytes[0..4].copy_from_slice(&IMAGE_MAGIC.to_le_bytes());
        bytes[8..10].copy_from_slice(&(IMAGE_HEADER_SIZE as u16).to_le_bytes());
        bytes[12..16].copy_from_slice(&(payload_len as u32).to_le_bytes());
        bytes[IMAGE_HEADER_SIZE..IMAGE_HEADER_SIZE + 4]
            .copy_from_slice(&0x2000_1000_u32.to_le_bytes());
        bytes[IMAGE_HEADER_SIZE + 4..IMAGE_HEADER_SIZE + 8]
            .copy_from_slice(&0x0800_0101_u32.to_le_bytes());
        let mut hasher = Crc32Hasher::default();
        hasher.update(&bytes);
        let mut hash = [0u8; 4];
        hasher.finish(&mut hash).unwrap();
        let tlv_len: u16 = if with_sig { 22 } else { 12 };
        bytes.extend_from_slice(&TLV_INFO_MAGIC.to_le_bytes());
        bytes.extend_from_slice(&tlv_len.to_le_bytes());
        bytes.extend_from_slice(&[TLV_HASH_TYPE, 0, 4, 0]);
        bytes.extend_from_slice(&hash);
        if with_sig {
            bytes.extend_from_slice(&[TLV_SIGNATURE_TYPE, 0, 6, 0, 1, 0]);
            bytes.extend_from_slice(&hash);
        }
        bytes
    }

    #[derive(Default)]
    struct TestSigHasher(Crc32Hasher);

    impl ImageHasher for TestSigHasher {
        const HASH_SIZE: usize = 4;
        fn reset(&mut self) {
            self.0.reset();
        }
        fn update(&mut self, bytes: &[u8]) {
            self.0.update(bytes);
        }
        fn finish(&mut self, output: &mut [u8]) -> Result<(), Error<core::convert::Infallible>> {
            self.0.finish(output)
        }
    }

    impl SignatureHasher for TestSigHasher {}

    struct TestVerifier;

    impl ImageVerifier for TestVerifier {
        const SCHEME: Option<u16> = Some(1);
        const MAX_SIGNATURE_SIZE: usize = 4;
        fn verify(&mut self, digest: &[u8], signature: &[u8]) -> Result<(), AuthenticationError> {
            if digest == signature {
                Ok(())
            } else {
                Err(AuthenticationError::Rejected)
            }
        }
    }

    #[test]
    fn first_unit_is_withheld_until_finish_commits_it() {
        let mut flash = MemFlash::<{ 8 * SECTOR }>::new();
        flash.bytes.fill(0);
        let image = signed_crc_image(15, false);
        {
            let mut writer =
                SlotWriter::begin(&mut flash, SECTOR as u32, 6 * SECTOR, image.len()).unwrap();
            let mut scratch = [0; WRITE];
            for chunk in image.chunks(2 * WRITE) {
                writer.write(chunk, &mut scratch).unwrap();
            }
        }
        let erased_end = SECTOR + image.len().next_multiple_of(SECTOR);
        assert!(
            flash.bytes[SECTOR + image.len()..erased_end]
                .iter()
                .all(|b| *b == ERASED)
        );
        assert!(flash.bytes[erased_end..].iter().all(|b| *b == 0));
        assert!(flash.bytes[..SECTOR].iter().all(|b| *b == 0));
        assert_eq!(flash.bytes[SECTOR..SECTOR + WRITE], [ERASED; WRITE]);
        assert_eq!(
            flash.bytes[SECTOR + WRITE..SECTOR + image.len()],
            image[WRITE..]
        );

        let mut writer =
            SlotWriter::begin(&mut flash, SECTOR as u32, 6 * SECTOR, image.len()).unwrap();
        let mut scratch = [0; 64];
        for chunk in image.chunks(2 * WRITE) {
            writer.write(chunk, &mut scratch).unwrap();
        }
        writer
            .finish(&mut scratch, &mut Crc32Hasher::default(), |_, _| true)
            .unwrap();
        assert_eq!(flash.bytes[SECTOR..SECTOR + image.len()], image[..]);
        let prepared = prepare_single_image_boot(
            &mut flash,
            SECTOR as u32,
            image.len(),
            &mut scratch,
            &mut Crc32Hasher::default(),
            |_, _| true,
        )
        .unwrap();
        assert_eq!(prepared.target().reset_vector, 0x0800_0101);
    }

    #[test]
    fn finish_authenticated_commits_valid_and_rejects_integrity_only() {
        let mut flash = MemFlash::<{ 8 * SECTOR }>::new();
        let image = signed_crc_image(16, true);
        let mut scratch = [0; 64];

        let mut writer = SlotWriter::begin(&mut flash, 0, 8 * SECTOR, image.len()).unwrap();
        writer.write(&image, &mut scratch).unwrap();
        assert_eq!(
            writer.finish_authenticated(
                &mut scratch,
                &mut TestSigHasher::default(),
                &mut IntegrityOnly,
                |_, _| true,
            ),
            Err(Error::InvalidSignature)
        );
        assert_eq!(flash.bytes[..WRITE], [ERASED; WRITE]);

        let mut writer = SlotWriter::begin(&mut flash, 0, 8 * SECTOR, image.len()).unwrap();
        writer.write(&image, &mut scratch).unwrap();
        writer
            .finish_authenticated(
                &mut scratch,
                &mut TestSigHasher::default(),
                &mut TestVerifier,
                |_, _| true,
            )
            .unwrap();
        let prepared = prepare_authenticated_single_image_boot(
            &mut flash,
            0,
            image.len(),
            &mut scratch,
            &mut TestSigHasher::default(),
            &mut TestVerifier,
            |_, _| true,
        )
        .unwrap();
        assert_eq!(prepared.target().reset_vector, 0x0800_0101);
    }

    #[test]
    fn incomplete_or_failed_transfers_cannot_commit() {
        let mut flash = MemFlash::<64>::new();
        for fail in [false, true] {
            let mut writer = SlotWriter::begin(&mut flash, 0, 64, 63).unwrap();
            writer.write(&[0; WRITE], &mut []).unwrap();
            if fail {
                assert_eq!(
                    writer.write(&[0; 63 - WRITE], &mut []),
                    Err(Error::BufferTooSmall)
                );
            }
            assert_eq!(
                writer.finish(&mut [0; 32], &mut Crc32Hasher::default(), |_, _| true),
                Err(Error::InvalidStatus)
            );
            assert_eq!(flash.bytes, [ERASED; 64]);
        }
    }

    #[test]
    fn misaligned_chunks_bad_geometry_and_readback_mismatch_are_rejected() {
        let mut flash = MemFlash::<{ 8 * SECTOR }>::new();
        flash.bytes.fill(0);
        let mut scratch = [0; WRITE];
        assert_eq!(
            SlotWriter::begin(&mut flash, SECTOR as u32, 8 * SECTOR, 64).err(),
            Some(Error::InvalidLayout)
        );
        assert_eq!(
            SlotWriter::begin(&mut flash, 1, 4 * SECTOR, 64).err(),
            Some(Error::InvalidLayout)
        );
        assert_eq!(
            SlotWriter::begin(&mut flash, 0, 4 * SECTOR, 4 * SECTOR + 1).err(),
            Some(Error::InvalidImage)
        );
        assert_eq!(
            SlotWriter::begin(&mut flash, 0, 4 * SECTOR, WRITE - 1).err(),
            Some(Error::InvalidImage)
        );
        assert_eq!(flash.bytes, [0; 8 * SECTOR]);

        let mut writer = SlotWriter::begin(&mut flash, 0, 4 * SECTOR, 64).unwrap();
        assert_eq!(writer.write(&[], &mut scratch), Err(Error::InvalidImage));
        assert_eq!(
            writer.write(&[0; WRITE], &mut scratch),
            Err(Error::InvalidStatus)
        );

        let mut writer = SlotWriter::begin(&mut flash, 0, 4 * SECTOR, 64).unwrap();
        assert_eq!(
            writer.write(&[0; WRITE + 1], &mut scratch),
            Err(Error::InvalidImage)
        );

        struct CorruptReadbackFlash {
            inner: MemFlash<128>,
        }
        impl ErrorType for CorruptReadbackFlash {
            type Error = FlashError;
        }
        impl ReadNorFlash for CorruptReadbackFlash {
            const READ_SIZE: usize = 1;
            fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
                self.inner.read(offset, bytes)?;
                if offset == 0 && bytes.len() == WRITE {
                    bytes[0] ^= 1;
                }
                Ok(())
            }
            fn capacity(&self) -> usize {
                self.inner.capacity()
            }
        }
        impl NorFlash for CorruptReadbackFlash {
            const WRITE_SIZE: usize = WRITE;
            const ERASE_SIZE: usize = SECTOR;
            fn erase(&mut self, from: u32, to: u32) -> Result<(), Self::Error> {
                self.inner.erase(from, to)
            }
            fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
                self.inner.write(offset, bytes)
            }
        }

        let image = signed_crc_image(16, false);
        let mut corrupt = CorruptReadbackFlash {
            inner: MemFlash::<128>::new(),
        };
        let mut big_scratch = [0; 64];
        let mut writer = SlotWriter::begin(&mut corrupt, 0, 128, image.len()).unwrap();
        writer.write(&image, &mut big_scratch).unwrap();
        assert_eq!(
            writer.finish(&mut big_scratch, &mut Crc32Hasher::default(), |_, _| true),
            Err(Error::InvalidImage)
        );

        // Verification failure during finish must leave the commit unit erased.
        let mut bad_image = signed_crc_image(16, false);
        bad_image[IMAGE_HEADER_SIZE + 8] ^= 1;
        let mut flash = MemFlash::<128>::new();
        let mut writer = SlotWriter::begin(&mut flash, 0, 128, bad_image.len()).unwrap();
        writer.write(&bad_image, &mut big_scratch).unwrap();
        assert_eq!(
            writer.finish(&mut big_scratch, &mut Crc32Hasher::default(), |_, _| true),
            Err(Error::InvalidHash)
        );
        assert_eq!(flash.bytes[..WRITE], [ERASED; WRITE]);

        // Unaligned slot size and write past declared length are rejected.
        let mut flash = MemFlash::<128>::new();
        assert_eq!(
            SlotWriter::begin(&mut flash, 0, SECTOR + 1, 64).err(),
            Some(Error::InvalidLayout)
        );
        let mut writer = SlotWriter::begin(&mut flash, 0, 128, 64).unwrap();
        assert_eq!(
            writer.write(&[0; 68], &mut big_scratch),
            Err(Error::InvalidImage)
        );

        // Bad flash geometry constants are rejected before erasing.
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
                128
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
            SlotWriter::begin(&mut BadFlash::<2, 4, 16>, 0, 64, 64).err(),
            Some(Error::InvalidLayout)
        );
        assert_eq!(
            SlotWriter::begin(&mut BadFlash::<1, 0, 16>, 0, 64, 64).err(),
            Some(Error::InvalidLayout)
        );
        assert_eq!(
            SlotWriter::begin(&mut BadFlash::<1, 64, 64>, 0, 64, 64).err(),
            Some(Error::InvalidLayout)
        );
        assert_eq!(
            SlotWriter::begin(&mut BadFlash::<1, 4, 0>, 0, 64, 64).err(),
            Some(Error::InvalidLayout)
        );
        assert_eq!(
            SlotWriter::begin(&mut BadFlash::<1, 4, 10>, 0, 60, 60).err(),
            Some(Error::InvalidLayout)
        );
    }
}
