use booty::Error;
use booty::bootloader::image_format::{IMAGE_MAGIC, TLV_HASH_TYPE, TLV_INFO_MAGIC};
use booty::bootloader::{
    AuthenticationError, Crc32Hasher, ImageHasher, ImageVerifier, TLV_SIGNATURE_TYPE,
    prepare_authenticated_single_image_boot, prepare_single_image_boot,
};
use embedded_storage::nor_flash::{ErrorType, NorFlashError, NorFlashErrorKind, ReadNorFlash};

const IMAGE_OFFSET: usize = 16;
const HEADER_SIZE: usize = 32;
const PAYLOAD_SIZE: usize = 16;
const IMAGE_AREA_SIZE: usize = HEADER_SIZE + PAYLOAD_SIZE + 22;
const VECTOR: u32 = 0x0800_0030;
const RESET: u32 = VECTOR | 1;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
struct FlashError;

impl NorFlashError for FlashError {
    fn kind(&self) -> NorFlashErrorKind {
        NorFlashErrorKind::OutOfBounds
    }
}

// Read-only flash without `NorFlash` verifies single-image boot needs no write capability.
struct ReadOnlyFlash {
    bytes: [u8; 128],
}

impl ErrorType for ReadOnlyFlash {
    type Error = FlashError;
}

impl ReadNorFlash for ReadOnlyFlash {
    const READ_SIZE: usize = 1;

    fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
        let start = offset as usize;
        let end = start.checked_add(bytes.len()).ok_or(FlashError)?;
        if end > self.capacity() {
            return Err(FlashError);
        }
        let source = self.bytes.get(start..end).ok_or(FlashError)?;
        bytes.copy_from_slice(source);
        Ok(())
    }

    fn capacity(&self) -> usize {
        IMAGE_OFFSET + IMAGE_AREA_SIZE
    }
}

struct WideReadFlash;

impl ErrorType for WideReadFlash {
    type Error = FlashError;
}

impl ReadNorFlash for WideReadFlash {
    const READ_SIZE: usize = 8;

    fn read(&mut self, _: u32, _: &mut [u8]) -> Result<(), Self::Error> {
        panic!("unsupported driver must be rejected before any read")
    }

    fn capacity(&self) -> usize {
        128
    }
}

fn packaged_image(stack: u32, reset: u32, payload_size: u32) -> ReadOnlyFlash {
    let mut flash = ReadOnlyFlash { bytes: [0xff; 128] };
    let image = &mut flash.bytes[IMAGE_OFFSET..IMAGE_OFFSET + IMAGE_AREA_SIZE];
    image[..HEADER_SIZE].fill(0);
    image[0..4].copy_from_slice(&IMAGE_MAGIC.to_le_bytes());
    image[8..10].copy_from_slice(&(HEADER_SIZE as u16).to_le_bytes());
    image[12..16].copy_from_slice(&payload_size.to_le_bytes());
    image[HEADER_SIZE..HEADER_SIZE + 4].copy_from_slice(&stack.to_le_bytes());
    image[HEADER_SIZE + 4..HEADER_SIZE + 8].copy_from_slice(&reset.to_le_bytes());
    let mut hasher = Crc32Hasher::default();
    hasher.update(&image[..HEADER_SIZE + PAYLOAD_SIZE]);
    let mut hash = [0; 4];
    hasher.finish(&mut hash).unwrap();
    image[48..50].copy_from_slice(&TLV_INFO_MAGIC.to_le_bytes());
    image[50..52].copy_from_slice(&12_u16.to_le_bytes());
    image[52..56].copy_from_slice(&[TLV_HASH_TYPE, 0, 4, 0]);
    image[56..60].copy_from_slice(&hash);
    flash
}

fn prepare_with_policy(
    flash: &mut ReadOnlyFlash,
    area_size: usize,
    policy: impl Fn(&booty::bootloader::ImageInfo, &booty::bootloader::BootTarget) -> bool,
) -> Result<u32, Error<FlashError>> {
    let mut scratch = [0; 64];
    let mut hasher = Crc32Hasher::default();
    prepare_single_image_boot(
        flash,
        IMAGE_OFFSET as u32,
        area_size,
        &mut scratch,
        &mut hasher,
        policy,
    )
    .map(|prepared| prepared.target.reset_vector)
}

fn prepare(flash: &mut ReadOnlyFlash, area_size: usize) -> Result<u32, Error<FlashError>> {
    prepare_with_policy(flash, area_size, |_, _| true)
}

const TEST_SCHEME: u16 = 1;

struct TestVerifier {
    reject: bool,
}

impl ImageVerifier for TestVerifier {
    const SCHEME: Option<u16> = Some(TEST_SCHEME);
    const MAX_SIGNATURE_SIZE: usize = 4;

    fn verify(&mut self, digest: &[u8], signature: &[u8]) -> Result<(), AuthenticationError> {
        if !self.reject && digest == signature {
            Ok(())
        } else {
            Err(AuthenticationError::Rejected)
        }
    }
}

fn signed_image() -> ReadOnlyFlash {
    let mut flash = packaged_image(0x2000_1000, RESET, PAYLOAD_SIZE as u32);
    let image = &mut flash.bytes[IMAGE_OFFSET..];
    image[50..52].copy_from_slice(&22_u16.to_le_bytes());
    image[60..66].copy_from_slice(&[TLV_SIGNATURE_TYPE, 0, 6, 0, 1, 0]);
    image.copy_within(56..60, 66);
    flash
}

fn prepare_signed(flash: &mut ReadOnlyFlash, reject: bool) -> Result<u32, Error<FlashError>> {
    prepare_authenticated_single_image_boot(
        flash,
        IMAGE_OFFSET as u32,
        IMAGE_AREA_SIZE,
        &mut [0; 64],
        &mut Crc32Hasher::default(),
        &mut TestVerifier { reject },
        |_, _| true,
    )
    .map(|prepared| prepared.target.reset_vector)
}

#[test]
fn validates_single_image_on_read_only_flash() {
    let mut flash = packaged_image(0x2000_1000, RESET, PAYLOAD_SIZE as u32);
    assert_eq!(prepare(&mut flash, IMAGE_AREA_SIZE), Ok(RESET));
    assert!(
        flash.bytes[IMAGE_OFFSET + IMAGE_AREA_SIZE..]
            .iter()
            .all(|byte| *byte == 0xff)
    );
}

#[test]
fn rejects_corrupted_payload() {
    let mut flash = packaged_image(0x2000_1000, RESET, PAYLOAD_SIZE as u32);
    flash.bytes[IMAGE_OFFSET + HEADER_SIZE + 8] ^= 1;
    assert_eq!(
        prepare(&mut flash, IMAGE_AREA_SIZE),
        Err(Error::InvalidHash)
    );
}

#[test]
fn authenticated_read_only_boot_fails_closed() {
    assert_eq!(prepare_signed(&mut signed_image(), false), Ok(RESET));
    assert_eq!(
        prepare_signed(
            &mut packaged_image(0x2000_1000, RESET, PAYLOAD_SIZE as u32),
            false
        ),
        Err(Error::InvalidSignature)
    );
    let mut wrong_scheme = signed_image();
    wrong_scheme.bytes[IMAGE_OFFSET + 64] = 2;
    assert_eq!(
        prepare_signed(&mut wrong_scheme, false),
        Err(Error::InvalidSignature)
    );
    let mut altered_signature = signed_image();
    altered_signature.bytes[IMAGE_OFFSET + 66] ^= 1;
    assert_eq!(
        prepare_signed(&mut altered_signature, false),
        Err(Error::InvalidSignature)
    );
    assert_eq!(
        prepare_signed(&mut signed_image(), true),
        Err(Error::InvalidSignature)
    );
}

#[test]
fn rejects_malformed_vectors_even_when_hash_matches() {
    for (stack, reset) in [
        (0, RESET),
        (0x2000_1004, RESET),
        (0x2000_1000, RESET & !1),
        (0xffff_ffff, RESET),
    ] {
        let mut flash = packaged_image(stack, reset, PAYLOAD_SIZE as u32);
        assert_eq!(
            prepare(&mut flash, IMAGE_AREA_SIZE),
            Err(Error::InvalidImage)
        );
    }
}

#[test]
fn board_policy_rejects_reset_outside_payload() {
    let mut flash = packaged_image(0x2000_1000, 0x0800_0081, PAYLOAD_SIZE as u32);
    assert_eq!(prepare(&mut flash, IMAGE_AREA_SIZE), Ok(0x0800_0081));
    assert_eq!(
        prepare_with_policy(&mut flash, IMAGE_AREA_SIZE, |_, target| {
            let reset = target.reset_vector & !1;
            reset >= VECTOR && reset < VECTOR + PAYLOAD_SIZE as u32
        }),
        Err(Error::InvalidImage)
    );
}

#[test]
fn rejects_non_byte_addressable_flash_before_reading() {
    let mut flash = WideReadFlash;
    let mut scratch = [0; 64];
    let mut hasher = Crc32Hasher::default();
    assert_eq!(
        prepare_single_image_boot(
            &mut flash,
            IMAGE_OFFSET as u32,
            IMAGE_AREA_SIZE,
            &mut scratch,
            &mut hasher,
            |_, _| true,
        ),
        Err(Error::InvalidLayout)
    );
}

#[test]
fn rejects_out_of_bounds_area_and_payload() {
    let mut flash = packaged_image(0x2000_1000, RESET, PAYLOAD_SIZE as u32);
    assert_eq!(prepare(&mut flash, 113), Err(Error::InvalidLayout));
    assert_eq!(
        prepare(&mut flash, HEADER_SIZE - 1),
        Err(Error::InvalidLayout)
    );

    let mut oversized = packaged_image(0x2000_1000, RESET, 64);
    assert_eq!(
        prepare(&mut oversized, IMAGE_AREA_SIZE),
        Err(Error::InvalidImage)
    );

    let mut short_payload = packaged_image(0x2000_1000, RESET, 7);
    assert_eq!(
        prepare(&mut short_payload, IMAGE_AREA_SIZE),
        Err(Error::InvalidImage)
    );
}
