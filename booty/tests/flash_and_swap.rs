mod common;

use common::{TestSha256, TestVerifier, mock_signature};
use core::cell::Cell;

use booty::Error;
use booty::bootloader::image_format::{
    IMAGE_HEADER_SIZE, IMAGE_MAGIC, TLV_HASH_TYPE, TLV_INFO_MAGIC,
};
use booty::bootloader::low_level::{
    SectorStatus, mark_swap_type, read_sector_status, swap_using_offset,
};
use booty::bootloader::{
    Crc32Hasher, IntegrityOnly, OffsetSwapLayout, Slot, SlotWriter, SwapOutcome, SwapType,
    TLV_SIGNATURE_TYPE, WatchdogHasher, prepare_authenticated_single_image_boot,
    prepare_single_image_boot,
};
use embedded_storage::nor_flash::{
    ErrorType, NorFlash, NorFlashError, NorFlashErrorKind, ReadNorFlash, check_erase, check_read,
    check_write,
};
use sha2::{Digest, Sha256};

const SECTOR: usize = 32;
const WRITE: usize = 4;
const PRIMARY_SIZE: usize = SECTOR * 5;
const SECONDARY_SIZE: usize = SECTOR * 6;
const CAPACITY: usize = PRIMARY_SIZE + SECONDARY_SIZE;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum FlashError {
    Bounds,
    Align,
    Program,
    PowerLoss,
}

impl NorFlashError for FlashError {
    fn kind(&self) -> NorFlashErrorKind {
        match self {
            Self::Bounds => NorFlashErrorKind::OutOfBounds,
            Self::Align => NorFlashErrorKind::NotAligned,
            Self::Program | Self::PowerLoss => NorFlashErrorKind::Other,
        }
    }
}

struct SimFlash {
    bytes: [u8; CAPACITY],
    fail_on_mutation: Option<usize>,
    mutations: usize,
}

impl SimFlash {
    fn new() -> Self {
        Self {
            bytes: [0xff; CAPACITY],
            fail_on_mutation: None,
            mutations: 0,
        }
    }

    fn record_mutation(&mut self) -> Result<(), FlashError> {
        let current = self.mutations;
        self.mutations += 1;
        if self.fail_on_mutation == Some(current) {
            return Err(FlashError::PowerLoss);
        }
        Ok(())
    }
}

impl ErrorType for SimFlash {
    type Error = FlashError;
}

impl ReadNorFlash for SimFlash {
    const READ_SIZE: usize = 1;

    fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
        check_read(self, offset, bytes.len()).map_err(|_| FlashError::Bounds)?;
        bytes.copy_from_slice(&self.bytes[offset as usize..offset as usize + bytes.len()]);
        Ok(())
    }

    fn capacity(&self) -> usize {
        CAPACITY
    }
}

impl NorFlash for SimFlash {
    const WRITE_SIZE: usize = WRITE;
    const ERASE_SIZE: usize = SECTOR;

    fn erase(&mut self, from: u32, to: u32) -> Result<(), Self::Error> {
        check_erase(self, from, to).map_err(|_| FlashError::Align)?;
        self.record_mutation()?;
        self.bytes[from as usize..to as usize].fill(0xff);
        Ok(())
    }

    fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
        check_write(self, offset, bytes.len()).map_err(|_| FlashError::Align)?;
        self.record_mutation()?;
        for (i, &byte) in bytes.iter().enumerate() {
            let current = self.bytes[offset as usize + i];
            if byte | current != current {
                return Err(FlashError::Program);
            }
        }
        for (i, &byte) in bytes.iter().enumerate() {
            self.bytes[offset as usize + i] &= byte;
        }
        Ok(())
    }
}

fn signed_sha256_image(reset: u32) -> Vec<u8> {
    let payload_len = 16usize;
    let mut image = vec![0u8; IMAGE_HEADER_SIZE + payload_len];
    image[0..4].copy_from_slice(&IMAGE_MAGIC.to_le_bytes());
    image[8..10].copy_from_slice(&(IMAGE_HEADER_SIZE as u16).to_le_bytes());
    image[12..16].copy_from_slice(&(payload_len as u32).to_le_bytes());
    image[IMAGE_HEADER_SIZE..IMAGE_HEADER_SIZE + 4].copy_from_slice(&0x2000_2000_u32.to_le_bytes());
    image[IMAGE_HEADER_SIZE + 4..IMAGE_HEADER_SIZE + 8].copy_from_slice(&reset.to_le_bytes());
    let digest = Sha256::digest(&image);
    let tlv_len: u16 = 4 + 4 + 32 + 4 + 2 + 32;
    image.extend_from_slice(&TLV_INFO_MAGIC.to_le_bytes());
    image.extend_from_slice(&tlv_len.to_le_bytes());
    image.extend_from_slice(&[TLV_HASH_TYPE, 0, 32, 0]);
    image.extend_from_slice(&digest);
    image.extend_from_slice(&[TLV_SIGNATURE_TYPE, 0, 34, 0, 1, 0]);
    image.extend_from_slice(&mock_signature(digest.into()));
    image
}

#[test]
fn signed_writer_rejects_integrity_only_and_tampered_signatures_before_commit() {
    let mut image = signed_sha256_image(0x0800_0201);
    let mut flash = SimFlash::new();
    let mut scratch = [0; 64];
    let mut hasher = TestSha256::default();

    let mut writer = SlotWriter::begin(&mut flash, 0, PRIMARY_SIZE, image.len()).unwrap();
    writer.write(&image, &mut scratch).unwrap();
    assert_eq!(
        writer.finish_authenticated(&mut scratch, &mut hasher, &mut IntegrityOnly, |_, _| true),
        Err(Error::InvalidSignature)
    );
    assert_eq!(flash.bytes[..WRITE], [0xff; WRITE]);

    *image.last_mut().unwrap() ^= 1;
    let mut writer = SlotWriter::begin(&mut flash, 0, PRIMARY_SIZE, image.len()).unwrap();
    writer.write(&image, &mut scratch).unwrap();
    assert_eq!(
        writer.finish_authenticated(
            &mut scratch,
            &mut hasher,
            &mut TestVerifier::default(),
            |_, _| true
        ),
        Err(Error::InvalidSignature)
    );
    assert_eq!(flash.bytes[..WRITE], [0xff; WRITE]);
}

#[test]
fn slot_writer_authenticates_with_watchdog_and_blocks_partial_boot() {
    let image = signed_sha256_image(0x0800_0201);
    let mut flash = SimFlash::new();
    let mut scratch = [0u8; 64];
    let feeds = Cell::new(0usize);

    // Cut power before the final commit write; reset boot must reject partial flash.
    {
        let mut writer = SlotWriter::begin(&mut flash, 0, PRIMARY_SIZE, image.len()).unwrap();
        for chunk in image.chunks(2 * WRITE) {
            writer.write(chunk, &mut scratch).unwrap();
        }
    }
    assert_eq!(
        prepare_single_image_boot(
            &mut flash,
            0,
            PRIMARY_SIZE,
            &mut scratch,
            &mut Crc32Hasher::default(),
            |_, _| true,
        ),
        Err(Error::InvalidImage)
    );

    let mut writer = SlotWriter::begin(&mut flash, 0, PRIMARY_SIZE, image.len()).unwrap();
    for chunk in image.chunks(2 * WRITE) {
        writer.write(chunk, &mut scratch).unwrap();
    }
    let mut hasher = WatchdogHasher::new(TestSha256::default(), || feeds.set(feeds.get() + 1));
    writer
        .finish_authenticated(
            &mut scratch,
            &mut hasher,
            &mut TestVerifier::default(),
            |_, _| true,
        )
        .unwrap();
    assert!(feeds.get() >= 3);

    let prepared = prepare_authenticated_single_image_boot(
        &mut flash,
        0,
        PRIMARY_SIZE,
        &mut scratch,
        &mut hasher,
        &mut TestVerifier::default(),
        |_, _| true,
    )
    .unwrap();
    assert_eq!(prepared.target().reset_vector, 0x0800_0201);
}

#[test]
fn offset_swap_recovers_from_power_loss_at_every_mutation() {
    let layout = OffsetSwapLayout::new(
        Slot::new(0, PRIMARY_SIZE),
        Slot::new(PRIMARY_SIZE as u32, SECONDARY_SIZE),
        SECTOR,
        3,
        SECTOR * 2,
    );

    let make_flash = || {
        let mut flash = SimFlash::new();
        for sector in 0..3 {
            let p_fill = 0x10 + sector as u8;
            let s_fill = 0x80 + sector as u8;
            flash.bytes[sector * SECTOR..(sector + 1) * SECTOR].fill(p_fill);
            flash.bytes[PRIMARY_SIZE + (sector + 1) * SECTOR..PRIMARY_SIZE + (sector + 2) * SECTOR]
                .fill(s_fill);
        }
        flash
    };

    let mut baseline = make_flash();
    let mut buf = [0u8; SECTOR];
    assert_eq!(
        swap_using_offset(&mut baseline, layout, &mut buf),
        Ok(SwapOutcome {
            sectors_completed: 3
        })
    );
    let total_mutations = baseline.mutations;
    assert!(total_mutations > 6);

    for cut_at in 0..total_mutations {
        let mut flash = make_flash();
        flash.fail_on_mutation = Some(cut_at);
        let err = swap_using_offset(&mut flash, layout, &mut buf);
        assert_eq!(err, Err(Error::Flash(FlashError::PowerLoss)));

        flash.fail_on_mutation = None;
        let outcome = swap_using_offset(&mut flash, layout, &mut buf).unwrap();
        assert_eq!(
            outcome,
            SwapOutcome {
                sectors_completed: 3
            }
        );
        for sector in 0..3 {
            assert_eq!(
                read_sector_status(&mut flash, layout, sector, &mut buf),
                Ok(SectorStatus::Complete)
            );
            assert!(
                flash.bytes[sector * SECTOR..(sector + 1) * SECTOR]
                    .iter()
                    .all(|&b| b == 0x80 + sector as u8)
            );
            assert!(
                flash.bytes[PRIMARY_SIZE + sector * SECTOR..PRIMARY_SIZE + (sector + 1) * SECTOR]
                    .iter()
                    .all(|&b| b == 0x10 + sector as u8)
            );
        }
    }

    let mut flash = SimFlash::new();
    let trailer = layout.primary_trailer_with_status::<SimFlash>().unwrap();
    mark_swap_type(&mut flash, trailer, SwapType::Test, &mut buf).unwrap();
}
