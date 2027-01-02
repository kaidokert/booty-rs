mod common;

use booty::Error;
use booty::app::{
    OffsetSwapLayout, Slot, StagedUpdate, SwapType, UpdateState, confirm_image, request_upgrade,
    update_state,
};
use booty::bootloader::image_format::{
    IMAGE_HEADER_SIZE, IMAGE_MAGIC, TLV_HASH_TYPE, TLV_INFO_MAGIC,
};
use booty::bootloader::{
    BootAction, IntegrityOnly, RamDestination, TLV_SIGNATURE_TYPE, prepare_authenticated_ram_boot,
};
use common::{TestSha256, TestVerifier, mock_signature};
use embedded_storage::nor_flash::{
    ErrorType, NorFlash, NorFlashError, NorFlashErrorKind, ReadNorFlash, check_erase, check_read,
    check_write,
};
use sha2::{Digest, Sha256};

const SECTOR: usize = 64;
const WRITE: usize = 4;
const SECTOR_COUNT: usize = 3;
const TRAILER_SIZE: usize = SECTOR;
const PRIMARY_SIZE: usize = (SECTOR_COUNT + 1) * SECTOR;
const SECONDARY_SIZE: usize = (SECTOR_COUNT + 2) * SECTOR;
const CAPACITY: usize = PRIMARY_SIZE + SECONDARY_SIZE;

const RAM_BASE: u32 = 0x2000_0000;
const RAM_SP: u32 = 0x2000_8000;
const RAM_RESET_V1: u32 = 0x2000_0011;
const RAM_RESET_V2: u32 = 0x2000_0021;
const RAM_RESET_V3: u32 = 0x2000_0031;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum FlashError {
    Bounds,
    Align,
    Program,
    ReadFault,
}

impl NorFlashError for FlashError {
    fn kind(&self) -> NorFlashErrorKind {
        match self {
            Self::Bounds => NorFlashErrorKind::OutOfBounds,
            Self::Align => NorFlashErrorKind::NotAligned,
            Self::Program | Self::ReadFault => NorFlashErrorKind::Other,
        }
    }
}

#[derive(Clone, Copy)]
enum PayloadReadFault {
    None,
    FlipByte,
    PartialThenError,
    SwapImageAfterCopy,
}

struct SimFlash {
    bytes: [u8; CAPACITY],
    fault: PayloadReadFault,
    replacement: Option<Vec<u8>>,
    payload_reads: usize,
}

impl SimFlash {
    fn new() -> Self {
        Self {
            bytes: [0xff; CAPACITY],
            fault: PayloadReadFault::None,
            replacement: None,
            payload_reads: 0,
        }
    }

    fn program_erased(&mut self, offset: u32, bytes: &[u8]) {
        let off = offset as usize;
        self.bytes[off..off + bytes.len()].copy_from_slice(bytes);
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
        // Trigger TOCTOU or partial-read faults only on the RAM load read after pass-1 validation.
        if offset == IMAGE_HEADER_SIZE as u32 && bytes.len() == 24 {
            self.payload_reads += 1;
            if self.payload_reads == 1 {
                match self.fault {
                    PayloadReadFault::None => {}
                    PayloadReadFault::FlipByte => bytes[12] ^= 1,
                    PayloadReadFault::PartialThenError => {
                        bytes[..8].fill(0x5a);
                        return Err(FlashError::ReadFault);
                    }
                    PayloadReadFault::SwapImageAfterCopy => {
                        if let Some(alt) = self.replacement.as_deref() {
                            self.bytes[..alt.len()].copy_from_slice(alt);
                        }
                    }
                }
            }
        }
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
        self.bytes[from as usize..to as usize].fill(0xff);
        Ok(())
    }

    fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
        check_write(self, offset, bytes.len()).map_err(|_| FlashError::Align)?;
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
        CAPACITY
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

fn layout() -> OffsetSwapLayout {
    OffsetSwapLayout::new(
        Slot::new(0, PRIMARY_SIZE),
        Slot::new(PRIMARY_SIZE as u32, SECONDARY_SIZE),
        SECTOR,
        SECTOR_COUNT,
        TRAILER_SIZE,
    )
}

fn ram_image_with_vectors(
    version_major: u8,
    load_addr: u32,
    stack: u32,
    reset: u32,
    body: &[u8],
) -> Vec<u8> {
    let payload_len = 8 + body.len();
    let mut image = vec![0u8; IMAGE_HEADER_SIZE + payload_len];
    image[0..4].copy_from_slice(&IMAGE_MAGIC.to_le_bytes());
    image[4..8].copy_from_slice(&load_addr.to_le_bytes());
    image[8..10].copy_from_slice(&(IMAGE_HEADER_SIZE as u16).to_le_bytes());
    image[12..16].copy_from_slice(&(payload_len as u32).to_le_bytes());
    image[20] = version_major;
    image[IMAGE_HEADER_SIZE..IMAGE_HEADER_SIZE + 4].copy_from_slice(&stack.to_le_bytes());
    image[IMAGE_HEADER_SIZE + 4..IMAGE_HEADER_SIZE + 8].copy_from_slice(&reset.to_le_bytes());
    image[IMAGE_HEADER_SIZE + 8..].copy_from_slice(body);
    let digest: [u8; 32] = Sha256::digest(&image).into();
    let sig = mock_signature(digest);
    let tlv_len: u16 = 4 + 4 + 32 + 4 + 2 + 32;
    image.extend_from_slice(&TLV_INFO_MAGIC.to_le_bytes());
    image.extend_from_slice(&tlv_len.to_le_bytes());
    image.extend_from_slice(&[TLV_HASH_TYPE, 0, 32, 0]);
    image.extend_from_slice(&digest);
    image.extend_from_slice(&[TLV_SIGNATURE_TYPE, 0, 34, 0, 1, 0]);
    image.extend_from_slice(&sig);
    image
}

fn ram_image(version_major: u8, load_addr: u32, reset: u32, body: &[u8]) -> Vec<u8> {
    ram_image_with_vectors(version_major, load_addr, RAM_SP, reset, body)
}

#[test]
fn ram_boot_loads_verifies_swaps_reverts_and_rejects_invalid_inputs() {
    let l = layout();
    let v1 = ram_image(1, RAM_BASE, RAM_RESET_V1, b"ram-v1-payload!!");
    let v2 = ram_image(2, RAM_BASE, RAM_RESET_V2, b"ram-v2-payload!!");
    let v3 = ram_image(3, RAM_BASE, RAM_RESET_V3, b"ram-v3-payload!!");
    let wrong_addr = ram_image(4, RAM_BASE + 0x1000, RAM_RESET_V2, b"wrong-load-addr!");

    let mut flash = SimFlash::new();
    let mut buf = [0u8; 128];
    let mut ram = [0xaa; 64];
    flash.program_erased(0, &v1);

    assert_eq!(
        prepare_authenticated_ram_boot(
            &mut flash,
            l,
            &mut buf,
            &mut TestSha256::default(),
            &mut IntegrityOnly,
            RamDestination {
                base: RAM_BASE,
                ram: &mut ram,
            },
            |_, _| true,
        ),
        Err(Error::InvalidSignature)
    );
    assert_eq!(ram, [0xaa; 64]);

    assert_eq!(
        prepare_authenticated_ram_boot(
            &mut WideReadFlash,
            l,
            &mut buf,
            &mut TestSha256::default(),
            &mut TestVerifier::default(),
            RamDestination {
                base: RAM_BASE,
                ram: &mut ram,
            },
            |_, _| true,
        ),
        Err(Error::InvalidLayout)
    );

    assert_eq!(
        prepare_authenticated_ram_boot(
            &mut flash,
            l,
            &mut buf,
            &mut TestSha256::default(),
            &mut TestVerifier::default(),
            RamDestination {
                base: u32::MAX - 16,
                ram: &mut ram,
            },
            |_, _| true,
        ),
        Err(Error::InvalidLayout)
    );

    assert_eq!(
        prepare_authenticated_ram_boot(
            &mut flash,
            l,
            &mut buf,
            &mut TestSha256::default(),
            &mut TestVerifier::default(),
            RamDestination {
                base: RAM_BASE + 0x1000,
                ram: &mut ram,
            },
            |_, _| true,
        ),
        Err(Error::PolicyRejected)
    );

    assert_eq!(
        prepare_authenticated_ram_boot(
            &mut flash,
            l,
            &mut buf,
            &mut TestSha256::default(),
            &mut TestVerifier::default(),
            RamDestination {
                base: RAM_BASE,
                ram: &mut ram,
            },
            |_, _| false,
        ),
        Err(Error::PolicyRejected)
    );

    let prepared = prepare_authenticated_ram_boot(
        &mut flash,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        RamDestination {
            base: RAM_BASE,
            ram: &mut ram,
        },
        |_, target| target.vector_table == RAM_BASE,
    )
    .unwrap();
    assert_eq!(prepared.action(), BootAction::BootPrimary);
    assert_eq!(prepared.image().header.version.major, 1);
    assert_eq!(prepared.target().vector_table, RAM_BASE);
    assert_eq!(prepared.target().reset_vector, RAM_RESET_V1);
    assert_eq!(prepared.swap_outcome(), None);
    assert_eq!(&ram[8..24], b"ram-v1-payload!!");

    let mut staged = StagedUpdate::begin(&mut flash, l, wrong_addr.len(), &mut buf).unwrap();
    staged.write(&wrong_addr, &mut buf).unwrap();
    staged
        .finish_authenticated(
            &mut buf,
            &mut TestSha256::default(),
            &mut TestVerifier::default(),
            |_, _| true,
        )
        .unwrap();
    let kept = prepare_authenticated_ram_boot(
        &mut flash,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        RamDestination {
            base: RAM_BASE,
            ram: &mut ram,
        },
        |_, _| true,
    )
    .unwrap();
    assert_eq!(kept.action(), BootAction::BootPrimary);
    assert_eq!(kept.image().header.version.major, 1);

    let mut staged = StagedUpdate::begin(&mut flash, l, v2.len(), &mut buf).unwrap();
    staged.write(&v2, &mut buf).unwrap();
    staged
        .finish_authenticated(
            &mut buf,
            &mut TestSha256::default(),
            &mut TestVerifier::default(),
            |_, _| true,
        )
        .unwrap();
    let swapped = prepare_authenticated_ram_boot(
        &mut flash,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        RamDestination {
            base: RAM_BASE,
            ram: &mut ram,
        },
        |image, target| {
            image.offset == l.primary.offset
                && target.image_base == l.primary.offset
                && target.vector_table == RAM_BASE
        },
    )
    .unwrap();
    assert_eq!(swapped.action(), BootAction::SwapTest);
    assert_eq!(swapped.image().header.version.major, 2);
    assert_eq!(
        swapped.swap_outcome().unwrap().sectors_completed,
        SECTOR_COUNT
    );
    assert_eq!(&ram[8..24], b"ram-v2-payload!!");
    assert_eq!(
        update_state(&mut flash, l, &mut buf),
        Ok(UpdateState::RunningTest)
    );

    let reverted = prepare_authenticated_ram_boot(
        &mut flash,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        RamDestination {
            base: RAM_BASE,
            ram: &mut ram,
        },
        |image, target| {
            image.offset == l.primary.offset
                && target.image_base == l.primary.offset
                && target.vector_table == RAM_BASE
        },
    )
    .unwrap();
    assert_eq!(reverted.action(), BootAction::Revert);
    assert_eq!(reverted.image().header.version.major, 1);
    assert_eq!(&ram[8..24], b"ram-v1-payload!!");
    assert_eq!(update_state(&mut flash, l, &mut buf), Ok(UpdateState::Idle));

    let mut staged = StagedUpdate::begin(&mut flash, l, v2.len(), &mut buf).unwrap();
    staged.write(&v2, &mut buf).unwrap();
    staged
        .finish_authenticated(
            &mut buf,
            &mut TestSha256::default(),
            &mut TestVerifier::default(),
            |_, _| true,
        )
        .unwrap();
    let swapped_again = prepare_authenticated_ram_boot(
        &mut flash,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        RamDestination {
            base: RAM_BASE,
            ram: &mut ram,
        },
        |_, _| true,
    )
    .unwrap();
    assert_eq!(swapped_again.action(), BootAction::SwapTest);
    confirm_image(&mut flash, l, &mut buf).unwrap();
    let confirmed = prepare_authenticated_ram_boot(
        &mut flash,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        RamDestination {
            base: RAM_BASE,
            ram: &mut ram,
        },
        |_, _| true,
    )
    .unwrap();
    assert_eq!(confirmed.action(), BootAction::BootPrimary);
    assert_eq!(update_state(&mut flash, l, &mut buf), Ok(UpdateState::Idle));

    let (sec_off, _) = l.secondary_offset_image_area().unwrap();
    flash
        .erase(
            l.secondary.offset,
            l.secondary.offset + l.secondary.size as u32,
        )
        .unwrap();
    flash.program_erased(sec_off, &v3);
    request_upgrade(&mut flash, l, SwapType::Permanent, &mut buf).unwrap();
    let perm = prepare_authenticated_ram_boot(
        &mut flash,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        RamDestination {
            base: RAM_BASE,
            ram: &mut ram,
        },
        |_, _| true,
    )
    .unwrap();
    assert_eq!(perm.action(), BootAction::SwapPermanent);
    assert_eq!(perm.image().header.version.major, 3);
    assert_eq!(&ram[8..24], b"ram-v3-payload!!");

    let mut tiny_ram = [0u8; 16];
    assert_eq!(
        prepare_authenticated_ram_boot(
            &mut flash,
            l,
            &mut buf,
            &mut TestSha256::default(),
            &mut TestVerifier::default(),
            RamDestination {
                base: RAM_BASE,
                ram: &mut tiny_ram,
            },
            |_, _| true,
        ),
        Err(Error::PolicyRejected)
    );

    for (sp, reset) in [
        (0u32, RAM_RESET_V1),
        (RAM_SP + 4, RAM_RESET_V1),
        (RAM_SP, RAM_RESET_V1 & !1),
    ] {
        let mut bad_flash = SimFlash::new();
        let bad = ram_image_with_vectors(1, RAM_BASE, sp, reset, b"ram-bad-vector!!");
        bad_flash.program_erased(0, &bad);
        assert_eq!(
            prepare_authenticated_ram_boot(
                &mut bad_flash,
                l,
                &mut buf,
                &mut TestSha256::default(),
                &mut TestVerifier::default(),
                RamDestination {
                    base: RAM_BASE,
                    ram: &mut ram,
                },
                |_, _| true,
            ),
            Err(Error::InvalidImage)
        );
    }
}

#[test]
fn ram_boot_detects_toctou_and_read_faults_and_scrubs_ram() {
    let l = layout();
    let v1 = ram_image(1, RAM_BASE, RAM_RESET_V1, b"ram-v1-payload!!");
    let v1_alt_version = ram_image(2, RAM_BASE, RAM_RESET_V1, b"ram-v1-payload!!");
    let mut buf = [0u8; 128];

    let mut flash = SimFlash::new();
    flash.program_erased(0, &v1);
    flash.fault = PayloadReadFault::FlipByte;
    let mut ram = [0xcc; 64];
    let err = prepare_authenticated_ram_boot(
        &mut flash,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        RamDestination {
            base: RAM_BASE,
            ram: &mut ram,
        },
        |_, _| true,
    );
    assert_eq!(err, Err(Error::InvalidHash));
    assert_eq!(&ram[..24], &[0u8; 24]);

    let mut flash = SimFlash::new();
    flash.program_erased(0, &v1);
    flash.fault = PayloadReadFault::PartialThenError;
    let mut ram = [0xcc; 64];
    let err = prepare_authenticated_ram_boot(
        &mut flash,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        RamDestination {
            base: RAM_BASE,
            ram: &mut ram,
        },
        |_, _| true,
    );
    assert_eq!(err, Err(Error::Flash(FlashError::ReadFault)));
    assert_eq!(&ram[..24], &[0u8; 24]);

    let mut flash = SimFlash::new();
    flash.program_erased(0, &v1);
    flash.fault = PayloadReadFault::SwapImageAfterCopy;
    flash.replacement = Some(v1_alt_version);
    let mut ram = [0xcc; 64];
    let err = prepare_authenticated_ram_boot(
        &mut flash,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        RamDestination {
            base: RAM_BASE,
            ram: &mut ram,
        },
        |_, _| true,
    );
    assert_eq!(err, Err(Error::InvalidImage));
    assert_eq!(&ram[..24], &[0u8; 24]);

    let mut flash = SimFlash::new();
    flash.program_erased(0, &v1);
    let mut ram = [0xcc; 64];
    let calls = core::cell::Cell::new(0usize);
    let err = prepare_authenticated_ram_boot(
        &mut flash,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        RamDestination {
            base: RAM_BASE,
            ram: &mut ram,
        },
        |_, _| {
            calls.set(calls.get() + 1);
            calls.get() == 1
        },
    );
    assert_eq!(err, Err(Error::PolicyRejected));
    assert_eq!(&ram[..24], &[0u8; 24]);
}
