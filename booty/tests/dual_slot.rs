mod common;

use booty::Error;
use booty::app::{
    OffsetSwapLayout, Slot, StagedUpdate, SwapType, UpdateReceiver, UpdateState, confirm_image,
    request_upgrade, update_state,
};
use booty::bootloader::image_format::{
    IMAGE_HEADER_SIZE, IMAGE_MAGIC, TLV_HASH_TYPE, TLV_INFO_MAGIC,
};
use booty::bootloader::{
    BootAction, BootSlot, Crc32Hasher, ImageHasher, IntegrityOnly, PayloadProbe,
    TLV_SIGNATURE_TYPE, authenticate_payload_image, prepare_authenticated_boot,
    prepare_authenticated_payload_boot, prepare_boot,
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

const PRIMARY_SP: u32 = 0x2000_1000;
const PRIMARY_RESET: u32 = 0x0800_0101;
const SECONDARY_RESET: u32 = 0x0800_0201;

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
    erases: Vec<(u32, u32)>,
}

impl SimFlash {
    fn new() -> Self {
        Self {
            bytes: [0xff; CAPACITY],
            fail_on_mutation: None,
            mutations: 0,
            erases: Vec::new(),
        }
    }

    fn program_erased(&mut self, offset: u32, bytes: &[u8]) {
        let off = offset as usize;
        assert!(
            self.bytes[off..off + bytes.len()]
                .iter()
                .all(|&b| b == 0xff)
        );
        self.bytes[off..off + bytes.len()].copy_from_slice(bytes);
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
        self.erases.push((from, to));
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

fn layout() -> OffsetSwapLayout {
    OffsetSwapLayout::new(
        Slot::new(0, PRIMARY_SIZE),
        Slot::new(PRIMARY_SIZE as u32, SECONDARY_SIZE),
        SECTOR,
        SECTOR_COUNT,
        TRAILER_SIZE,
    )
}

fn signed_image(version_major: u8, stack: u32, reset: u32, payload_tail: &[u8]) -> Vec<u8> {
    let payload_len = 8 + payload_tail.len();
    let mut image = vec![0u8; IMAGE_HEADER_SIZE + payload_len];
    image[0..4].copy_from_slice(&IMAGE_MAGIC.to_le_bytes());
    image[8..10].copy_from_slice(&(IMAGE_HEADER_SIZE as u16).to_le_bytes());
    image[12..16].copy_from_slice(&(payload_len as u32).to_le_bytes());
    image[20] = version_major;
    image[IMAGE_HEADER_SIZE..IMAGE_HEADER_SIZE + 4].copy_from_slice(&stack.to_le_bytes());
    image[IMAGE_HEADER_SIZE + 4..IMAGE_HEADER_SIZE + 8].copy_from_slice(&reset.to_le_bytes());
    image[IMAGE_HEADER_SIZE + 8..].copy_from_slice(payload_tail);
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

fn crc_image(version_major: u8, reset: u32) -> Vec<u8> {
    let mut image = vec![0u8; IMAGE_HEADER_SIZE + 16];
    image[0..4].copy_from_slice(&IMAGE_MAGIC.to_le_bytes());
    image[8..10].copy_from_slice(&(IMAGE_HEADER_SIZE as u16).to_le_bytes());
    image[12..16].copy_from_slice(&16u32.to_le_bytes());
    image[20] = version_major;
    image[IMAGE_HEADER_SIZE..IMAGE_HEADER_SIZE + 4].copy_from_slice(&PRIMARY_SP.to_le_bytes());
    image[IMAGE_HEADER_SIZE + 4..IMAGE_HEADER_SIZE + 8].copy_from_slice(&reset.to_le_bytes());
    let mut hasher = Crc32Hasher::default();
    hasher.update(&image);
    let mut digest = [0u8; 4];
    hasher.finish(&mut digest).unwrap();
    image.extend_from_slice(&TLV_INFO_MAGIC.to_le_bytes());
    image.extend_from_slice(&12u16.to_le_bytes());
    image.extend_from_slice(&[TLV_HASH_TYPE, 0, 4, 0]);
    image.extend_from_slice(&digest);
    image
}

#[test]
fn staged_test_swap_reverts_when_unconfirmed_and_commits_when_confirmed() {
    let l = layout();
    let img_v1 = signed_image(1, PRIMARY_SP, PRIMARY_RESET, b"v1-app!");
    let img_v2 = signed_image(2, PRIMARY_SP, SECONDARY_RESET, b"v2-app!");
    let mut flash = SimFlash::new();
    let mut buf = [0u8; 128];
    flash.program_erased(0, &img_v1);

    assert_eq!(update_state(&mut flash, l, &mut buf), Ok(UpdateState::Idle));

    let mut staged = StagedUpdate::begin(&mut flash, l, img_v2.len(), &mut buf).unwrap();
    for chunk in img_v2.chunks(3 * WRITE) {
        staged.write(chunk, &mut buf).unwrap();
    }
    staged
        .finish_authenticated(
            &mut buf,
            &mut TestSha256::default(),
            &mut TestVerifier::default(),
            |_, _| true,
        )
        .unwrap();
    assert_eq!(
        update_state(&mut flash, l, &mut buf),
        Ok(UpdateState::PendingTest)
    );

    let prepared = prepare_authenticated_boot(
        &mut flash,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        |_, _| true,
    )
    .unwrap();
    assert_eq!(prepared.action(), BootAction::SwapTest);
    assert_eq!(prepared.boot_slot(), BootSlot::Primary);
    assert_eq!(prepared.image().header.version.major, 2);
    assert_eq!(prepared.target().reset_vector, SECONDARY_RESET);
    assert_eq!(
        prepared.swap_outcome().unwrap().sectors_completed,
        SECTOR_COUNT
    );
    assert_eq!(
        update_state(&mut flash, l, &mut buf),
        Ok(UpdateState::RunningTest)
    );

    // Staging while RunningTest is forbidden to protect rollback copy.
    assert_eq!(
        UpdateReceiver::begin(&mut flash, l, img_v1.len(), &mut buf).err(),
        Some(Error::InvalidStatus)
    );

    let reverted = prepare_authenticated_boot(
        &mut flash,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        |_, _| true,
    )
    .unwrap();
    assert_eq!(reverted.action(), BootAction::Revert);
    assert_eq!(reverted.image().header.version.major, 1);
    assert_eq!(reverted.target().reset_vector, PRIMARY_RESET);
    assert_eq!(update_state(&mut flash, l, &mut buf), Ok(UpdateState::Idle));

    let mut rx = UpdateReceiver::begin(&mut flash, l, img_v2.len(), &mut buf).unwrap();
    rx.write(&mut flash, &img_v2, &mut buf).unwrap();
    rx.finish_authenticated(
        &mut flash,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        |_, _| true,
    )
    .unwrap();
    let swapped = prepare_authenticated_boot(
        &mut flash,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        |_, _| true,
    )
    .unwrap();
    assert_eq!(swapped.action(), BootAction::SwapTest);

    confirm_image(&mut flash, l, &mut buf).unwrap();
    assert_eq!(
        update_state(&mut flash, l, &mut buf),
        Ok(UpdateState::Confirmed)
    );

    // Next boot erases confirmed primary trailer so later upgrade requests skip primary erase.
    let steady = prepare_authenticated_boot(
        &mut flash,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        |_, _| true,
    )
    .unwrap();
    assert_eq!(steady.action(), BootAction::BootPrimary);
    assert_eq!(steady.swap_outcome(), None);
    assert_eq!(update_state(&mut flash, l, &mut buf), Ok(UpdateState::Idle));

    flash.erases.clear();
    request_upgrade(&mut flash, l, SwapType::Permanent, &mut buf).unwrap();
    assert!(
        flash
            .erases
            .iter()
            .all(|&(from, _)| from >= PRIMARY_SIZE as u32)
    );
}

#[test]
fn rejects_bad_candidates_integrity_only_and_handles_revert_refused() {
    let l = layout();
    let img_v1 = signed_image(1, PRIMARY_SP, PRIMARY_RESET, b"v1-keep");
    let mut bad_sig = signed_image(2, PRIMARY_SP, SECONDARY_RESET, b"v2-bad!");
    *bad_sig.last_mut().unwrap() ^= 1;

    let mut flash = SimFlash::new();
    let mut buf = [0u8; 128];
    flash.program_erased(0, &img_v1);
    let sec_off = l.secondary_offset_image_area().unwrap().0;
    flash.program_erased(sec_off, &bad_sig);
    request_upgrade(&mut flash, l, SwapType::Test, &mut buf).unwrap();

    let mutations_before = flash.mutations;
    assert_eq!(
        prepare_authenticated_boot(
            &mut flash,
            l,
            &mut buf,
            &mut TestSha256::default(),
            &mut IntegrityOnly,
            |_, _| true,
        ),
        Err(Error::InvalidSignature)
    );
    assert_eq!(flash.mutations, mutations_before);

    let kept = prepare_authenticated_boot(
        &mut flash,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        |_, _| true,
    )
    .unwrap();
    assert_eq!(kept.action(), BootAction::BootPrimary);
    assert_eq!(kept.image().header.version.major, 1);
    assert_eq!(update_state(&mut flash, l, &mut buf), Ok(UpdateState::Idle));

    let img_v2 = signed_image(2, PRIMARY_SP, SECONDARY_RESET, b"v2-good");
    let mut staged = StagedUpdate::begin(&mut flash, l, img_v2.len(), &mut buf).unwrap();
    staged.write(&img_v2, &mut buf).unwrap();
    staged
        .finish_authenticated(
            &mut buf,
            &mut TestSha256::default(),
            &mut TestVerifier::default(),
            |_, _| true,
        )
        .unwrap();
    prepare_authenticated_boot(
        &mut flash,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        |_, _| true,
    )
    .unwrap();
    flash.bytes[PRIMARY_SIZE + IMAGE_HEADER_SIZE + 8] ^= 1;

    let refused = prepare_authenticated_boot(
        &mut flash,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        |_, _| true,
    )
    .unwrap();
    assert_eq!(refused.action(), BootAction::RevertRefused);
    assert_eq!(refused.image().header.version.major, 2);
    assert_eq!(
        update_state(&mut flash, l, &mut buf),
        Ok(UpdateState::RunningTest)
    );
}

#[test]
fn power_loss_recovery_across_forward_swap_and_revert() {
    let l = layout();
    for swap_type in [SwapType::Test, SwapType::Permanent] {
        let mut baseline = pending_crc(swap_type);
        let mut buf = [0u8; 128];
        prepare_boot(&mut baseline, l, &mut buf, &mut Crc32Hasher::default()).unwrap();
        let total_mutations = baseline.mutations;

        for cut in 0..total_mutations {
            let mut flash = pending_crc(swap_type);
            flash.fail_on_mutation = Some(cut);
            let err = prepare_boot(&mut flash, l, &mut buf, &mut Crc32Hasher::default());
            assert_eq!(err, Err(Error::Flash(FlashError::PowerLoss)));

            flash.fail_on_mutation = None;
            let recovered =
                prepare_boot(&mut flash, l, &mut buf, &mut Crc32Hasher::default()).unwrap();
            assert_eq!(recovered.image().header.version.major, 2);
            let expected_state = if swap_type == SwapType::Permanent {
                UpdateState::Confirmed
            } else {
                UpdateState::RunningTest
            };
            assert_eq!(update_state(&mut flash, l, &mut buf), Ok(expected_state));
        }
    }

    let make_running_test = || {
        let mut flash = pending_crc(SwapType::Test);
        let mut buf = [0u8; 128];
        prepare_boot(&mut flash, l, &mut buf, &mut Crc32Hasher::default()).unwrap();
        flash.mutations = 0;
        flash
    };
    let mut baseline = make_running_test();
    let mut buf = [0u8; 128];
    prepare_boot(&mut baseline, l, &mut buf, &mut Crc32Hasher::default()).unwrap();
    for cut in 0..baseline.mutations {
        let mut flash = make_running_test();
        flash.fail_on_mutation = Some(cut);
        let err = prepare_boot(&mut flash, l, &mut buf, &mut Crc32Hasher::default());
        assert_eq!(err, Err(Error::Flash(FlashError::PowerLoss)));

        flash.fail_on_mutation = None;
        let recovered = prepare_boot(&mut flash, l, &mut buf, &mut Crc32Hasher::default()).unwrap();
        let expected_action = if cut + 1 == baseline.mutations {
            BootAction::BootPrimary
        } else {
            BootAction::Revert
        };
        assert_eq!(recovered.action(), expected_action);
        assert_eq!(recovered.image().header.version.major, 1);
        assert_eq!(update_state(&mut flash, l, &mut buf), Ok(UpdateState::Idle));
    }
}

#[test]
fn authenticated_payload_staging_probing_and_boot() {
    let l = layout();
    let payload_v1 = signed_image(1, 0, 0, b"FPGA-BITSTREAM-1");
    let payload_v2 = signed_image(2, 0, 0, b"FPGA-BITSTREAM-2");
    let probe = PayloadProbe { offset: 8, len: 16 };

    let mut flash = SimFlash::new();
    let mut buf = [0u8; 128];
    flash.program_erased(0, &payload_v1);

    let info = authenticate_payload_image(
        &mut flash,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        probe,
        |_, bytes| bytes == b"FPGA-BITSTREAM-1",
    )
    .unwrap();
    assert_eq!(info.header.version.major, 1);

    assert_eq!(
        authenticate_payload_image(
            &mut flash,
            l,
            &mut buf,
            &mut TestSha256::default(),
            &mut TestVerifier::default(),
            probe,
            |_, bytes| bytes == b"WRONG-MAGIC-DATA",
        ),
        Err(Error::PolicyRejected)
    );
    assert_eq!(
        authenticate_payload_image(
            &mut flash,
            l,
            &mut buf,
            &mut TestSha256::default(),
            &mut IntegrityOnly,
            probe,
            |_, _| true,
        ),
        Err(Error::InvalidSignature)
    );

    let mut staged = StagedUpdate::begin(&mut flash, l, payload_v2.len(), &mut buf).unwrap();
    staged.write(&payload_v2, &mut buf).unwrap();
    staged
        .finish_authenticated_payload(
            &mut buf,
            &mut TestSha256::default(),
            &mut TestVerifier::default(),
            probe,
            |_, bytes| bytes == b"FPGA-BITSTREAM-2",
        )
        .unwrap();

    let prepared = prepare_authenticated_payload_boot(
        &mut flash,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        probe,
        |_, bytes| bytes.starts_with(b"FPGA-BITSTREAM-"),
    )
    .unwrap();
    assert_eq!(prepared.action(), BootAction::SwapTest);
    assert_eq!(prepared.image().header.version.major, 2);
    assert_eq!(
        prepared.swap_outcome().unwrap().sectors_completed,
        SECTOR_COUNT
    );
}

#[test]
fn confirm_image_guards_state_and_corrupt_trailers_recover_safely() {
    let l = layout();
    let img_v1 = signed_image(1, PRIMARY_SP, PRIMARY_RESET, b"v1-keep");
    let img_v2 = signed_image(2, PRIMARY_SP, SECONDARY_RESET, b"v2-test");
    let mut flash = SimFlash::new();
    let mut buf = [0u8; 128];
    flash.program_erased(0, &img_v1);

    assert_eq!(
        confirm_image(&mut flash, l, &mut buf),
        Err(Error::InvalidStatus)
    );
    assert_eq!(
        request_upgrade(&mut flash, l, SwapType::None, &mut buf),
        Err(Error::InvalidStatus)
    );
    assert_eq!(
        request_upgrade(&mut flash, l, SwapType::Revert, &mut buf),
        Err(Error::InvalidStatus)
    );

    let p_magic = l
        .primary_trailer_with_status::<SimFlash>()
        .unwrap()
        .magic_offset::<SimFlash>()
        .unwrap() as usize;
    flash.bytes[p_magic] = 0x00;
    assert_eq!(
        update_state(&mut flash, l, &mut buf),
        Ok(UpdateState::CorruptState)
    );
    let cleaned = prepare_authenticated_boot(
        &mut flash,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        |_, _| true,
    )
    .unwrap();
    assert_eq!(cleaned.action(), BootAction::BootPrimary);
    assert_eq!(update_state(&mut flash, l, &mut buf), Ok(UpdateState::Idle));

    // Swap v2 in as Test, then simulate 0x00 pre-program erase artifacts in secondary status:
    // next boot must still revert v2 back to v1 instead of keeping v2.
    let mut staged = StagedUpdate::begin(&mut flash, l, img_v2.len(), &mut buf).unwrap();
    staged.write(&img_v2, &mut buf).unwrap();
    staged
        .finish_authenticated(
            &mut buf,
            &mut TestSha256::default(),
            &mut TestVerifier::default(),
            |_, _| true,
        )
        .unwrap();
    prepare_authenticated_boot(
        &mut flash,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        |_, _| true,
    )
    .unwrap();
    let sec_base = l
        .secondary_trailer_with_status::<SimFlash>()
        .unwrap()
        .base::<SimFlash>()
        .unwrap() as usize;
    flash.bytes[sec_base..sec_base + SECTOR_COUNT * 2 * WRITE].fill(0x00);

    let reverted = prepare_authenticated_boot(
        &mut flash,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        |_, _| true,
    )
    .unwrap();
    assert_eq!(reverted.action(), BootAction::Revert);
    assert_eq!(reverted.image().header.version.major, 1);
    assert_eq!(update_state(&mut flash, l, &mut buf), Ok(UpdateState::Idle));

    // Torn image_ok write (0x7f) during Permanent finalization resumes and confirms.
    let mut baseline = SimFlash::new();
    baseline.program_erased(0, &img_v1);
    baseline.program_erased(l.secondary_offset_image_area().unwrap().0, &img_v2);
    request_upgrade(&mut baseline, l, SwapType::Permanent, &mut buf).unwrap();
    baseline.mutations = 0;
    prepare_authenticated_boot(
        &mut baseline,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        |_, _| true,
    )
    .unwrap();

    let mut flash_perm = SimFlash::new();
    flash_perm.program_erased(0, &img_v1);
    flash_perm.program_erased(l.secondary_offset_image_area().unwrap().0, &img_v2);
    request_upgrade(&mut flash_perm, l, SwapType::Permanent, &mut buf).unwrap();
    flash_perm.mutations = 0;
    flash_perm.fail_on_mutation = Some(baseline.mutations - 2);
    assert_eq!(
        prepare_authenticated_boot(
            &mut flash_perm,
            l,
            &mut buf,
            &mut TestSha256::default(),
            &mut TestVerifier::default(),
            |_, _| true,
        ),
        Err(Error::Flash(FlashError::PowerLoss))
    );
    flash_perm.fail_on_mutation = None;
    let img_ok = l
        .primary_trailer_with_status::<SimFlash>()
        .unwrap()
        .image_ok_offset::<SimFlash>()
        .unwrap() as usize;
    flash_perm.bytes[img_ok] = 0x7f;

    let resumed = prepare_authenticated_boot(
        &mut flash_perm,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        |_, _| true,
    )
    .unwrap();
    assert_eq!(resumed.action(), BootAction::ResumeSwap);
    assert_eq!(resumed.image().header.version.major, 2);
    assert_eq!(
        update_state(&mut flash_perm, l, &mut buf),
        Ok(UpdateState::Confirmed)
    );
    confirm_image(&mut flash_perm, l, &mut buf).unwrap();
}

fn pending_crc(kind: SwapType) -> SimFlash {
    let mut flash = SimFlash::new();
    let l = layout();
    flash.program_erased(0, &crc_image(1, PRIMARY_RESET));
    flash.program_erased(
        l.secondary_offset_image_area().unwrap().0,
        &crc_image(2, SECONDARY_RESET),
    );
    request_upgrade(&mut flash, l, kind, &mut [0; 128]).unwrap();
    flash.mutations = 0;
    flash
}

fn boot_crc(flash: &mut SimFlash) -> Result<(BootAction, u8), Error<FlashError>> {
    let boot = prepare_boot(flash, layout(), &mut [0; 128], &mut Crc32Hasher::default())?;
    Ok((boot.action(), boot.image().header.version.major))
}

fn assert_next_update(flash: &mut SimFlash) {
    let mut buf = [0; 128];
    assert_eq!(
        update_state(flash, layout(), &mut buf),
        Ok(UpdateState::Idle)
    );
    let next = crc_image(3, SECONDARY_RESET);
    let mut rx = StagedUpdate::begin(flash, layout(), next.len(), &mut buf).unwrap();
    rx.write(&next, &mut buf).unwrap();
    rx.finish(&mut buf, &mut Crc32Hasher::default()).unwrap();
    assert_eq!(boot_crc(flash), Ok((BootAction::SwapTest, 3)));
    confirm_image(flash, layout(), &mut buf).unwrap();
    assert_eq!(boot_crc(flash), Ok((BootAction::BootPrimary, 3)));
    assert_eq!(
        update_state(flash, layout(), &mut buf),
        Ok(UpdateState::Idle)
    );
}

#[test]
fn committed_cleanup_survives_interrupted_writes_and_erases() {
    use booty::bootloader::inspect::read_boot_action;
    let l = layout();
    let primary = l.primary_trailer_with_status::<SimFlash>().unwrap();
    let secondary = l.secondary_trailer_with_status::<SimFlash>().unwrap();
    let mut buf = [0; 128];
    for kind in [SwapType::Test, SwapType::Permanent] {
        // Stop before each mutation, then simulate a partially programmed or erased word.
        for cut in 0..4 {
            let mut flash = pending_crc(kind);
            boot_crc(&mut flash).unwrap();
            if kind == SwapType::Test {
                confirm_image(&mut flash, l, &mut buf).unwrap();
            }
            flash.fail_on_mutation = Some(flash.mutations + cut);
            assert_eq!(
                boot_crc(&mut flash),
                Err(Error::Flash(FlashError::PowerLoss))
            );
            flash.fail_on_mutation = None;
            let marker = secondary.image_ok_offset::<SimFlash>().unwrap() as usize;
            match cut {
                1 | 3 => flash.bytes[marker] = 0x7f,
                2 => {
                    // Only confirmation disappeared. The old image is still bootable.
                    flash.bytes[primary.image_ok_offset::<SimFlash>().unwrap() as usize] = 0xff;
                    assert_eq!(
                        read_boot_action(&mut flash, primary, secondary, &mut buf),
                        Ok(BootAction::BootPrimary)
                    );
                    assert!(matches!(
                        StagedUpdate::begin(&mut flash, l, 60, &mut buf),
                        Err(Error::InvalidStatus)
                    ));
                    // Another cut during recovery must keep the cleanup marker.
                    flash.fail_on_mutation = Some(flash.mutations);
                    assert_eq!(
                        boot_crc(&mut flash),
                        Err(Error::Flash(FlashError::PowerLoss))
                    );
                    flash.fail_on_mutation = None;
                }
                _ => {}
            }
            for _ in 0..2 {
                assert_eq!(boot_crc(&mut flash), Ok((BootAction::BootPrimary, 2)));
            }
            assert_next_update(&mut flash);
        }
    }
}

#[test]
fn interrupted_request_from_confirmed_preserves_the_commit() {
    let mut flash = pending_crc(SwapType::Permanent);
    boot_crc(&mut flash).unwrap();
    let l = layout();
    flash.fail_on_mutation = Some(flash.mutations + 2);
    assert_eq!(
        request_upgrade(&mut flash, l, SwapType::Test, &mut [0; 128]),
        Err(Error::Flash(FlashError::PowerLoss))
    );
    flash.fail_on_mutation = None;
    let primary = l.primary_trailer_with_status::<SimFlash>().unwrap();
    let secondary = l.secondary_trailer_with_status::<SimFlash>().unwrap();
    let commit = primary.image_ok_offset::<SimFlash>().unwrap() as usize;
    let backup = secondary.image_ok_offset::<SimFlash>().unwrap() as usize;
    assert_ne!(flash.bytes[commit], 0xff);
    assert_eq!(flash.bytes[backup], flash.bytes[commit]);
    flash.bytes[commit] = 0xff;
    assert_eq!(boot_crc(&mut flash), Ok((BootAction::BootPrimary, 2)));
    assert_next_update(&mut flash);
}

#[test]
fn damaged_primary_progress_preserves_trial_rollback() {
    let mut flash = pending_crc(SwapType::Test);
    assert_eq!(boot_crc(&mut flash), Ok((BootAction::SwapTest, 2)));
    // NewInstalled survives without OldSaved.
    flash.bytes[layout().status_base::<SimFlash>().unwrap() as usize] = 0xff;
    assert_eq!(boot_crc(&mut flash), Ok((BootAction::Revert, 1)));
    assert_next_update(&mut flash);
}

#[test]
fn retire_stale_request_before_erasing_corrupt_progress() {
    for kind in [SwapType::Test, SwapType::Permanent] {
        let mut flash = pending_crc(kind);
        let status = layout().status_base::<SimFlash>().unwrap() as usize;
        // Stop after all copies but before the first primary finalization write.
        let mut baseline = pending_crc(kind);
        boot_crc(&mut baseline).unwrap();
        let finalize = if kind == SwapType::Test { 3 } else { 4 };
        flash.fail_on_mutation = Some(baseline.mutations - finalize);
        assert_eq!(
            boot_crc(&mut flash),
            Err(Error::Flash(FlashError::PowerLoss))
        );
        flash.mutations = 0;
        flash.bytes[status] = 0xff;
        flash.fail_on_mutation = Some(1);
        assert_eq!(
            boot_crc(&mut flash),
            Err(Error::Flash(FlashError::PowerLoss))
        );
        flash.fail_on_mutation = None;
        assert_ne!(flash.bytes[status + WRITE], 0xff);
        assert_eq!(
            &flash.bytes[CAPACITY - TRAILER_SIZE..],
            &[0xff; TRAILER_SIZE]
        );
        assert_eq!(boot_crc(&mut flash), Ok((BootAction::BootPrimary, 2)));
        assert_eq!(boot_crc(&mut flash), Ok((BootAction::BootPrimary, 2)));
        assert_next_update(&mut flash);
    }
}

#[test]
fn completed_revert_survives_torn_primary_trailer_erase() {
    let mut flash = pending_crc(SwapType::Test);
    boot_crc(&mut flash).unwrap();
    let mut baseline = pending_crc(SwapType::Test);
    boot_crc(&mut baseline).unwrap();
    boot_crc(&mut baseline).unwrap();
    // Stop at primary erase after the last reverse status write.
    flash.fail_on_mutation = Some(baseline.mutations - 2);
    assert_eq!(
        boot_crc(&mut flash),
        Err(Error::Flash(FlashError::PowerLoss))
    );
    flash.fail_on_mutation = None;
    let primary = layout().primary_trailer_with_status::<SimFlash>().unwrap();
    let base = primary.base::<SimFlash>().unwrap() as usize;
    let magic = primary.magic_offset::<SimFlash>().unwrap() as usize;
    // Copy-done survives alongside partial forward progress, without pending magic.
    let end = base + SECTOR_COUNT * 2 * WRITE;
    flash.bytes[end - 2 * WRITE..end].fill(0xff);
    flash.bytes[magic..PRIMARY_SIZE].fill(0xff);
    assert_eq!(boot_crc(&mut flash), Ok((BootAction::BootPrimary, 1)));
    assert_eq!(boot_crc(&mut flash), Ok((BootAction::BootPrimary, 1)));
    assert_next_update(&mut flash);
}

#[test]
fn permanent_resume_rechecks_installed_bytes_before_commit() {
    let mut complete = pending_crc(SwapType::Permanent);
    assert_eq!(boot_crc(&mut complete), Ok((BootAction::SwapPermanent, 2)));
    // Stop before copy_done, pending, confirmation and request erase.
    let mut flash = pending_crc(SwapType::Permanent);
    flash.fail_on_mutation = Some(complete.mutations - 4);
    assert_eq!(
        boot_crc(&mut flash),
        Err(Error::Flash(FlashError::PowerLoss))
    );
    flash.fail_on_mutation = None;
    flash.bytes[IMAGE_HEADER_SIZE + 8] ^= 1;
    assert_eq!(boot_crc(&mut flash), Ok((BootAction::Revert, 1)));
    assert_next_update(&mut flash);
}
