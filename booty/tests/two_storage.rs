mod common;

use booty::Error;
use booty::app::UpdateState;
use booty::bootloader::image_format::{
    IMAGE_HEADER_SIZE, IMAGE_MAGIC, TLV_HASH_TYPE, TLV_INFO_MAGIC,
};
use booty::bootloader::{
    AuthenticationError, BootAction, BootSlot, ImageVerifier, IntegrityOnly, PayloadProbe, Slot,
    SwapType, TLV_SIGNATURE_TYPE,
};
use booty::two_storage::{
    CandidateReceiver, StorageError, TwoStorageLayout, authenticate_primary_payload, confirm_image,
    prepare_authenticated_boot, prepare_authenticated_payload_boot, request_upgrade, update_state,
};
use common::{TestSha256, TestVerifier, mock_signature};
use embedded_storage::nor_flash::{
    ErrorType, NorFlash, NorFlashError, NorFlashErrorKind, ReadNorFlash, check_erase, check_read,
    check_write,
};
use sha2::{Digest, Sha256};

// Asymmetric sector and write sizes exercise lcm chunking and cross-device alignment.
const BOOT_SECTOR: usize = 128;
const BOOT_WRITE: usize = 8;
const STAGING_SECTOR: usize = 64;
const STAGING_WRITE: usize = 4;
const BOOT_SECTORS: usize = 2;
const PRIMARY_SIZE: usize = BOOT_SECTORS * BOOT_SECTOR;
const TRAILER_SIZE: usize = STAGING_SECTOR;
const STAGING_SIZE: usize = PRIMARY_SIZE * 2 + TRAILER_SIZE * 2;

const PRIMARY_SP: u32 = 0x2000_2000;
const PRIMARY_RESET: u32 = 0x0800_0101;
const CANDIDATE_RESET: u32 = 0x0800_0201;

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

fn cuts(count: usize) -> impl Iterator<Item = (usize, bool)> {
    (0..count).flat_map(|cut| [(cut, false), (cut, true)])
}

struct FlexFlash<const N: usize, const W: usize, const E: usize> {
    bytes: [u8; N],
    fail_on_mutation: Option<usize>,
    mutations: usize,
    torn: bool,
}

impl<const N: usize, const W: usize, const E: usize> FlexFlash<N, W, E> {
    fn new() -> Self {
        Self {
            bytes: [0xff; N],
            fail_on_mutation: None,
            mutations: 0,
            torn: false,
        }
    }

    fn program_erased(&mut self, offset: u32, bytes: &[u8]) {
        let off = offset as usize;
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

impl<const N: usize, const W: usize, const E: usize> ErrorType for FlexFlash<N, W, E> {
    type Error = FlashError;
}

impl<const N: usize, const W: usize, const E: usize> ReadNorFlash for FlexFlash<N, W, E> {
    const READ_SIZE: usize = 1;

    fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
        check_read(self, offset, bytes.len()).map_err(|_| FlashError::Bounds)?;
        bytes.copy_from_slice(&self.bytes[offset as usize..offset as usize + bytes.len()]);
        Ok(())
    }

    fn capacity(&self) -> usize {
        N
    }
}

impl<const N: usize, const W: usize, const E: usize> NorFlash for FlexFlash<N, W, E> {
    const WRITE_SIZE: usize = W;
    const ERASE_SIZE: usize = E;

    fn erase(&mut self, from: u32, to: u32) -> Result<(), Self::Error> {
        check_erase(self, from, to).map_err(|_| FlashError::Align)?;
        if let Err(error) = self.record_mutation() {
            if self.torn {
                self.bytes[from as usize..to as usize]
                    .iter_mut()
                    .step_by(2)
                    .for_each(|b| *b = 0xff);
            }
            return Err(error);
        }
        self.bytes[from as usize..to as usize].fill(0xff);
        Ok(())
    }

    fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
        check_write(self, offset, bytes.len()).map_err(|_| FlashError::Align)?;
        if let Err(error) = self.record_mutation() {
            if self.torn {
                for (i, byte) in bytes.iter().enumerate() {
                    self.bytes[offset as usize + i] &= *byte | 0xf0;
                }
            }
            return Err(error);
        }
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

struct WideReadFlash<const N: usize, const W: usize, const E: usize>;

impl<const N: usize, const W: usize, const E: usize> ErrorType for WideReadFlash<N, W, E> {
    type Error = FlashError;
}

impl<const N: usize, const W: usize, const E: usize> ReadNorFlash for WideReadFlash<N, W, E> {
    const READ_SIZE: usize = 2;

    fn read(&mut self, _: u32, _: &mut [u8]) -> Result<(), Self::Error> {
        unreachable!()
    }

    fn capacity(&self) -> usize {
        N
    }
}

impl<const N: usize, const W: usize, const E: usize> NorFlash for WideReadFlash<N, W, E> {
    const WRITE_SIZE: usize = W;
    const ERASE_SIZE: usize = E;

    fn erase(&mut self, _: u32, _: u32) -> Result<(), Self::Error> {
        unreachable!()
    }

    fn write(&mut self, _: u32, _: &[u8]) -> Result<(), Self::Error> {
        unreachable!()
    }
}

type BootFlash = FlexFlash<PRIMARY_SIZE, BOOT_WRITE, BOOT_SECTOR>;
type StagingFlash = FlexFlash<STAGING_SIZE, STAGING_WRITE, STAGING_SECTOR>;

fn layout() -> TwoStorageLayout {
    TwoStorageLayout::new(
        Slot::new(0, PRIMARY_SIZE),
        BOOT_SECTOR,
        Slot::new(0, STAGING_SIZE),
        TRAILER_SIZE,
    )
}

fn signed_image(version_major: u8, stack: u32, reset: u32, tail: &[u8]) -> Vec<u8> {
    let payload_len = 8 + tail.len();
    let mut image = vec![0u8; IMAGE_HEADER_SIZE + payload_len];
    image[0..4].copy_from_slice(&IMAGE_MAGIC.to_le_bytes());
    image[8..10].copy_from_slice(&(IMAGE_HEADER_SIZE as u16).to_le_bytes());
    image[12..16].copy_from_slice(&(payload_len as u32).to_le_bytes());
    image[20] = version_major;
    image[IMAGE_HEADER_SIZE..IMAGE_HEADER_SIZE + 4].copy_from_slice(&stack.to_le_bytes());
    image[IMAGE_HEADER_SIZE + 4..IMAGE_HEADER_SIZE + 8].copy_from_slice(&reset.to_le_bytes());
    image[IMAGE_HEADER_SIZE + 8..].copy_from_slice(tail);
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

fn verify_next_update(
    boot: &mut BootFlash,
    staging: &mut StagingFlash,
    l: TwoStorageLayout,
    v3: &[u8],
) {
    let mut buf = [0u8; 128];
    let mut rx = CandidateReceiver::begin(staging, l, v3.len(), &mut buf).unwrap();
    rx.write(staging, v3, &mut buf).unwrap();
    request_upgrade(staging, l, SwapType::Permanent, &mut buf).unwrap();
    let next = prepare_authenticated_boot(
        boot,
        staging,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        |_, _| true,
    )
    .unwrap();
    assert_eq!(next.action(), BootAction::SwapPermanent);
    assert_eq!(next.image().header.version.major, 3);
}

#[test]
fn asymmetric_two_storage_update_revert_confirm_and_next_update() {
    let l = layout();
    let v1 = signed_image(1, PRIMARY_SP, PRIMARY_RESET, b"boot-v1!");
    let v2 = signed_image(2, PRIMARY_SP, CANDIDATE_RESET, b"boot-v2!");
    let v3 = signed_image(3, PRIMARY_SP, CANDIDATE_RESET, b"boot-v3!");

    let mut boot = BootFlash::new();
    let mut staging = StagingFlash::new();
    let mut buf = [0u8; 128];
    boot.program_erased(0, &v1);

    assert_eq!(
        update_state(&mut staging, l, &mut buf),
        Ok(UpdateState::Idle)
    );
    assert_eq!(
        confirm_image(&mut staging, l, &mut buf),
        Err(Error::InvalidStatus)
    );
    assert_eq!(
        request_upgrade(&mut staging, l, SwapType::None, &mut buf),
        Err(Error::InvalidStatus)
    );
    assert_eq!(
        request_upgrade(&mut staging, l, SwapType::Revert, &mut buf),
        Err(Error::InvalidStatus)
    );
    assert_eq!(
        prepare_authenticated_boot(
            &mut boot,
            &mut staging,
            l,
            &mut buf,
            &mut TestSha256::default(),
            &mut IntegrityOnly,
            |_, _| true,
        ),
        Err(Error::InvalidSignature)
    );
    assert_eq!(
        prepare_authenticated_boot(
            &mut boot,
            &mut staging,
            l,
            &mut buf,
            &mut TestSha256::default(),
            &mut TestVerifier::default(),
            |_, _| false,
        ),
        Err(Error::PolicyRejected)
    );

    staging.program_erased(l.candidate_area().0, &v2);
    request_upgrade(&mut staging, l, SwapType::Test, &mut buf).unwrap();
    assert_eq!(
        update_state(&mut staging, l, &mut buf),
        Ok(UpdateState::PendingTest)
    );
    assert_eq!(
        request_upgrade(&mut staging, l, SwapType::Test, &mut buf),
        Err(Error::InvalidStatus)
    );

    // Stray confirmed marker without pending magic on primary trailer must be cleared before SwapTest.
    let primary_trailer_off = l.primary_trailer::<StagingFlash>().unwrap().slot.offset as usize;
    let primary_trailer_end = primary_trailer_off + TRAILER_SIZE;
    staging.bytes[primary_trailer_end - 16 - STAGING_WRITE] = 0x01;

    let swapped = prepare_authenticated_boot(
        &mut boot,
        &mut staging,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        |info, target| info.offset == 0 && target.image_base == 0,
    )
    .unwrap();
    assert_eq!(swapped.action(), BootAction::SwapTest);
    assert_eq!(swapped.boot_slot(), BootSlot::Primary);
    assert_eq!(swapped.image().header.version.major, 2);
    assert_eq!(swapped.target().reset_vector, CANDIDATE_RESET);
    assert_eq!(
        swapped.swap_outcome().unwrap().sectors_completed,
        BOOT_SECTORS
    );
    assert_eq!(
        update_state(&mut staging, l, &mut buf),
        Ok(UpdateState::RunningTest)
    );
    assert_eq!(
        request_upgrade(&mut staging, l, SwapType::Test, &mut buf),
        Err(Error::InvalidStatus)
    );

    let reverted = prepare_authenticated_boot(
        &mut boot,
        &mut staging,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        |_, _| true,
    )
    .unwrap();
    assert_eq!(reverted.action(), BootAction::Revert);
    assert_eq!(reverted.image().header.version.major, 1);
    assert_eq!(
        update_state(&mut staging, l, &mut buf),
        Ok(UpdateState::Idle)
    );

    request_upgrade(&mut staging, l, SwapType::Test, &mut buf).unwrap();
    prepare_authenticated_boot(
        &mut boot,
        &mut staging,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        |_, _| true,
    )
    .unwrap();
    confirm_image(&mut staging, l, &mut buf).unwrap();
    confirm_image(&mut staging, l, &mut buf).unwrap();
    assert_eq!(
        update_state(&mut staging, l, &mut buf),
        Ok(UpdateState::Confirmed)
    );

    let (cand_off, cand_len) = l.candidate_area();
    staging.erase(cand_off, cand_off + cand_len as u32).unwrap();
    staging.program_erased(cand_off, &v3);
    request_upgrade(&mut staging, l, SwapType::Permanent, &mut buf).unwrap();
    let perm = prepare_authenticated_boot(
        &mut boot,
        &mut staging,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        |_, _| true,
    )
    .unwrap();
    assert_eq!(perm.action(), BootAction::SwapPermanent);
    assert_eq!(perm.image().header.version.major, 3);
    assert_eq!(
        update_state(&mut staging, l, &mut buf),
        Ok(UpdateState::Confirmed)
    );

    let settled = prepare_authenticated_boot(
        &mut boot,
        &mut staging,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        |_, _| true,
    )
    .unwrap();
    assert_eq!(settled.action(), BootAction::BootPrimary);
    assert_eq!(settled.image().header.version.major, 3);
    assert_eq!(
        update_state(&mut staging, l, &mut buf),
        Ok(UpdateState::Idle)
    );

    for (sp, reset) in [
        (0u32, PRIMARY_RESET),
        (PRIMARY_SP + 4, PRIMARY_RESET),
        (PRIMARY_SP, PRIMARY_RESET & !1),
    ] {
        let mut bad_boot = BootFlash::new();
        let mut clean_staging = StagingFlash::new();
        let bad = signed_image(1, sp, reset, b"bad-vec!");
        bad_boot.program_erased(0, &bad);
        assert_eq!(
            prepare_authenticated_boot(
                &mut bad_boot,
                &mut clean_staging,
                l,
                &mut buf,
                &mut TestSha256::default(),
                &mut TestVerifier::default(),
                |_, _| true,
            ),
            Err(Error::InvalidImage)
        );
    }
}

#[test]
fn two_storage_rejects_bad_candidates_and_unstarted_resumes() {
    let l = layout();
    let v1 = signed_image(1, PRIMARY_SP, PRIMARY_RESET, b"boot-v1!");
    let v2 = signed_image(2, PRIMARY_SP, CANDIDATE_RESET, b"boot-v2!");
    let v3 = signed_image(3, PRIMARY_SP, CANDIDATE_RESET, b"boot-v3!");
    let mut buf = [0u8; 128];

    let mut boot = BootFlash::new();
    let mut staging = StagingFlash::new();
    boot.program_erased(0, &v1);
    let mut tampered = v2.clone();
    tampered[IMAGE_HEADER_SIZE + 8] ^= 1;
    staging.program_erased(l.candidate_area().0, &tampered);
    request_upgrade(&mut staging, l, SwapType::Test, &mut buf).unwrap();

    let kept = prepare_authenticated_boot(
        &mut boot,
        &mut staging,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        |_, _| true,
    )
    .unwrap();
    assert_eq!(kept.action(), BootAction::BootPrimary);
    assert_eq!(kept.image().header.version.major, 1);
    assert_eq!(
        update_state(&mut staging, l, &mut buf),
        Ok(UpdateState::Idle)
    );
    verify_next_update(&mut boot, &mut staging, l, &v3);

    // Interrupt request_upgrade between mark_swap_type and mark_pending to exercise not_started ResumeSwap.
    let mut boot = BootFlash::new();
    let mut staging = StagingFlash::new();
    boot.program_erased(0, &v1);
    staging.program_erased(l.candidate_area().0, &tampered);
    let mut probe_staging = StagingFlash::new();
    request_upgrade(&mut probe_staging, l, SwapType::Test, &mut buf).unwrap();
    let last_mutation = probe_staging.mutations - 1;
    staging.fail_on_mutation = Some(last_mutation);
    assert_eq!(
        request_upgrade(&mut staging, l, SwapType::Test, &mut buf),
        Err(Error::Flash(FlashError::PowerLoss))
    );
    staging.fail_on_mutation = None;

    let rejected = prepare_authenticated_boot(
        &mut boot,
        &mut staging,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        |_, _| true,
    )
    .unwrap();
    assert_eq!(rejected.action(), BootAction::BootPrimary);
    assert_eq!(rejected.image().header.version.major, 1);
    assert_eq!(
        update_state(&mut staging, l, &mut buf),
        Ok(UpdateState::Idle)
    );
    verify_next_update(&mut boot, &mut staging, l, &v3);
}

#[test]
fn two_storage_candidate_receiver_payload_boot_and_error_attribution() {
    let l = layout();
    let p1 = signed_image(1, 0, 0, b"BITSTREAM-V1");
    let p2 = signed_image(2, 0, 0, b"BITSTREAM-V2-TAIL");
    let probe = PayloadProbe { offset: 8, len: 12 };

    let mut boot = BootFlash::new();
    let mut staging = StagingFlash::new();
    let mut buf = [0u8; 128];
    boot.program_erased(0, &p1);

    let info = authenticate_primary_payload(
        &mut boot,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        probe,
        |_, bytes| bytes == b"BITSTREAM-V1",
    )
    .unwrap();
    assert_eq!(info.header.version.major, 1);
    assert_eq!(
        authenticate_primary_payload(
            &mut boot,
            l,
            &mut buf,
            &mut TestSha256::default(),
            &mut TestVerifier::default(),
            probe,
            |_, _| false,
        ),
        Err(Error::PolicyRejected)
    );
    assert_eq!(
        authenticate_primary_payload(
            &mut boot,
            l,
            &mut buf,
            &mut TestSha256::default(),
            &mut IntegrityOnly,
            probe,
            |_, _| true,
        ),
        Err(Error::InvalidSignature)
    );
    assert_eq!(
        authenticate_primary_payload(
            &mut WideReadFlash::<PRIMARY_SIZE, BOOT_WRITE, BOOT_SECTOR>,
            l,
            &mut buf,
            &mut TestSha256::default(),
            &mut TestVerifier::default(),
            probe,
            |_, _| true,
        ),
        Err(Error::InvalidLayout)
    );
    assert_eq!(
        prepare_authenticated_payload_boot(
            &mut boot,
            &mut staging,
            l,
            &mut buf,
            &mut TestSha256::default(),
            &mut IntegrityOnly,
            probe,
            |_, _| true,
        ),
        Err(Error::InvalidSignature)
    );

    assert_eq!(
        CandidateReceiver::begin(&mut staging, l, 16, &mut buf).err(),
        Some(Error::InvalidImage)
    );
    assert_eq!(
        CandidateReceiver::begin(&mut staging, l, PRIMARY_SIZE + 4, &mut buf).err(),
        Some(Error::InvalidImage)
    );

    let mut rx = CandidateReceiver::begin(&mut staging, l, p2.len(), &mut buf).unwrap();
    assert_eq!(
        rx.write(&mut staging, &[], &mut buf),
        Err(Error::InvalidImage)
    );
    assert_eq!(
        rx.write(&mut staging, &[0; STAGING_WRITE], &mut buf),
        Err(Error::InvalidStatus)
    );
    assert_eq!(
        rx.finish_authenticated_payload(
            &mut staging,
            &mut buf,
            &mut TestSha256::default(),
            &mut TestVerifier::default(),
            probe,
            |_, _| true,
        ),
        Err(Error::InvalidStatus)
    );

    let mut rx = CandidateReceiver::begin(&mut staging, l, p2.len(), &mut buf).unwrap();
    assert_eq!(
        rx.write(&mut staging, &[0; STAGING_WRITE + 1], &mut buf),
        Err(Error::InvalidImage)
    );

    let mut rx = CandidateReceiver::begin(&mut staging, l, p2.len(), &mut buf).unwrap();
    assert_eq!(
        rx.write(&mut staging, &p2, &mut [0u8; 2]),
        Err(Error::BufferTooSmall)
    );

    let rx = CandidateReceiver::begin(&mut staging, l, p2.len(), &mut buf).unwrap();
    assert_eq!(
        rx.finish_authenticated_payload(
            &mut WideReadFlash::<STAGING_SIZE, STAGING_WRITE, STAGING_SECTOR>,
            &mut buf,
            &mut TestSha256::default(),
            &mut TestVerifier::default(),
            probe,
            |_, _| true,
        ),
        Err(Error::InvalidLayout)
    );

    let mut rx = CandidateReceiver::begin(&mut staging, l, p2.len(), &mut buf).unwrap();
    rx.write(&mut staging, &p2, &mut buf).unwrap();
    assert_eq!(
        rx.finish_authenticated_payload(
            &mut staging,
            &mut buf,
            &mut TestSha256::default(),
            &mut IntegrityOnly,
            probe,
            |_, _| true,
        ),
        Err(Error::InvalidSignature)
    );

    let mut rx = CandidateReceiver::begin(&mut staging, l, p2.len(), &mut buf).unwrap();
    rx.write(&mut staging, &p2, &mut buf).unwrap();
    assert_eq!(
        rx.finish_authenticated_payload(
            &mut staging,
            &mut buf,
            &mut TestSha256::default(),
            &mut TestVerifier::default(),
            probe,
            |_, _| false,
        ),
        Err(Error::PolicyRejected)
    );

    // Image extending past receiver length into erased trailing bytes must fail.
    let truncated_len = p2.len() - 4;
    let mut rx = CandidateReceiver::begin(&mut staging, l, truncated_len, &mut buf).unwrap();
    rx.write(&mut staging, &p2[..truncated_len], &mut buf)
        .unwrap();
    staging.program_erased(
        l.candidate_area().0 + truncated_len as u32,
        &p2[truncated_len..],
    );
    assert_eq!(
        rx.finish_authenticated_payload(
            &mut staging,
            &mut buf,
            &mut TestSha256::default(),
            &mut TestVerifier::default(),
            probe,
            |_, _| true,
        ),
        Err(Error::InvalidImage)
    );

    // p2 length is not a multiple of STAGING_WRITE so the final chunk exercises 0xFF tail padding.
    assert_ne!(p2.len() % STAGING_WRITE, 0);
    let mut rx = CandidateReceiver::begin(&mut staging, l, p2.len(), &mut buf).unwrap();
    for chunk in p2.chunks(3 * STAGING_WRITE) {
        rx.write(&mut staging, chunk, &mut buf).unwrap();
    }
    rx.finish_authenticated_payload(
        &mut staging,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        probe,
        |info, bytes| info.offset == 0 && bytes == b"BITSTREAM-V2",
    )
    .unwrap();
    assert_eq!(
        CandidateReceiver::begin(&mut staging, l, p2.len(), &mut buf).err(),
        Some(Error::InvalidStatus)
    );

    boot.mutations = 0;
    boot.fail_on_mutation = Some(0);
    let boot_err = prepare_authenticated_payload_boot(
        &mut boot,
        &mut staging,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        probe,
        |_, bytes| bytes.starts_with(b"BITSTREAM-"),
    );
    assert_eq!(
        boot_err,
        Err(Error::Flash(StorageError::Boot(FlashError::PowerLoss)))
    );
    boot.fail_on_mutation = None;

    let resumed = prepare_authenticated_payload_boot(
        &mut boot,
        &mut staging,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        probe,
        |_, bytes| bytes.starts_with(b"BITSTREAM-"),
    )
    .unwrap();
    assert_eq!(resumed.action(), BootAction::ResumeSwap);
    assert_eq!(resumed.image().header.version.major, 2);

    let backup_off = l.backup_area().unwrap().0 as usize;
    staging.bytes[backup_off + IMAGE_HEADER_SIZE + 8] ^= 1;
    let refused = prepare_authenticated_payload_boot(
        &mut boot,
        &mut staging,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        probe,
        |_, bytes| bytes.starts_with(b"BITSTREAM-"),
    )
    .unwrap();
    assert_eq!(refused.action(), BootAction::RevertRefused);
    assert_eq!(refused.image().header.version.major, 2);
}

#[test]
fn two_storage_power_loss_recovers_forward_permanent_revert_and_cleanup() {
    let l = layout();
    let v1 = signed_image(1, PRIMARY_SP, PRIMARY_RESET, b"img-v1!!");
    let v2 = signed_image(2, PRIMARY_SP, CANDIDATE_RESET, b"img-v2!!");
    let v3 = signed_image(3, PRIMARY_SP, CANDIDATE_RESET, b"img-v3!!");
    let mut buf = [0u8; 128];

    let make_pending = |swap_type| {
        let mut boot = BootFlash::new();
        let mut staging = StagingFlash::new();
        let mut buf = [0u8; 128];
        boot.program_erased(0, &v1);
        staging.program_erased(l.candidate_area().0, &v2);
        request_upgrade(&mut staging, l, swap_type, &mut buf).unwrap();
        boot.mutations = 0;
        staging.mutations = 0;
        (boot, staging)
    };

    for swap_type in [SwapType::Test, SwapType::Permanent] {
        let (mut b0, mut s0) = make_pending(swap_type);
        prepare_authenticated_boot(
            &mut b0,
            &mut s0,
            l,
            &mut buf,
            &mut TestSha256::default(),
            &mut TestVerifier::default(),
            |_, _| true,
        )
        .unwrap();

        for (fault_boot, total) in [(false, s0.mutations), (true, b0.mutations)] {
            for (cut, torn) in cuts(total) {
                let (mut boot, mut staging) = make_pending(swap_type);
                boot.torn = torn;
                staging.torn = torn;
                let expected_err = if fault_boot {
                    boot.fail_on_mutation = Some(cut);
                    Error::Flash(StorageError::Boot(FlashError::PowerLoss))
                } else {
                    staging.fail_on_mutation = Some(cut);
                    Error::Flash(StorageError::Staging(FlashError::PowerLoss))
                };
                assert_eq!(
                    prepare_authenticated_boot(
                        &mut boot,
                        &mut staging,
                        l,
                        &mut buf,
                        &mut TestSha256::default(),
                        &mut TestVerifier::default(),
                        |_, _| true,
                    ),
                    Err(expected_err)
                );
                boot.fail_on_mutation = None;
                staging.fail_on_mutation = None;

                let recovered = prepare_authenticated_boot(
                    &mut boot,
                    &mut staging,
                    l,
                    &mut buf,
                    &mut TestSha256::default(),
                    &mut TestVerifier::default(),
                    |_, _| true,
                )
                .unwrap();
                // A torn final request erase leaves a completed unconfirmed trial.
                if torn && !fault_boot && cut + 1 == total && swap_type == SwapType::Test {
                    assert_eq!(recovered.action(), BootAction::Revert);
                    assert_eq!(recovered.image().header.version.major, 1);
                    verify_next_update(&mut boot, &mut staging, l, &v3);
                    continue;
                }
                assert_eq!(recovered.image().header.version.major, 2);
                let expected_state = if swap_type == SwapType::Permanent {
                    UpdateState::Confirmed
                } else {
                    UpdateState::RunningTest
                };
                assert_eq!(update_state(&mut staging, l, &mut buf), Ok(expected_state));
                if swap_type == SwapType::Test {
                    confirm_image(&mut staging, l, &mut buf).unwrap();
                }
                verify_next_update(&mut boot, &mut staging, l, &v3);
            }
        }
    }

    let make_running_test = || {
        let (mut boot, mut staging) = make_pending(SwapType::Test);
        let mut buf = [0u8; 128];
        prepare_authenticated_boot(
            &mut boot,
            &mut staging,
            l,
            &mut buf,
            &mut TestSha256::default(),
            &mut TestVerifier::default(),
            |_, _| true,
        )
        .unwrap();
        boot.mutations = 0;
        staging.mutations = 0;
        (boot, staging)
    };
    let (mut b0, mut s0) = make_running_test();
    prepare_authenticated_boot(
        &mut b0,
        &mut s0,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        |_, _| true,
    )
    .unwrap();
    for (fault_boot, total) in [(false, s0.mutations), (true, b0.mutations)] {
        for (cut, torn) in cuts(total) {
            let (mut boot, mut staging) = make_running_test();
            boot.torn = torn;
            staging.torn = torn;
            let expected_err = if fault_boot {
                boot.fail_on_mutation = Some(cut);
                Error::Flash(StorageError::Boot(FlashError::PowerLoss))
            } else {
                staging.fail_on_mutation = Some(cut);
                Error::Flash(StorageError::Staging(FlashError::PowerLoss))
            };
            assert_eq!(
                prepare_authenticated_boot(
                    &mut boot,
                    &mut staging,
                    l,
                    &mut buf,
                    &mut TestSha256::default(),
                    &mut TestVerifier::default(),
                    |_, _| true,
                ),
                Err(expected_err)
            );
            boot.fail_on_mutation = None;
            staging.fail_on_mutation = None;

            let recovered = prepare_authenticated_boot(
                &mut boot,
                &mut staging,
                l,
                &mut buf,
                &mut TestSha256::default(),
                &mut TestVerifier::default(),
                |_, _| true,
            )
            .unwrap();
            assert_eq!(recovered.image().header.version.major, 1);
            assert_eq!(
                update_state(&mut staging, l, &mut buf),
                Ok(UpdateState::Idle)
            );
            verify_next_update(&mut boot, &mut staging, l, &v3);
        }
    }

    // Power cut on every mutation of confirmed -> Idle reboot cleanup must preserve v2 and settle to Idle.
    let make_confirmed = || {
        let (boot, mut staging) = make_running_test();
        let mut buf = [0u8; 128];
        confirm_image(&mut staging, l, &mut buf).unwrap();
        staging.mutations = 0;
        (boot, staging)
    };
    let (mut b0, mut s0) = make_confirmed();
    prepare_authenticated_boot(
        &mut b0,
        &mut s0,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        |_, _| true,
    )
    .unwrap();
    for (cut, torn) in cuts(s0.mutations) {
        let (mut boot, mut staging) = make_confirmed();
        boot.torn = torn;
        staging.torn = torn;
        staging.fail_on_mutation = Some(cut);
        assert_eq!(
            prepare_authenticated_boot(
                &mut boot,
                &mut staging,
                l,
                &mut buf,
                &mut TestSha256::default(),
                &mut TestVerifier::default(),
                |_, _| true,
            ),
            Err(Error::Flash(StorageError::Staging(FlashError::PowerLoss)))
        );
        staging.fail_on_mutation = None;
        let recovered = prepare_authenticated_boot(
            &mut boot,
            &mut staging,
            l,
            &mut buf,
            &mut TestSha256::default(),
            &mut TestVerifier::default(),
            |_, _| true,
        )
        .unwrap();
        assert_eq!(recovered.action(), BootAction::BootPrimary);
        assert_eq!(recovered.image().header.version.major, 2);
        // A torn cleanup marker is retired first. The confirmed primary is still intact.
        if torn && cut == 1 {
            assert_eq!(
                update_state(&mut staging, l, &mut buf),
                Ok(UpdateState::Confirmed)
            );
            let next = prepare_authenticated_boot(
                &mut boot,
                &mut staging,
                l,
                &mut buf,
                &mut TestSha256::default(),
                &mut TestVerifier::default(),
                |_, _| true,
            )
            .unwrap();
            assert_eq!(next.image().header.version.major, 2);
        }
        assert_eq!(
            update_state(&mut staging, l, &mut buf),
            Ok(UpdateState::Idle),
            "cut {cut} torn {torn}"
        );
        verify_next_update(&mut boot, &mut staging, l, &v3);
    }

    // Corrupt secondary trailer while RunningTest must clean secondary and still revert to v1.
    let (mut boot, mut staging) = make_running_test();
    let sec_trailer_off = l.secondary_trailer::<StagingFlash>().unwrap().slot.offset as usize;
    staging.bytes[sec_trailer_off + TRAILER_SIZE - 1] = 0x00;
    let reverted = prepare_authenticated_boot(
        &mut boot,
        &mut staging,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        |_, _| true,
    )
    .unwrap();
    assert_eq!(reverted.action(), BootAction::Revert);
    assert_eq!(reverted.image().header.version.major, 1);
    assert_eq!(
        update_state(&mut staging, l, &mut buf),
        Ok(UpdateState::Idle)
    );
    verify_next_update(&mut boot, &mut staging, l, &v3);

    // Corrupt primary trailer in Idle must be cleaned while keeping primary booted.
    let mut boot = BootFlash::new();
    let mut staging = StagingFlash::new();
    boot.program_erased(0, &v1);
    let pri_trailer_off = l.primary_trailer::<StagingFlash>().unwrap().slot.offset as usize;
    staging.bytes[pri_trailer_off + TRAILER_SIZE - 1] = 0x00;
    let cleaned = prepare_authenticated_boot(
        &mut boot,
        &mut staging,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        |_, _| true,
    )
    .unwrap();
    assert_eq!(cleaned.action(), BootAction::BootPrimary);
    assert_eq!(cleaned.image().header.version.major, 1);
    assert_eq!(
        update_state(&mut staging, l, &mut buf),
        Ok(UpdateState::Idle)
    );
    verify_next_update(&mut boot, &mut staging, l, &v3);
}

#[test]
fn rejected_permanent_resume_survives_interrupted_rollback() {
    let l = layout();
    let v1 = signed_image(1, PRIMARY_SP, PRIMARY_RESET, b"boot-v1!");
    let v2 = signed_image(2, PRIMARY_SP, CANDIDATE_RESET, b"boot-v2!");
    let v3 = signed_image(3, PRIMARY_SP, CANDIDATE_RESET, b"boot-v3!");
    let run = |boot: &mut BootFlash, staging: &mut StagingFlash| {
        prepare_authenticated_boot(
            boot,
            staging,
            l,
            &mut [0; 128],
            &mut TestSha256::default(),
            &mut TestVerifier::default(),
            |_, _| true,
        )
    };
    let interrupted = || {
        let mut boot = BootFlash::new();
        let mut staging = StagingFlash::new();
        boot.program_erased(0, &v1);
        staging.program_erased(l.candidate_area().0, &v2);
        request_upgrade(&mut staging, l, SwapType::Permanent, &mut [0; 128]).unwrap();
        boot.fail_on_mutation = Some(0);
        assert_eq!(
            run(&mut boot, &mut staging),
            Err(Error::Flash(StorageError::Boot(FlashError::PowerLoss)))
        );
        boot.fail_on_mutation = None;
        // The first backup sector is durable. Resume will copy the damaged candidate.
        staging.bytes[IMAGE_HEADER_SIZE + 8] ^= 1;
        staging.mutations = 0;
        (boot, staging)
    };
    let (mut boot, mut staging) = interrupted();
    assert_eq!(
        run(&mut boot, &mut staging).unwrap().action(),
        BootAction::Revert
    );
    assert_eq!(&boot.bytes[..v1.len()], v1);
    let count = staging.mutations;
    for (cut, torn) in cuts(count) {
        let (mut boot, mut staging) = interrupted();
        staging.fail_on_mutation = Some(cut);
        staging.torn = torn;
        assert_eq!(
            run(&mut boot, &mut staging),
            Err(Error::Flash(StorageError::Staging(FlashError::PowerLoss)))
        );
        staging.fail_on_mutation = None;
        let recovered =
            run(&mut boot, &mut staging).unwrap_or_else(|e| panic!("cut {cut} torn {torn}: {e:?}"));
        assert_eq!(recovered.image().header.version.major, 1);
        assert_eq!(&boot.bytes[..v1.len()], v1);
        assert_eq!(
            update_state(&mut staging, l, &mut [0; 128]),
            Ok(UpdateState::Idle)
        );
        verify_next_update(&mut boot, &mut staging, l, &v3);
    }
}

struct FailInstalledCheck(bool);

impl ImageVerifier for FailInstalledCheck {
    const SCHEME: Option<u16> = TestVerifier::SCHEME;
    const MAX_SIGNATURE_SIZE: usize = TestVerifier::MAX_SIGNATURE_SIZE;
    fn verify(&mut self, digest: &[u8], signature: &[u8]) -> Result<(), AuthenticationError> {
        if self.0 {
            return Err(AuthenticationError::BackendFailure);
        }
        self.0 = true;
        TestVerifier::default().verify(digest, signature)
    }
}

#[test]
fn permanent_backend_failure_retries_installed_verification_before_commit() {
    let l = layout();
    let mut boot = BootFlash::new();
    let mut staging = StagingFlash::new();
    let mut buf = [0; 128];
    boot.program_erased(0, &signed_image(1, PRIMARY_SP, PRIMARY_RESET, b"boot-v1!"));
    staging.program_erased(
        l.candidate_area().0,
        &signed_image(2, PRIMARY_SP, CANDIDATE_RESET, b"boot-v2!"),
    );
    request_upgrade(&mut staging, l, SwapType::Permanent, &mut buf).unwrap();
    assert_eq!(
        prepare_authenticated_boot(
            &mut boot,
            &mut staging,
            l,
            &mut buf,
            &mut TestSha256::default(),
            &mut FailInstalledCheck(false),
            |_, _| true
        ),
        Err(Error::CryptoBackendFailure)
    );
    assert_eq!(
        update_state(&mut staging, l, &mut buf),
        Ok(UpdateState::SwapInProgress)
    );
    let writes = boot.mutations;
    let retry = prepare_authenticated_boot(
        &mut boot,
        &mut staging,
        l,
        &mut buf,
        &mut TestSha256::default(),
        &mut TestVerifier::default(),
        |_, _| true,
    )
    .unwrap();
    assert_eq!(retry.action(), BootAction::ResumeSwap);
    assert_eq!(retry.image().header.version.major, 2);
    assert_eq!(boot.mutations, writes);
    assert_eq!(
        update_state(&mut staging, l, &mut buf),
        Ok(UpdateState::Confirmed)
    );
}
