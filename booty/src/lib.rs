#![cfg_attr(not(test), no_std)]
#![deny(unsafe_code)]
#![deny(missing_docs)]
//! Embedded bootloader for image validation, single-slot updates, and rollback-capable offset swap.
//! Use [`bootloader`] at reset and [`app`] from running firmware to stage or confirm updates.

mod addr;
mod authentication;
mod boot;
mod error;
mod image;
mod integrity;
mod ram_boot;
mod single_slot;
mod staging;
mod swap;
mod trailer;
pub mod two_storage;
mod watchdog;

#[cfg(test)]
pub(crate) mod test_support;

pub use error::Error;

/// Running-application APIs for staging, requesting, inspecting, and confirming updates.
pub mod app {
    pub use crate::boot::{UpdateState, confirm_image, request_upgrade, update_state};
    pub use crate::staging::{StagedUpdate, UpdateReceiver};
    pub use crate::swap::OffsetSwapLayout;
    pub use crate::trailer::{Slot, SwapType, marker_buffer_len};
}

/// Reset-time bootloader APIs for image validation, single-slot updates, and dual-slot offset swap.
pub mod bootloader {
    pub use crate::authentication::{
        AuthenticationError, ImageVerifier, IntegrityOnly, TLV_SIGNATURE_TYPE,
    };
    pub use crate::boot::{
        BootAction, BootSlot, PayloadProbe, PreparedBoot, PreparedPayloadBoot, PreparedSingleImage,
        authenticate_payload_image, prepare_authenticated_boot, prepare_authenticated_payload_boot,
        prepare_authenticated_single_image_boot, prepare_boot, prepare_boot_with_validator,
        prepare_single_image_boot,
    };
    pub use crate::image::{
        BootTarget, IMAGE_HEADER_SIZE, ImageHasher, ImageHeader, ImageInfo, ImageVersion,
        SignatureHasher,
    };
    pub use crate::integrity::Crc32Hasher;
    pub use crate::ram_boot::{PreparedRamBoot, RamDestination, prepare_authenticated_ram_boot};
    pub use crate::single_slot::{MAX_COMMIT_UNIT, SlotWriter};
    pub use crate::swap::{OffsetSwapLayout, SwapOutcome};
    pub use crate::trailer::{Slot, SwapType, marker_buffer_len};
    pub use crate::watchdog::WatchdogHasher;

    /// Image-format constants (header and TLV layout inspired by MCUboot, with Booty-specific magics).
    pub mod image_format {
        pub use crate::image::{
            IMAGE_HEADER_SIZE, IMAGE_MAGIC, TLV_ENTRY_SIZE, TLV_HASH_TYPE, TLV_INFO_MAGIC,
            TLV_INFO_SIZE,
        };
        pub use crate::trailer::TRAILER_MAGIC;
    }

    #[doc(hidden)]
    /// Diagnostic trailer inspection helpers.
    pub mod inspect {
        pub use crate::boot::read_boot_action;
        pub use crate::trailer::TrailerLayout;
    }

    #[doc(hidden)]
    /// Low-level swap and trailer marker helpers.
    pub mod low_level {
        pub use crate::swap::{SectorStatus, read_sector_status, swap_using_offset};
        pub use crate::trailer::mark_swap_type;
    }
}

pub(crate) const ERASED: u8 = 0xFF;
pub(crate) const ERASED_U32: u32 = 0xFFFF_FFFF;
pub(crate) const OLD_SAVED: u8 = 0x01;
pub(crate) const NEW_INSTALLED: u8 = 0x02;
pub(crate) const COPY_DONE: u8 = 0x01;
pub(crate) const CONFIRMED: u8 = 0x01;
pub(crate) const SWAP_TYPE_TEST: u8 = 0x01;
pub(crate) const SWAP_TYPE_PERMANENT: u8 = 0x02;
pub(crate) const SWAP_TYPE_REVERT: u8 = 0x03;

/// ```compile_fail,E0277
/// use booty::bootloader::{Crc32Hasher, SignatureHasher};
/// fn require_digest<H: SignatureHasher>() {}
/// fn main() {
///     require_digest::<Crc32Hasher>();
/// }
/// ```
///
/// ```compile_fail,E0277
/// use booty::bootloader::{Crc32Hasher, SignatureHasher, WatchdogHasher};
/// fn require_digest<H: SignatureHasher>() {}
/// fn main() {
///     require_digest::<WatchdogHasher<Crc32Hasher, fn()>>();
/// }
/// ```
#[doc(hidden)]
pub mod __compile_fail_doctests {}
