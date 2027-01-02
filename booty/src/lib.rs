#![cfg_attr(not(test), no_std)]
#![deny(unsafe_code)]
#![deny(missing_docs)]
//! Bootloader for embedded devices.
//! Validates MCU firmware images over byte-addressable
//! [`embedded_storage::nor_flash::ReadNorFlash`].
//! Use [`bootloader::prepare_authenticated_single_image_boot`] for signed images.
//! [`bootloader::prepare_single_image_boot`] checks integrity only.

mod addr;
mod authentication;
mod boot;
mod error;
mod image;
mod integrity;

#[cfg(test)]
pub(crate) mod test_support;

pub use error::Error;

/// Reset-time bootloader image validation APIs.
pub mod bootloader {
    pub use crate::authentication::{
        AuthenticationError, ImageVerifier, IntegrityOnly, TLV_SIGNATURE_TYPE,
    };
    pub use crate::boot::{
        PreparedSingleImage, prepare_authenticated_single_image_boot, prepare_single_image_boot,
    };
    pub use crate::image::{
        BootTarget, IMAGE_HEADER_SIZE, ImageHasher, ImageHeader, ImageInfo, ImageVersion,
        SignatureHasher,
    };
    pub use crate::integrity::Crc32Hasher;

    /// Image-format constants (header and TLV layout inspired by MCUboot, with Booty-specific magics).
    pub mod image_format {
        pub use crate::image::{
            IMAGE_HEADER_SIZE, IMAGE_MAGIC, TLV_ENTRY_SIZE, TLV_HASH_TYPE, TLV_INFO_MAGIC,
            TLV_INFO_SIZE,
        };
    }
}

#[cfg(test)]
pub(crate) const ERASED: u8 = 0xFF;
pub(crate) const ERASED_U32: u32 = 0xFFFF_FFFF;
