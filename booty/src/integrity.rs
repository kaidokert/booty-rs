//! Portable integrity checks for unsigned images.

use crate::{Error, bootloader::ImageHasher};

/// Table-free CRC-32/ISO-HDLC hasher emitting a 4-byte little-endian digest (integrity only, not authentication).
#[derive(Debug, Clone, Copy)]
pub struct Crc32Hasher(u32);

impl Default for Crc32Hasher {
    fn default() -> Self {
        Self(u32::MAX)
    }
}

impl ImageHasher for Crc32Hasher {
    const HASH_SIZE: usize = 4;

    fn reset(&mut self) {
        self.0 = u32::MAX;
    }

    fn update(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 ^= u32::from(byte);
            for _ in 0..8 {
                self.0 = (self.0 >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(self.0 & 1));
            }
        }
    }

    fn finish(&mut self, output: &mut [u8]) -> Result<(), Error<core::convert::Infallible>> {
        let target = output.get_mut(..4).ok_or(Error::BufferTooSmall)?;
        target.copy_from_slice(&(!self.0).to_le_bytes());
        self.reset();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_check_value_and_streaming() {
        let mut hasher = Crc32Hasher::default();
        let mut out = [0; 4];
        hasher.update(b"123456789");
        hasher.finish(&mut out).unwrap();
        assert_eq!(out, 0xcbf4_3926_u32.to_le_bytes());
        hasher.update(b"1234");
        hasher.update(b"");
        hasher.update(b"56789");
        hasher.finish(&mut out).unwrap();
        assert_eq!(out, 0xcbf4_3926_u32.to_le_bytes());
        hasher.finish(&mut out).unwrap();
        assert_eq!(out, [0; 4]);
    }

    #[test]
    fn explicit_reset_and_short_output() {
        let mut hasher = Crc32Hasher::default();
        hasher.update(b"discard");
        hasher.reset();
        hasher.update(b"123456789");
        assert_eq!(hasher.finish(&mut [0; 3]), Err(Error::BufferTooSmall));
        let mut out = [0xaa; 5];
        hasher.finish(&mut out).unwrap();
        assert_eq!(out, [0x26, 0x39, 0xf4, 0xcb, 0xaa]);
    }
}
