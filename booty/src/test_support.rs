use embedded_storage::nor_flash::{
    ErrorType, NorFlash, NorFlashError, NorFlashErrorKind, ReadNorFlash, check_erase, check_read,
    check_write,
};

use crate::ERASED;

pub(crate) const SECTOR: usize = 16;
pub(crate) const WRITE: usize = 4;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum FlashError {
    Bounds,
    Align,
    Program,
    Io,
}

impl NorFlashError for FlashError {
    fn kind(&self) -> NorFlashErrorKind {
        match self {
            Self::Bounds => NorFlashErrorKind::OutOfBounds,
            Self::Align => NorFlashErrorKind::NotAligned,
            Self::Program | Self::Io => NorFlashErrorKind::Other,
        }
    }
}

pub(crate) struct MemFlash<const N: usize> {
    pub(crate) bytes: [u8; N],
}

impl<const N: usize> MemFlash<N> {
    pub(crate) fn new() -> Self {
        Self { bytes: [ERASED; N] }
    }

    pub(crate) fn program_erased(&mut self, offset: u32, bytes: &[u8]) {
        let offset = offset as usize;
        assert!(
            self.bytes[offset..offset + bytes.len()]
                .iter()
                .all(|byte| *byte == ERASED)
        );
        self.bytes[offset..offset + bytes.len()].copy_from_slice(bytes);
    }
}

impl<const N: usize> ErrorType for MemFlash<N> {
    type Error = FlashError;
}

impl<const N: usize> ReadNorFlash for MemFlash<N> {
    const READ_SIZE: usize = 1;

    fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
        check_read(self, offset, bytes.len()).map_err(map_flash_error)?;
        bytes.copy_from_slice(&self.bytes[offset as usize..offset as usize + bytes.len()]);
        Ok(())
    }

    fn capacity(&self) -> usize {
        N
    }
}

impl<const N: usize> NorFlash for MemFlash<N> {
    const WRITE_SIZE: usize = WRITE;
    const ERASE_SIZE: usize = SECTOR;

    fn erase(&mut self, from: u32, to: u32) -> Result<(), Self::Error> {
        check_erase(self, from, to).map_err(map_flash_error)?;
        self.bytes[from as usize..to as usize].fill(ERASED);
        Ok(())
    }

    fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
        check_write(self, offset, bytes.len()).map_err(map_flash_error)?;
        for (index, byte) in bytes.iter().enumerate() {
            let current = self.bytes[offset as usize + index];
            if byte | current != current {
                return Err(FlashError::Program);
            }
        }
        for (index, byte) in bytes.iter().enumerate() {
            self.bytes[offset as usize + index] &= byte;
        }
        Ok(())
    }
}

fn map_flash_error(error: NorFlashErrorKind) -> FlashError {
    match error {
        NorFlashErrorKind::NotAligned => FlashError::Align,
        NorFlashErrorKind::OutOfBounds => FlashError::Bounds,
        _ => FlashError::Program,
    }
}
