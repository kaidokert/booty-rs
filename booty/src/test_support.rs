use embedded_storage::nor_flash::{
    ErrorType, NorFlashError, NorFlashErrorKind, ReadNorFlash, check_read,
};

use crate::ERASED;

pub(crate) const SECTOR: usize = 16;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum FlashError {
    Bounds,
    Io,
}

impl NorFlashError for FlashError {
    fn kind(&self) -> NorFlashErrorKind {
        match self {
            Self::Bounds => NorFlashErrorKind::OutOfBounds,
            Self::Io => NorFlashErrorKind::Other,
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
        check_read(self, offset, bytes.len()).map_err(|_| FlashError::Bounds)?;
        bytes.copy_from_slice(&self.bytes[offset as usize..offset as usize + bytes.len()]);
        Ok(())
    }

    fn capacity(&self) -> usize {
        N
    }
}
