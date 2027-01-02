/// Errors returned by bootloader operations.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Error<E> {
    /// Underlying flash driver error.
    Flash(E),
    /// Provided buffer is too small or digest size exceeds 64 bytes.
    BufferTooSmall,
    /// Slot, trailer, image-area, or flash geometry is invalid.
    InvalidLayout,
    /// Image header, size, vector table, or TLV structure is malformed.
    InvalidImage,
    /// Board policy rejected the image or its vectors.
    PolicyRejected,
    /// Image hash TLV is missing, duplicated, wrong size, or does not match.
    InvalidHash,
    /// Signature TLV is missing when required, duplicated, malformed, or rejected.
    InvalidSignature,
    /// Hash or signature backend failed to complete; callers may retry after recovery.
    CryptoBackendFailure,
    /// Trailer, swap-status, or transfer state is invalid or corrupt.
    InvalidStatus,
}

pub(crate) fn map_infallible<E>(error: Error<core::convert::Infallible>) -> Error<E> {
    match error {
        Error::Flash(error) => match error {},
        Error::BufferTooSmall => Error::BufferTooSmall,
        Error::InvalidLayout => Error::InvalidLayout,
        Error::InvalidImage => Error::InvalidImage,
        Error::PolicyRejected => Error::PolicyRejected,
        Error::InvalidHash => Error::InvalidHash,
        Error::InvalidSignature => Error::InvalidSignature,
        Error::CryptoBackendFailure => Error::CryptoBackendFailure,
        Error::InvalidStatus => Error::InvalidStatus,
    }
}

impl<E> Error<E> {
    pub(crate) fn map_flash<E2>(self, map: impl FnOnce(E) -> E2) -> Error<E2> {
        match self {
            Self::Flash(error) => Error::Flash(map(error)),
            Self::BufferTooSmall => Error::BufferTooSmall,
            Self::InvalidLayout => Error::InvalidLayout,
            Self::InvalidImage => Error::InvalidImage,
            Self::PolicyRejected => Error::PolicyRejected,
            Self::InvalidHash => Error::InvalidHash,
            Self::InvalidSignature => Error::InvalidSignature,
            Self::CryptoBackendFailure => Error::CryptoBackendFailure,
            Self::InvalidStatus => Error::InvalidStatus,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_all_non_flash_errors() {
        for (input, expected) in [
            (Error::BufferTooSmall, Error::<u8>::BufferTooSmall),
            (Error::InvalidLayout, Error::InvalidLayout),
            (Error::InvalidImage, Error::InvalidImage),
            (Error::PolicyRejected, Error::PolicyRejected),
            (Error::InvalidHash, Error::InvalidHash),
            (Error::InvalidSignature, Error::InvalidSignature),
            (Error::CryptoBackendFailure, Error::CryptoBackendFailure),
            (Error::InvalidStatus, Error::InvalidStatus),
        ] {
            assert_eq!(map_infallible::<u8>(input), expected);
            assert_eq!(expected.map_flash(u16::from), map_infallible::<u16>(input));
        }
        assert_eq!(Error::Flash(7u8).map_flash(u16::from), Error::Flash(7u16));
    }
}
