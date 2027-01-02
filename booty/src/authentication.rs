//! Image authentication policy independent of cryptographic implementation.

/// Signature envelope TLV entry type.
pub const TLV_SIGNATURE_TYPE: u8 = 0xa0;

/// Trusted verifier for an image digest with a fixed signature scheme.
pub trait ImageVerifier {
    /// Required signature scheme, or `None` for integrity-only policy.
    const SCHEME: Option<u16>;

    /// Maximum signature length in bytes (excluding the 2-byte TLV scheme prefix).
    const MAX_SIGNATURE_SIZE: usize;

    /// Authenticate `digest` against `signature`.
    fn verify(&mut self, digest: &[u8], signature: &[u8]) -> Result<(), AuthenticationError>;
}

/// Distinguishes a negative image verdict from a backend that could not complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthenticationError {
    /// Completed check rejected the signature, key, or encoding.
    Rejected,
    /// Verification could not complete; not a verdict on the image.
    BackendFailure,
}

/// Explicit integrity-only policy (`SCHEME = None`).
#[derive(Debug, Clone, Copy, Default)]
pub struct IntegrityOnly;

impl ImageVerifier for IntegrityOnly {
    const SCHEME: Option<u16> = None;
    const MAX_SIGNATURE_SIZE: usize = 0;

    fn verify(&mut self, _: &[u8], _: &[u8]) -> Result<(), AuthenticationError> {
        Err(AuthenticationError::Rejected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integrity_only_rejects_direct_verify() {
        assert_eq!(IntegrityOnly::SCHEME, None);
        assert_eq!(IntegrityOnly::MAX_SIGNATURE_SIZE, 0);
        assert_eq!(
            IntegrityOnly.verify(&[], &[]),
            Err(AuthenticationError::Rejected)
        );
    }
}
