use booty::Error;
use booty::bootloader::{AuthenticationError, ImageHasher, ImageVerifier, SignatureHasher};
use sha2::{Digest, Sha256};

#[derive(Default)]
pub(super) struct TestSha256(Sha256);

impl ImageHasher for TestSha256 {
    const HASH_SIZE: usize = 32;

    fn reset(&mut self) {
        self.0 = Sha256::new();
    }

    fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    fn finish(&mut self, output: &mut [u8]) -> Result<(), Error<core::convert::Infallible>> {
        let digest = output
            .get_mut(..Self::HASH_SIZE)
            .ok_or(Error::BufferTooSmall)?;
        digest.copy_from_slice(&core::mem::take(&mut self.0).finalize());
        Ok(())
    }
}

impl SignatureHasher for TestSha256 {}

const TEST_SCHEME: u16 = 1;

#[derive(Default)]
pub(super) struct TestVerifier {
    pub(super) reject: bool,
}

impl ImageVerifier for TestVerifier {
    const SCHEME: Option<u16> = Some(TEST_SCHEME);
    const MAX_SIGNATURE_SIZE: usize = 32;

    fn verify(&mut self, digest: &[u8], signature: &[u8]) -> Result<(), AuthenticationError> {
        let digest = digest
            .try_into()
            .map_err(|_| AuthenticationError::Rejected)?;
        if !self.reject && signature == mock_signature(digest) {
            Ok(())
        } else {
            Err(AuthenticationError::Rejected)
        }
    }
}

// Keep the signature distinct so passing the digest twice fails verification.
pub(super) fn mock_signature(digest: [u8; 32]) -> [u8; 32] {
    digest.map(|byte| byte ^ 0xa5)
}
