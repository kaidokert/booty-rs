#[cfg(test)]
use crate::authentication::IntegrityOnly;
use crate::authentication::{AuthenticationError, ImageVerifier, TLV_SIGNATURE_TYPE};
use embedded_storage::nor_flash::ReadNorFlash;

use crate::addr::{add_addr, prefix_mut, read_byte, read_u16, read_u32};
use crate::error::map_infallible;
use crate::{ERASED_U32, Error};

/// Booty image header magic (`"BTY1"` little-endian) at the start of an image.
pub const IMAGE_MAGIC: u32 = u32::from_le_bytes(*b"BTY1");
/// Size in bytes of the fixed portion of a Booty image header.
pub const IMAGE_HEADER_SIZE: usize = 32;
/// Magic (`"BT"` little-endian) for the Booty TLV info header.
pub const TLV_INFO_MAGIC: u16 = u16::from_le_bytes(*b"BT");
/// TLV entry type containing the image hash.
pub const TLV_HASH_TYPE: u8 = 0x10;
/// Size in bytes of a TLV info header.
pub const TLV_INFO_SIZE: usize = 4;
/// Size in bytes of a TLV entry header.
pub const TLV_ENTRY_SIZE: usize = 4;

const SUPPORTED_IMAGE_FLAGS: u32 = 0;

/// Version fields from a Booty image header.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct ImageVersion {
    /// Major version component.
    pub major: u8,
    /// Minor version component.
    pub minor: u8,
    /// Revision component.
    pub revision: u16,
    /// Build number component.
    pub build: u32,
}

/// Parsed fixed Booty image header.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct ImageHeader {
    /// Load address from the image header.
    pub load_addr: u32,
    /// Total image header length before the vector table and payload.
    pub header_size: u16,
    /// Length of the protected TLV area immediately after the payload.
    pub protected_tlv_size: u16,
    /// Application payload length, excluding the header and protected TLVs.
    pub image_size: u32,
    /// Raw Booty image flags.
    pub flags: u32,
    /// Image version from the header.
    pub version: ImageVersion,
}

impl ImageHeader {
    fn empty() -> Self {
        Self {
            load_addr: 0,
            header_size: 0,
            protected_tlv_size: 0,
            image_size: 0,
            flags: 0,
            version: ImageVersion {
                major: 0,
                minor: 0,
                revision: 0,
                build: 0,
            },
        }
    }

    /// Parse the fixed image header from at least [`IMAGE_HEADER_SIZE`] little-endian bytes.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error<core::convert::Infallible>> {
        let mut header = Self::empty();
        Self::parse_into(bytes, &mut header)?;
        Ok(header)
    }

    fn parse_into(bytes: &[u8], out: &mut Self) -> Result<(), Error<core::convert::Infallible>> {
        if bytes.len() < IMAGE_HEADER_SIZE {
            return Err(Error::BufferTooSmall);
        }

        let magic = read_u32(bytes)?;
        if magic != IMAGE_MAGIC {
            return Err(Error::InvalidImage);
        }

        let header_size = read_u16(bytes.get(8..10).ok_or(Error::BufferTooSmall)?)?;
        if usize::from(header_size) < IMAGE_HEADER_SIZE
            || !usize::from(header_size).is_multiple_of(4)
        {
            return Err(Error::InvalidImage);
        }

        out.load_addr = read_u32(bytes.get(4..8).ok_or(Error::BufferTooSmall)?)?;
        out.header_size = header_size;
        out.protected_tlv_size = read_u16(bytes.get(10..12).ok_or(Error::BufferTooSmall)?)?;
        out.image_size = read_u32(bytes.get(12..16).ok_or(Error::BufferTooSmall)?)?;
        out.flags = read_u32(bytes.get(16..20).ok_or(Error::BufferTooSmall)?)?;
        out.version.major = read_byte(bytes, 20)?;
        out.version.minor = read_byte(bytes, 21)?;
        out.version.revision = read_u16(bytes.get(22..24).ok_or(Error::BufferTooSmall)?)?;
        out.version.build = read_u32(bytes.get(24..28).ok_or(Error::BufferTooSmall)?)?;
        Ok(())
    }

    /// Return the byte length covered by the image hash (header + payload + protected TLVs).
    pub fn total_size(self) -> Result<usize, Error<core::convert::Infallible>> {
        let image_size = usize::try_from(self.image_size).map_err(|_| Error::InvalidImage)?;
        usize::from(self.header_size)
            .checked_add(image_size)
            .and_then(|size| size.checked_add(usize::from(self.protected_tlv_size)))
            .ok_or(Error::InvalidImage)
    }
}

/// Validated image location and header metadata.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct ImageInfo {
    /// Flash offset where the image header starts.
    pub offset: u32,
    /// Parsed image header.
    pub header: ImageHeader,
    /// Byte length covered by the image hash.
    pub total_size: usize,
}

/// Image vector-table metadata for platform-specific handoff.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct BootTarget {
    /// Flash offset where the image header starts.
    pub image_base: u32,
    /// Flash offset of the image vector table.
    pub vector_table: u32,
    /// Initial stack pointer loaded from the vector table.
    pub initial_stack_pointer: u32,
    /// Reset vector loaded from the vector table.
    pub reset_vector: u32,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) struct TlvInfo {
    pub(crate) total_size: usize,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) struct TlvEntry {
    pub(crate) tlv_type: u8,
    pub(crate) len: usize,
    pub(crate) value_offset: u32,
}

/// Collision-resistant image hash suitable for signature verification.
pub trait SignatureHasher: ImageHasher {}

/// Hash implementation for image hash TLVs.
pub trait ImageHasher {
    /// Digest length in bytes (1 to 64).
    const HASH_SIZE: usize;

    /// Reset digest state before hashing a new image.
    fn reset(&mut self);

    /// Absorb image bytes into the digest.
    fn update(&mut self, bytes: &[u8]);

    /// Write the digest into `output`, returning [`Error::CryptoBackendFailure`] if the backend failed.
    fn finish(&mut self, output: &mut [u8]) -> Result<(), Error<core::convert::Infallible>>;
}

#[cfg(test)]
pub(crate) fn validate_image_in_area<F: ReadNorFlash>(
    flash: &mut F,
    image_offset: u32,
    usable_size: usize,
    scratch: &mut [u8],
) -> Result<ImageInfo, Error<F::Error>> {
    let mut image = ImageInfo {
        offset: 0,
        header: ImageHeader::empty(),
        total_size: 0,
    };
    validate_image_in_area_into(flash, image_offset, usable_size, scratch, &mut image)?;
    Ok(image)
}

fn validate_image_in_area_into<F: ReadNorFlash>(
    flash: &mut F,
    image_offset: u32,
    usable_size: usize,
    scratch: &mut [u8],
    out: &mut ImageInfo,
) -> Result<(), Error<F::Error>> {
    if scratch.len() < IMAGE_HEADER_SIZE {
        return Err(Error::BufferTooSmall);
    }
    if usable_size < IMAGE_HEADER_SIZE {
        return Err(Error::InvalidLayout);
    }

    let image_end = add_addr(image_offset, usable_size)?;
    if usize::try_from(image_end).map_err(|_| Error::InvalidLayout)? > flash.capacity() {
        return Err(Error::InvalidLayout);
    }

    let header_bytes = prefix_mut(scratch, IMAGE_HEADER_SIZE)?;
    flash
        .read(image_offset, header_bytes)
        .map_err(Error::Flash)?;
    let mut header = ImageHeader::empty();
    ImageHeader::parse_into(header_bytes, &mut header).map_err(map_infallible)?;
    validate_header_supported(&header).map_err(map_infallible)?;
    if header.image_size < 8 {
        return Err(Error::InvalidImage);
    }
    let total_size = header.total_size().map_err(map_infallible)?;

    if total_size > usable_size {
        return Err(Error::InvalidImage);
    }

    out.offset = image_offset;
    out.header = header;
    out.total_size = total_size;
    Ok(())
}

fn validate_header_supported(header: &ImageHeader) -> Result<(), Error<core::convert::Infallible>> {
    if header.flags & !SUPPORTED_IMAGE_FLAGS != 0 {
        return Err(Error::InvalidImage);
    }

    Ok(())
}

pub(crate) fn parse_tlv_info(bytes: &[u8]) -> Result<TlvInfo, Error<core::convert::Infallible>> {
    if bytes.len() < TLV_INFO_SIZE {
        return Err(Error::BufferTooSmall);
    }

    if read_u16(bytes)? != TLV_INFO_MAGIC {
        return Err(Error::InvalidImage);
    }

    let total_size = usize::from(read_u16(bytes.get(2..4).ok_or(Error::BufferTooSmall)?)?);
    if total_size < TLV_INFO_SIZE {
        return Err(Error::InvalidImage);
    }

    Ok(TlvInfo { total_size })
}

pub(crate) fn parse_tlv_entry(
    bytes: &[u8],
    value_offset: u32,
) -> Result<TlvEntry, Error<core::convert::Infallible>> {
    if bytes.len() < TLV_ENTRY_SIZE {
        return Err(Error::BufferTooSmall);
    }

    Ok(TlvEntry {
        tlv_type: read_byte(bytes, 0)?,
        len: usize::from(read_u16(bytes.get(2..4).ok_or(Error::BufferTooSmall)?)?),
        value_offset,
    })
}

#[cfg(test)]
pub(crate) fn validate_image_hash_in_area<F: ReadNorFlash, H: ImageHasher>(
    flash: &mut F,
    image_offset: u32,
    usable_size: usize,
    scratch: &mut [u8],
    hasher: &mut H,
) -> Result<ImageInfo, Error<F::Error>> {
    validate_authenticated_image_in_area(
        flash,
        image_offset,
        usable_size,
        scratch,
        hasher,
        &mut IntegrityOnly,
    )
}

pub(crate) fn validate_authenticated_image_in_area<
    F: ReadNorFlash,
    H: ImageHasher,
    V: ImageVerifier,
>(
    flash: &mut F,
    image_offset: u32,
    usable_size: usize,
    scratch: &mut [u8],
    hasher: &mut H,
    verifier: &mut V,
) -> Result<ImageInfo, Error<F::Error>> {
    if H::HASH_SIZE == 0 {
        return Err(Error::InvalidHash);
    }
    let mut image = ImageInfo {
        offset: 0,
        header: ImageHeader::empty(),
        total_size: 0,
    };
    validate_image_in_area_into(flash, image_offset, usable_size, scratch, &mut image)?;
    let mut computed = [0; 64];
    let computed = computed
        .get_mut(..H::HASH_SIZE)
        .ok_or(Error::BufferTooSmall)?;
    compute_image_hash(flash, &image, scratch, hasher, computed)?;
    validate_hash_tlv::<F, H, V>(flash, &image, usable_size, scratch, computed, verifier)?;
    Ok(image)
}

pub(crate) fn read_payload_probe<F: ReadNorFlash>(
    flash: &mut F,
    image: &ImageInfo,
    probe: crate::boot::PayloadProbe,
    scratch: &mut [u8],
) -> Result<(), Error<F::Error>> {
    let payload = add_addr(image.offset, usize::from(image.header.header_size))?;
    let start = payload
        .checked_add(probe.offset)
        .ok_or(Error::InvalidImage)?;
    let end = crate::addr::checked_addr(start, probe.len).ok_or(Error::InvalidImage)?;
    let payload_end = add_addr(
        payload,
        usize::try_from(image.header.image_size).map_err(|_| Error::InvalidImage)?,
    )?;
    if end > payload_end {
        return Err(Error::InvalidImage);
    }
    let bytes = prefix_mut(scratch, probe.len)?;
    if !bytes.is_empty() {
        flash.read(start, bytes).map_err(Error::Flash)?;
    }
    Ok(())
}

pub(crate) fn read_boot_target<F: ReadNorFlash>(
    flash: &mut F,
    image: &ImageInfo,
    scratch: &mut [u8],
) -> Result<BootTarget, Error<F::Error>> {
    if scratch.len() < 8 {
        return Err(Error::BufferTooSmall);
    }

    let vector_table = add_addr(image.offset, usize::from(image.header.header_size))?;
    let vector_end = add_addr(vector_table, 8)?;
    let payload_end = add_addr(
        vector_table,
        usize::try_from(image.header.image_size).map_err(|_| Error::InvalidImage)?,
    )?;
    if vector_end > payload_end {
        return Err(Error::InvalidImage);
    }

    let vectors = prefix_mut(scratch, 8)?;
    flash.read(vector_table, vectors).map_err(Error::Flash)?;
    let initial_stack_pointer =
        read_u32(vectors.get(0..4).ok_or(Error::BufferTooSmall)?).map_err(map_infallible)?;
    let reset_vector =
        read_u32(vectors.get(4..8).ok_or(Error::BufferTooSmall)?).map_err(map_infallible)?;
    if initial_stack_pointer == ERASED_U32 || reset_vector == ERASED_U32 {
        return Err(Error::InvalidImage);
    }

    Ok(BootTarget {
        image_base: image.offset,
        vector_table,
        initial_stack_pointer,
        reset_vector,
    })
}

fn validate_hash_tlv<F: ReadNorFlash, H: ImageHasher, V: ImageVerifier>(
    flash: &mut F,
    image: &ImageInfo,
    usable_size: usize,
    scratch: &mut [u8],
    computed: &[u8],
    verifier: &mut V,
) -> Result<(), Error<F::Error>> {
    if H::HASH_SIZE > 64 || scratch.len() < H::HASH_SIZE || scratch.len() < TLV_ENTRY_SIZE {
        return Err(Error::BufferTooSmall);
    }

    let tlv_offset = add_addr(image.offset, image.total_size)?;
    let remaining = usable_size
        .checked_sub(image.total_size)
        .ok_or(Error::InvalidImage)?;
    if remaining < TLV_INFO_SIZE {
        return Err(Error::InvalidImage);
    }

    let info_bytes = prefix_mut(scratch, TLV_INFO_SIZE)?;
    flash.read(tlv_offset, info_bytes).map_err(Error::Flash)?;
    let tlv_info = parse_tlv_info(info_bytes).map_err(map_infallible)?;
    if tlv_info.total_size > remaining {
        return Err(Error::InvalidImage);
    }

    let tlv_end = add_addr(tlv_offset, tlv_info.total_size)?;
    let mut entry_offset = add_addr(tlv_offset, TLV_INFO_SIZE)?;
    let mut found_hash = false;
    let mut found_signature = false;
    while entry_offset < tlv_end {
        let value_offset = add_addr(entry_offset, TLV_ENTRY_SIZE)?;
        if value_offset > tlv_end {
            return Err(Error::InvalidImage);
        }

        let entry_bytes = prefix_mut(scratch, TLV_ENTRY_SIZE)?;
        flash
            .read(entry_offset, entry_bytes)
            .map_err(Error::Flash)?;
        let entry = parse_tlv_entry(entry_bytes, value_offset).map_err(map_infallible)?;
        let next_entry = add_addr(value_offset, entry.len)?;
        if next_entry > tlv_end {
            return Err(Error::InvalidImage);
        }

        if entry.tlv_type == TLV_HASH_TYPE {
            if found_hash {
                return Err(Error::InvalidHash);
            }
            found_hash = true;

            if entry.len != H::HASH_SIZE {
                return Err(Error::InvalidHash);
            }

            let hash_bytes = prefix_mut(scratch, H::HASH_SIZE)?;
            flash
                .read(entry.value_offset, hash_bytes)
                .map_err(Error::Flash)?;
            // Compares public image digest metadata, not a secret MAC.
            if hash_bytes != computed {
                return Err(Error::InvalidHash);
            }
        }

        if entry.tlv_type == TLV_SIGNATURE_TYPE {
            if found_signature {
                return Err(Error::InvalidSignature);
            }
            found_signature = true;
            if let Some(expected_scheme) = V::SCHEME {
                if entry.len < 3 || entry.len.saturating_sub(2) > V::MAX_SIGNATURE_SIZE {
                    return Err(Error::InvalidSignature);
                }
                let encoded = prefix_mut(scratch, entry.len)?;
                flash
                    .read(entry.value_offset, encoded)
                    .map_err(Error::Flash)?;
                let scheme = read_u16(encoded.get(..2).ok_or(Error::InvalidSignature)?)
                    .map_err(map_infallible)?;
                if scheme != expected_scheme {
                    return Err(Error::InvalidSignature);
                }
                verifier
                    .verify(computed, encoded.get(2..).ok_or(Error::InvalidSignature)?)
                    .map_err(|error| match error {
                        AuthenticationError::Rejected => Error::InvalidSignature,
                        AuthenticationError::BackendFailure => Error::CryptoBackendFailure,
                    })?;
            }
        }

        entry_offset = next_entry;
    }

    if V::SCHEME.is_some() && !found_signature {
        return Err(Error::InvalidSignature);
    }
    if found_hash {
        Ok(())
    } else {
        Err(Error::InvalidHash)
    }
}

fn compute_image_hash<F: ReadNorFlash, H: ImageHasher>(
    flash: &mut F,
    image: &ImageInfo,
    scratch: &mut [u8],
    hasher: &mut H,
    output: &mut [u8],
) -> Result<(), Error<F::Error>> {
    if output.len() < H::HASH_SIZE {
        return Err(Error::BufferTooSmall);
    }

    hasher.reset();
    let mut remaining = image.total_size;
    let mut offset = image.offset;
    while remaining > 0 {
        let chunk_len = remaining.min(scratch.len());
        let chunk = prefix_mut(scratch, chunk_len)?;
        flash.read(offset, chunk).map_err(Error::Flash)?;
        hasher.update(chunk);
        offset = add_addr(offset, chunk_len)?;
        remaining = remaining
            .checked_sub(chunk_len)
            .ok_or(Error::InvalidImage)?;
    }

    hasher.finish(output).map_err(map_infallible)
}

#[cfg(test)]
mod tests {
    use crate::integrity::Crc32Hasher;
    use crate::test_support::{FlashError, MemFlash, SECTOR};
    use crate::{ERASED, Error};
    use embedded_storage::nor_flash::ErrorType;

    use super::*;

    fn image_header_bytes(image_size: u32, protected_tlv_size: u16) -> [u8; IMAGE_HEADER_SIZE] {
        image_header_bytes_with_flags(image_size, protected_tlv_size, 0)
    }

    fn image_header_bytes_with_flags(
        image_size: u32,
        protected_tlv_size: u16,
        flags: u32,
    ) -> [u8; IMAGE_HEADER_SIZE] {
        let mut bytes = [ERASED; IMAGE_HEADER_SIZE];
        bytes[0..4].copy_from_slice(&IMAGE_MAGIC.to_le_bytes());
        bytes[8..10].copy_from_slice(&(IMAGE_HEADER_SIZE as u16).to_le_bytes());
        bytes[10..12].copy_from_slice(&protected_tlv_size.to_le_bytes());
        bytes[12..16].copy_from_slice(&image_size.to_le_bytes());
        bytes[16..20].copy_from_slice(&flags.to_le_bytes());
        bytes[20] = 1;
        bytes[21] = 2;
        bytes[22..24].copy_from_slice(&3_u16.to_le_bytes());
        bytes[24..28].copy_from_slice(&4_u32.to_le_bytes());
        bytes
    }

    #[derive(Default)]
    struct SumHasher {
        state: [u8; 4],
    }

    impl ImageHasher for SumHasher {
        const HASH_SIZE: usize = 4;

        fn reset(&mut self) {
            self.state = [0; 4];
        }

        fn update(&mut self, bytes: &[u8]) {
            for (index, byte) in bytes.iter().enumerate() {
                let slot = index % Self::HASH_SIZE;
                self.state[slot] = self.state[slot].wrapping_add(*byte);
            }
        }

        fn finish(&mut self, output: &mut [u8]) -> Result<(), Error<core::convert::Infallible>> {
            let output = output
                .get_mut(..Self::HASH_SIZE)
                .ok_or(Error::BufferTooSmall)?;
            output.copy_from_slice(&self.state);
            Ok(())
        }
    }

    fn image_hash(header: &[u8; IMAGE_HEADER_SIZE], payload: &[u8; 8]) -> [u8; 4] {
        let mut hasher = SumHasher::default();
        let mut output = [0; 4];
        hasher.reset();
        hasher.update(header);
        hasher.update(payload);
        hasher.finish(&mut output).unwrap();
        output
    }

    fn write_image_with_tlv(flash: &mut MemFlash<256>, tlv: &[u8]) {
        let header = image_header_bytes(8, 0);
        let payload = [0x00, 0x20, 0x00, 0x20, 0x01, 0x01, 0x00, 0x08];
        flash.program_erased(0, &header);
        flash.program_erased(IMAGE_HEADER_SIZE as u32, &payload);
        flash.program_erased((IMAGE_HEADER_SIZE + payload.len()) as u32, tlv);
    }

    fn valid_hash_tlv() -> [u8; TLV_INFO_SIZE + TLV_ENTRY_SIZE + SumHasher::HASH_SIZE] {
        let header = image_header_bytes(8, 0);
        let payload = [0x00, 0x20, 0x00, 0x20, 0x01, 0x01, 0x00, 0x08];
        let hash = image_hash(&header, &payload);
        let mut tlv = [0; TLV_INFO_SIZE + TLV_ENTRY_SIZE + SumHasher::HASH_SIZE];
        let tlv_len = tlv.len() as u16;
        tlv[0..2].copy_from_slice(&TLV_INFO_MAGIC.to_le_bytes());
        tlv[2..4].copy_from_slice(&tlv_len.to_le_bytes());
        tlv[4] = TLV_HASH_TYPE;
        tlv[6..8].copy_from_slice(&(SumHasher::HASH_SIZE as u16).to_le_bytes());
        tlv[8..12].copy_from_slice(&hash);
        tlv
    }

    #[test]
    fn parses_image_header() {
        let header = ImageHeader::parse(&image_header_bytes_with_flags(64, 8, 0x20)).unwrap();

        assert_eq!(header.header_size, IMAGE_HEADER_SIZE as u16);
        assert_eq!(header.protected_tlv_size, 8);
        assert_eq!(header.image_size, 64);
        assert_eq!(header.flags, 0x20);
        assert_eq!(
            header.version,
            ImageVersion {
                major: 1,
                minor: 2,
                revision: 3,
                build: 4,
            }
        );
        assert_eq!(header.total_size(), Ok(IMAGE_HEADER_SIZE + 64 + 8));
    }

    #[test]
    fn rejects_malformed_image_headers() {
        assert_eq!(ImageHeader::parse(&[]), Err(Error::BufferTooSmall));

        let mut bytes = image_header_bytes(64, 0);
        bytes[0] = 0;
        assert_eq!(ImageHeader::parse(&bytes), Err(Error::InvalidImage));

        let mut bytes = image_header_bytes(64, 0);
        bytes[0..4].copy_from_slice(&0x96f3_b83d_u32.to_le_bytes());
        assert_eq!(ImageHeader::parse(&bytes), Err(Error::InvalidImage));

        let mut bytes = image_header_bytes(64, 0);
        bytes[8..10].copy_from_slice(&16_u16.to_le_bytes());
        assert_eq!(ImageHeader::parse(&bytes), Err(Error::InvalidImage));

        let mut bytes = image_header_bytes(64, 0);
        bytes[8..10].copy_from_slice(&33_u16.to_le_bytes());
        assert_eq!(ImageHeader::parse(&bytes), Err(Error::InvalidImage));
    }

    #[test]
    fn validates_image_fits_area() {
        let mut flash = MemFlash::<256>::new();
        let mut scratch = [0; SECTOR * 3];
        flash.program_erased(0, &image_header_bytes(8, 0));

        let image = validate_image_in_area(&mut flash, 0, SECTOR * 3, &mut scratch).unwrap();
        assert_eq!(image.offset, 0);
        assert_eq!(image.total_size, IMAGE_HEADER_SIZE + 8);

        let mut flash = MemFlash::<256>::new();
        flash.program_erased(0, &image_header_bytes(128, 0));
        assert_eq!(
            validate_image_in_area(&mut flash, 0, SECTOR * 3, &mut scratch),
            Err(Error::InvalidImage)
        );
    }

    #[test]
    fn rejects_short_scratch_and_area_overflow() {
        let mut flash = MemFlash::<256>::new();
        assert_eq!(
            validate_image_in_area(&mut flash, 0, SECTOR * 3, &mut [0; IMAGE_HEADER_SIZE - 1]),
            Err(Error::BufferTooSmall)
        );

        let mut scratch = [0; IMAGE_HEADER_SIZE];
        assert_eq!(
            validate_image_in_area(&mut flash, u32::MAX - 4, 8, &mut scratch),
            Err(Error::InvalidLayout)
        );
    }

    #[test]
    fn rejects_protected_tlv_size_beyond_area() {
        let mut flash = MemFlash::<256>::new();
        let mut scratch = [0; SECTOR * 3];
        flash.program_erased(0, &image_header_bytes(8, 16));

        assert_eq!(
            validate_image_in_area(&mut flash, 0, SECTOR * 3, &mut scratch),
            Err(Error::InvalidImage)
        );
    }

    #[test]
    fn rejects_unsupported_image_flags() {
        let mut flash = MemFlash::<256>::new();
        let mut scratch = [0; SECTOR * 3];
        flash.program_erased(0, &image_header_bytes_with_flags(8, 0, 1));

        assert_eq!(
            validate_image_in_area(&mut flash, 0, SECTOR * 3, &mut scratch),
            Err(Error::InvalidImage)
        );
    }

    #[test]
    fn reads_boot_target_from_image_vector_table() {
        let mut flash = MemFlash::<256>::new();
        let mut scratch = [0; SECTOR * 3];
        flash.program_erased(0, &image_header_bytes(8, 0));
        flash.program_erased(
            IMAGE_HEADER_SIZE as u32,
            &[0x00, 0x20, 0x00, 0x20, 0x01, 0x01, 0x00, 0x08],
        );
        let image = validate_image_in_area(&mut flash, 0, SECTOR * 3, &mut scratch).unwrap();

        assert_eq!(
            read_boot_target(&mut flash, &image, &mut [0; 7]),
            Err(Error::BufferTooSmall)
        );
        assert_eq!(
            read_boot_target(&mut flash, &image, &mut scratch),
            Ok(BootTarget {
                image_base: 0,
                vector_table: IMAGE_HEADER_SIZE as u32,
                initial_stack_pointer: 0x2000_2000,
                reset_vector: 0x0800_0101,
            })
        );
    }

    #[test]
    fn rejects_missing_or_erased_boot_vectors() {
        let mut flash = MemFlash::<256>::new();
        let mut scratch = [0; SECTOR * 3];
        flash.program_erased(0, &image_header_bytes(4, 0));
        assert_eq!(
            validate_image_in_area(&mut flash, 0, SECTOR * 3, &mut scratch),
            Err(Error::InvalidImage)
        );

        let mut flash = MemFlash::<256>::new();
        flash.program_erased(0, &image_header_bytes(8, 0));
        let image = validate_image_in_area(&mut flash, 0, SECTOR * 3, &mut scratch).unwrap();
        assert_eq!(
            read_boot_target(&mut flash, &image, &mut scratch),
            Err(Error::InvalidImage)
        );

        let mut flash = MemFlash::<256>::new();
        flash.program_erased(0, &image_header_bytes(8, 0));
        flash.program_erased(
            IMAGE_HEADER_SIZE as u32,
            &[0x00, 0x20, 0x00, 0x20, 0xff, 0xff, 0xff, 0xff],
        );
        let image = validate_image_in_area(&mut flash, 0, SECTOR * 3, &mut scratch).unwrap();
        assert_eq!(
            read_boot_target(&mut flash, &image, &mut scratch),
            Err(Error::InvalidImage)
        );

        let mut short_image = image;
        short_image.header.image_size = 4;
        assert_eq!(
            read_boot_target(&mut flash, &short_image, &mut scratch),
            Err(Error::InvalidImage)
        );
    }

    #[test]
    fn parses_tlv_info_and_entries() {
        assert_eq!(parse_tlv_info(&[0; 3]), Err(Error::BufferTooSmall));
        assert_eq!(parse_tlv_entry(&[0; 3], 0), Err(Error::BufferTooSmall));

        let info = [TLV_INFO_MAGIC as u8, (TLV_INFO_MAGIC >> 8) as u8, 12, 0];
        assert_eq!(parse_tlv_info(&info), Ok(TlvInfo { total_size: 12 }));

        let entry = [TLV_HASH_TYPE, 0, 4, 0];
        assert_eq!(
            parse_tlv_entry(&entry, 128),
            Ok(TlvEntry {
                tlv_type: TLV_HASH_TYPE,
                len: 4,
                value_offset: 128,
            })
        );
    }

    #[test]
    fn rejects_malformed_tlv_info() {
        assert_eq!(parse_tlv_info(&[0, 0, 4, 0]), Err(Error::InvalidImage));
        assert_eq!(
            parse_tlv_info(&[0x07, 0x69, 4, 0]),
            Err(Error::InvalidImage)
        );
        assert_eq!(
            parse_tlv_info(&[TLV_INFO_MAGIC as u8, (TLV_INFO_MAGIC >> 8) as u8, 2, 0]),
            Err(Error::InvalidImage)
        );
    }

    #[test]
    fn validates_hash_tlv() {
        let mut flash = MemFlash::<256>::new();
        let mut scratch = [0; SECTOR * 3];
        let mut hasher = SumHasher::default();
        write_image_with_tlv(&mut flash, &valid_hash_tlv());

        let image =
            validate_image_hash_in_area(&mut flash, 0, SECTOR * 4, &mut scratch, &mut hasher)
                .unwrap();
        assert_eq!(image.total_size, IMAGE_HEADER_SIZE + 8);
    }

    #[test]
    fn rejects_tlv_total_size_beyond_area() {
        let mut flash = MemFlash::<256>::new();
        let mut scratch = [0; SECTOR * 3];
        let mut hasher = SumHasher::default();
        let mut tlv = valid_hash_tlv();
        tlv[2..4].copy_from_slice(&64_u16.to_le_bytes());
        write_image_with_tlv(&mut flash, &tlv);

        assert_eq!(
            validate_image_hash_in_area(&mut flash, 0, SECTOR * 3, &mut scratch, &mut hasher),
            Err(Error::InvalidImage)
        );
    }

    #[test]
    fn rejects_tlv_entry_overrun() {
        let mut flash = MemFlash::<256>::new();
        let mut scratch = [0; SECTOR * 3];
        let mut hasher = SumHasher::default();
        let mut tlv = [0; TLV_INFO_SIZE + TLV_ENTRY_SIZE];
        let tlv_len = tlv.len() as u16;
        tlv[0..2].copy_from_slice(&TLV_INFO_MAGIC.to_le_bytes());
        tlv[2..4].copy_from_slice(&tlv_len.to_le_bytes());
        tlv[4] = 0x11;
        tlv[6..8].copy_from_slice(&1_u16.to_le_bytes());
        write_image_with_tlv(&mut flash, &tlv);

        assert_eq!(
            validate_image_hash_in_area(&mut flash, 0, SECTOR * 3, &mut scratch, &mut hasher),
            Err(Error::InvalidImage)
        );
    }

    #[test]
    fn rejects_trailing_partial_tlv_entry_header() {
        let mut flash = MemFlash::<256>::new();
        let mut scratch = [0; SECTOR * 3];
        let mut hasher = SumHasher::default();
        let mut tlv = [0; TLV_INFO_SIZE + 1];
        let tlv_len = tlv.len() as u16;
        tlv[0..2].copy_from_slice(&TLV_INFO_MAGIC.to_le_bytes());
        tlv[2..4].copy_from_slice(&tlv_len.to_le_bytes());
        tlv[4] = TLV_HASH_TYPE;
        write_image_with_tlv(&mut flash, &tlv);

        assert_eq!(
            validate_image_hash_in_area(&mut flash, 0, SECTOR * 3, &mut scratch, &mut hasher),
            Err(Error::InvalidImage)
        );
    }

    #[test]
    fn rejects_duplicate_hash_tlvs() {
        let mut flash = MemFlash::<256>::new();
        let mut scratch = [0; SECTOR * 4];
        let mut hasher = SumHasher::default();
        let hash_tlv = valid_hash_tlv();
        let mut tlv = [0; TLV_INFO_SIZE + (TLV_ENTRY_SIZE + SumHasher::HASH_SIZE) * 2];
        let tlv_len = tlv.len() as u16;
        tlv[0..2].copy_from_slice(&TLV_INFO_MAGIC.to_le_bytes());
        tlv[2..4].copy_from_slice(&tlv_len.to_le_bytes());
        tlv[4..12].copy_from_slice(&hash_tlv[4..12]);
        tlv[12] = TLV_HASH_TYPE;
        tlv[14..16].copy_from_slice(&(SumHasher::HASH_SIZE as u16).to_le_bytes());
        tlv[16..20].copy_from_slice(&hash_tlv[8..12]);
        write_image_with_tlv(&mut flash, &tlv);

        assert_eq!(
            validate_image_hash_in_area(&mut flash, 0, SECTOR * 4, &mut scratch, &mut hasher),
            Err(Error::InvalidHash)
        );
    }

    #[test]
    fn rejects_missing_hash_tlv() {
        let mut flash = MemFlash::<256>::new();
        let mut scratch = [0; SECTOR * 3];
        let mut hasher = SumHasher::default();
        let mut tlv = valid_hash_tlv();
        tlv[4] = 0x11;
        write_image_with_tlv(&mut flash, &tlv);

        assert_eq!(
            validate_image_hash_in_area(&mut flash, 0, SECTOR * 4, &mut scratch, &mut hasher),
            Err(Error::InvalidHash)
        );
    }

    #[test]
    fn rejects_wrong_hash_length() {
        let mut flash = MemFlash::<256>::new();
        let mut scratch = [0; SECTOR * 3];
        let mut hasher = SumHasher::default();
        let mut tlv = valid_hash_tlv();
        tlv[6..8].copy_from_slice(&3_u16.to_le_bytes());
        write_image_with_tlv(&mut flash, &tlv);

        assert_eq!(
            validate_image_hash_in_area(&mut flash, 0, SECTOR * 4, &mut scratch, &mut hasher),
            Err(Error::InvalidHash)
        );
    }

    #[test]
    fn rejects_hash_mismatch() {
        let mut flash = MemFlash::<256>::new();
        let mut scratch = [0; SECTOR * 3];
        let mut hasher = SumHasher::default();
        let mut tlv = valid_hash_tlv();
        tlv[8] ^= 0x01;
        write_image_with_tlv(&mut flash, &tlv);

        assert_eq!(
            validate_image_hash_in_area(&mut flash, 0, SECTOR * 4, &mut scratch, &mut hasher),
            Err(Error::InvalidHash)
        );
    }

    struct TestVerifier {
        outcome: Option<AuthenticationError>,
        calls: usize,
    }

    impl ImageVerifier for TestVerifier {
        const SCHEME: Option<u16> = Some(1);
        const MAX_SIGNATURE_SIZE: usize = 4;

        fn verify(&mut self, digest: &[u8], signature: &[u8]) -> Result<(), AuthenticationError> {
            self.calls += 1;
            if let Some(error) = self.outcome {
                return Err(error);
            }
            if signature
                .iter()
                .copied()
                .eq(digest.iter().map(|b| b ^ 0xa5))
            {
                Ok(())
            } else {
                Err(AuthenticationError::Rejected)
            }
        }
    }

    fn signed_test_tlv() -> std::vec::Vec<u8> {
        let mut tlv = valid_hash_tlv().to_vec();
        let digest = tlv[8..12].to_vec();
        tlv.extend_from_slice(&[TLV_SIGNATURE_TYPE, 0, 6, 0, 1, 0]);
        tlv.extend(digest.iter().map(|b| b ^ 0xa5));
        let len = tlv.len() as u16;
        tlv[2..4].copy_from_slice(&len.to_le_bytes());
        tlv
    }

    #[test]
    fn signature_policy_rejects_missing_wrong_scheme_bad_signature_and_backend_failure() {
        let signed = signed_test_tlv();
        let mut wrong_scheme = signed.clone();
        wrong_scheme[16] = 2;
        let mut tampered = signed.clone();
        tampered[18] ^= 1;
        for (tlv, outcome, expected, calls) in [
            (signed, None, Ok(()), 1),
            (
                valid_hash_tlv().to_vec(),
                None,
                Err(Error::InvalidSignature),
                0,
            ),
            (wrong_scheme, None, Err(Error::InvalidSignature), 0),
            (tampered, None, Err(Error::InvalidSignature), 1),
            (
                signed_test_tlv(),
                Some(AuthenticationError::Rejected),
                Err(Error::InvalidSignature),
                1,
            ),
            (
                signed_test_tlv(),
                Some(AuthenticationError::BackendFailure),
                Err(Error::CryptoBackendFailure),
                1,
            ),
        ] {
            let mut flash = MemFlash::<256>::new();
            write_image_with_tlv(&mut flash, &tlv);
            let mut verifier = TestVerifier { outcome, calls: 0 };
            let result = validate_authenticated_image_in_area(
                &mut flash,
                0,
                256,
                &mut [0; 64],
                &mut SumHasher::default(),
                &mut verifier,
            );
            assert_eq!(result.map(|_| ()), expected);
            assert_eq!(verifier.calls, calls);
        }
    }

    #[test]
    fn signature_policy_rejects_duplicate_and_oversized_envelopes() {
        let mut duplicate = signed_test_tlv();
        duplicate.extend_from_within(12..);
        let len = duplicate.len() as u16;
        duplicate[2..4].copy_from_slice(&len.to_le_bytes());
        let mut oversized = signed_test_tlv();
        oversized.extend_from_slice(&[0; 8]);
        oversized[14..16].copy_from_slice(&14u16.to_le_bytes());
        let len = oversized.len() as u16;
        oversized[2..4].copy_from_slice(&len.to_le_bytes());
        for tlv in [duplicate, oversized] {
            let mut flash = MemFlash::<256>::new();
            write_image_with_tlv(&mut flash, &tlv);
            let result = validate_authenticated_image_in_area(
                &mut flash,
                0,
                256,
                &mut [0; 64],
                &mut SumHasher::default(),
                &mut TestVerifier {
                    outcome: None,
                    calls: 0,
                },
            );
            assert_eq!(result, Err(Error::InvalidSignature));
        }
    }

    struct FailingFlash {
        inner: MemFlash<256>,
        fail_on_read: usize,
        reads: usize,
    }

    impl ErrorType for FailingFlash {
        type Error = FlashError;
    }

    impl ReadNorFlash for FailingFlash {
        const READ_SIZE: usize = 1;

        fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
            let current = self.reads;
            self.reads += 1;
            if current == self.fail_on_read {
                return Err(FlashError::Io);
            }
            self.inner.read(offset, bytes)
        }

        fn capacity(&self) -> usize {
            self.inner.capacity()
        }
    }

    struct BackendFailingHasher;

    impl ImageHasher for BackendFailingHasher {
        const HASH_SIZE: usize = 4;

        fn reset(&mut self) {}
        fn update(&mut self, _: &[u8]) {}

        fn finish(&mut self, _: &mut [u8]) -> Result<(), Error<core::convert::Infallible>> {
            Err(Error::CryptoBackendFailure)
        }
    }

    struct FixedSizeHasher<const N: usize>;

    impl<const N: usize> ImageHasher for FixedSizeHasher<N> {
        const HASH_SIZE: usize = N;

        fn reset(&mut self) {}
        fn update(&mut self, _: &[u8]) {}

        fn finish(&mut self, output: &mut [u8]) -> Result<(), Error<core::convert::Infallible>> {
            let target = output.get_mut(..N).ok_or(Error::BufferTooSmall)?;
            target.fill(0x5a);
            Ok(())
        }
    }

    #[test]
    fn rejects_empty_digest_even_with_matching_tlv() {
        let mut flash = MemFlash::<256>::new();
        let mut tlv = valid_hash_tlv();
        tlv[2..4].copy_from_slice(&8_u16.to_le_bytes());
        tlv[6..8].fill(0);
        write_image_with_tlv(&mut flash, &tlv[..8]);
        assert_eq!(
            validate_image_hash_in_area(
                &mut flash,
                0,
                256,
                &mut [0; 64],
                &mut FixedSizeHasher::<0>
            ),
            Err(Error::InvalidHash)
        );
    }

    #[test]
    fn propagates_flash_and_hasher_backend_errors() {
        let tlv = signed_test_tlv();
        for fail_on_read in 0..7 {
            let mut inner = MemFlash::<256>::new();
            write_image_with_tlv(&mut inner, &tlv);
            let mut flash = FailingFlash {
                inner,
                fail_on_read,
                reads: 0,
            };
            let mut verifier = TestVerifier {
                outcome: None,
                calls: 0,
            };
            let result = validate_authenticated_image_in_area(
                &mut flash,
                0,
                256,
                &mut [0; 64],
                &mut SumHasher::default(),
                &mut verifier,
            );
            assert_eq!(result, Err(Error::Flash(FlashError::Io)));
        }

        let mut flash = MemFlash::<256>::new();
        write_image_with_tlv(&mut flash, &valid_hash_tlv());
        assert_eq!(
            validate_image_hash_in_area(
                &mut flash,
                0,
                256,
                &mut [0; 64],
                &mut BackendFailingHasher
            ),
            Err(Error::CryptoBackendFailure)
        );
    }

    #[test]
    fn streams_multi_chunk_hash_with_extended_header_and_protected_tlv() {
        let header_size: usize = 40;
        let payload = [0x00, 0x20, 0x00, 0x20, 0x01, 0x01, 0x00, 0x08];
        let protected_tlv = [0xaa, 0xbb, 0xcc, 0xdd];
        let total_size = header_size + payload.len() + protected_tlv.len();

        let mut header = [0u8; 40];
        header[0..4].copy_from_slice(&IMAGE_MAGIC.to_le_bytes());
        header[8..10].copy_from_slice(&(header_size as u16).to_le_bytes());
        header[10..12].copy_from_slice(&(protected_tlv.len() as u16).to_le_bytes());
        header[12..16].copy_from_slice(&(payload.len() as u32).to_le_bytes());

        let mut hasher = Crc32Hasher::default();
        hasher.update(&header);
        hasher.update(&payload);
        hasher.update(&protected_tlv);
        let mut digest = [0u8; 4];
        hasher.finish(&mut digest).unwrap();

        let mut tlv = [0u8; TLV_INFO_SIZE + TLV_ENTRY_SIZE + 4];
        let tlv_len = tlv.len() as u16;
        tlv[0..2].copy_from_slice(&TLV_INFO_MAGIC.to_le_bytes());
        tlv[2..4].copy_from_slice(&tlv_len.to_le_bytes());
        tlv[4] = TLV_HASH_TYPE;
        tlv[6..8].copy_from_slice(&4u16.to_le_bytes());
        tlv[8..12].copy_from_slice(&digest);

        let mut flash = MemFlash::<256>::new();
        flash.program_erased(0, &header);
        flash.program_erased(header_size as u32, &payload);
        flash.program_erased((header_size + payload.len()) as u32, &protected_tlv);
        flash.program_erased(total_size as u32, &tlv);

        // Scratch of 32 bytes is smaller than total_size (52), forcing multi-chunk hashing.
        let mut scratch = [0u8; IMAGE_HEADER_SIZE];
        let image =
            validate_image_hash_in_area(&mut flash, 0, 256, &mut scratch, &mut hasher).unwrap();
        assert_eq!(image.total_size, total_size);
        let target = read_boot_target(&mut flash, &image, &mut scratch).unwrap();
        assert_eq!(target.vector_table, header_size as u32);
    }

    #[test]
    fn rejects_missing_tlv_space_short_signature_and_insufficient_scratch() {
        let mut flash = MemFlash::<256>::new();
        write_image_with_tlv(&mut flash, &valid_hash_tlv());

        // No room after image for TLV info header.
        assert_eq!(
            validate_image_hash_in_area(
                &mut flash,
                0,
                IMAGE_HEADER_SIZE + 8,
                &mut [0; 64],
                &mut SumHasher::default(),
            ),
            Err(Error::InvalidImage)
        );

        // Hash size exceeding internal 64-byte cap.
        assert_eq!(
            validate_image_hash_in_area(
                &mut flash,
                0,
                256,
                &mut [0; 64],
                &mut FixedSizeHasher::<65>,
            ),
            Err(Error::BufferTooSmall)
        );

        // Scratch smaller than digest length.
        assert_eq!(
            validate_image_hash_in_area(
                &mut flash,
                0,
                256,
                &mut [0; IMAGE_HEADER_SIZE],
                &mut FixedSizeHasher::<40>,
            ),
            Err(Error::BufferTooSmall)
        );

        // Direct short output slice to compute_image_hash.
        let image = validate_image_in_area(&mut flash, 0, 256, &mut [0; 64]).unwrap();
        assert_eq!(
            compute_image_hash(
                &mut flash,
                &image,
                &mut [0; 64],
                &mut SumHasher::default(),
                &mut [0; 3],
            ),
            Err(Error::BufferTooSmall)
        );

        // Short signature TLV (entry.len < 3).
        let mut short_sig_tlv = valid_hash_tlv().to_vec();
        short_sig_tlv.extend_from_slice(&[TLV_SIGNATURE_TYPE, 0, 2, 0, 1, 0]);
        let len = short_sig_tlv.len() as u16;
        short_sig_tlv[2..4].copy_from_slice(&len.to_le_bytes());
        let mut flash = MemFlash::<256>::new();
        write_image_with_tlv(&mut flash, &short_sig_tlv);
        assert_eq!(
            validate_authenticated_image_in_area(
                &mut flash,
                0,
                256,
                &mut [0; 64],
                &mut SumHasher::default(),
                &mut TestVerifier {
                    outcome: None,
                    calls: 0,
                },
            ),
            Err(Error::InvalidSignature)
        );

        // IntegrityOnly ignores a single signature TLV and still rejects duplicates.
        let mut flash = MemFlash::<256>::new();
        write_image_with_tlv(&mut flash, &signed_test_tlv());
        assert!(
            validate_image_hash_in_area(
                &mut flash,
                0,
                256,
                &mut [0; 64],
                &mut SumHasher::default(),
            )
            .is_ok()
        );
        let mut dup_sig = signed_test_tlv();
        dup_sig.extend_from_within(12..);
        let len = dup_sig.len() as u16;
        dup_sig[2..4].copy_from_slice(&len.to_le_bytes());
        let mut flash = MemFlash::<256>::new();
        write_image_with_tlv(&mut flash, &dup_sig);
        assert_eq!(
            validate_image_hash_in_area(
                &mut flash,
                0,
                256,
                &mut [0; 64],
                &mut SumHasher::default(),
            ),
            Err(Error::InvalidSignature)
        );

        // Valid-length signature larger than scratch buffer.
        struct LargeSigVerifier;
        impl ImageVerifier for LargeSigVerifier {
            const SCHEME: Option<u16> = Some(1);
            const MAX_SIGNATURE_SIZE: usize = 40;
            fn verify(&mut self, _: &[u8], _: &[u8]) -> Result<(), AuthenticationError> {
                Ok(())
            }
        }
        let mut big_sig_tlv = valid_hash_tlv().to_vec();
        big_sig_tlv.extend_from_slice(&[TLV_SIGNATURE_TYPE, 0, 36, 0, 1, 0]);
        big_sig_tlv.extend_from_slice(&[0u8; 34]);
        let len = big_sig_tlv.len() as u16;
        big_sig_tlv[2..4].copy_from_slice(&len.to_le_bytes());
        let mut flash = MemFlash::<256>::new();
        write_image_with_tlv(&mut flash, &big_sig_tlv);
        assert_eq!(
            validate_authenticated_image_in_area(
                &mut flash,
                0,
                256,
                &mut [0; IMAGE_HEADER_SIZE],
                &mut SumHasher::default(),
                &mut LargeSigVerifier,
            ),
            Err(Error::BufferTooSmall)
        );
        assert!(
            validate_authenticated_image_in_area(
                &mut flash,
                0,
                256,
                &mut [0; 64],
                &mut SumHasher::default(),
                &mut LargeSigVerifier,
            )
            .is_ok()
        );
    }

    #[test]
    fn reads_payload_probe_and_rejects_out_of_bounds_or_short_scratch() {
        let mut flash = MemFlash::<256>::new();
        let header = image_header_bytes(16, 0);
        let payload = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        flash.program_erased(0, &header);
        flash.program_erased(IMAGE_HEADER_SIZE as u32, &payload);
        let mut scratch = [0u8; 64];
        let image = validate_image_in_area(&mut flash, 0, 256, &mut scratch).unwrap();

        read_payload_probe(
            &mut flash,
            &image,
            crate::boot::PayloadProbe { offset: 4, len: 6 },
            &mut scratch,
        )
        .unwrap();
        assert_eq!(&scratch[..6], &[4, 5, 6, 7, 8, 9]);

        read_payload_probe(
            &mut flash,
            &image,
            crate::boot::PayloadProbe { offset: 16, len: 0 },
            &mut [],
        )
        .unwrap();

        assert_eq!(
            read_payload_probe(
                &mut flash,
                &image,
                crate::boot::PayloadProbe { offset: 12, len: 5 },
                &mut scratch,
            ),
            Err(Error::InvalidImage)
        );
        assert_eq!(
            read_payload_probe(
                &mut flash,
                &image,
                crate::boot::PayloadProbe {
                    offset: u32::MAX,
                    len: 1,
                },
                &mut scratch,
            ),
            Err(Error::InvalidImage)
        );
        assert_eq!(
            read_payload_probe(
                &mut flash,
                &image,
                crate::boot::PayloadProbe { offset: 0, len: 8 },
                &mut [0u8; 7],
            ),
            Err(Error::BufferTooSmall)
        );
    }
}
