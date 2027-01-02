use crate::Error;

pub(crate) fn add_addr<E>(base: u32, len: usize) -> Result<u32, Error<E>> {
    let len = u32::try_from(len).map_err(|_| Error::InvalidLayout)?;
    base.checked_add(len).ok_or(Error::InvalidLayout)
}

pub(crate) fn prefix<E>(bytes: &[u8], len: usize) -> Result<&[u8], Error<E>> {
    bytes.get(..len).ok_or(Error::BufferTooSmall)
}

pub(crate) fn prefix_mut<E>(bytes: &mut [u8], len: usize) -> Result<&mut [u8], Error<E>> {
    bytes.get_mut(..len).ok_or(Error::BufferTooSmall)
}

pub(crate) fn read_byte<E>(bytes: &[u8], index: usize) -> Result<u8, Error<E>> {
    bytes.get(index).copied().ok_or(Error::BufferTooSmall)
}

pub(crate) fn read_u16<E>(bytes: &[u8]) -> Result<u16, Error<E>> {
    let bytes = prefix(bytes, 2)?;
    let bytes = <[u8; 2]>::try_from(bytes).map_err(|_| Error::BufferTooSmall)?;
    Ok(u16::from_le_bytes(bytes))
}

pub(crate) fn read_u32<E>(bytes: &[u8]) -> Result<u32, Error<E>> {
    let bytes = prefix(bytes, 4)?;
    let bytes = <[u8; 4]>::try_from(bytes).map_err(|_| Error::BufferTooSmall)?;
    Ok(u32::from_le_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_overflow_and_short_slices() {
        assert_eq!(add_addr::<()>(u32::MAX, 1), Err(Error::InvalidLayout));
        assert_eq!(prefix::<()>(&[1], 2), Err(Error::BufferTooSmall));
        assert_eq!(prefix_mut::<()>(&mut [1], 2), Err(Error::BufferTooSmall));
        assert_eq!(read_byte::<()>(&[], 0), Err(Error::BufferTooSmall));
        assert_eq!(read_u16::<()>(&[1]), Err(Error::BufferTooSmall));
        assert_eq!(read_u32::<()>(&[1, 2, 3]), Err(Error::BufferTooSmall));
    }
}
