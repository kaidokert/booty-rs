use crate::Error;

pub(crate) fn sector_addr<E>(base: u32, index: usize, sector_size: usize) -> Result<u32, Error<E>> {
    let offset = index.checked_mul(sector_size).ok_or(Error::InvalidLayout)?;
    add_addr(base, offset)
}

pub(crate) fn add_addr<E>(base: u32, len: usize) -> Result<u32, Error<E>> {
    checked_addr(base, len).ok_or(Error::InvalidLayout)
}

pub(crate) fn checked_addr(base: u32, len: usize) -> Option<u32> {
    let len = u32::try_from(len).ok()?;
    base.checked_add(len)
}

pub(crate) fn prefix<E>(bytes: &[u8], len: usize) -> Result<&[u8], Error<E>> {
    bytes.get(..len).ok_or(Error::BufferTooSmall)
}

pub(crate) fn prefix_mut<E>(bytes: &mut [u8], len: usize) -> Result<&mut [u8], Error<E>> {
    bytes.get_mut(..len).ok_or(Error::BufferTooSmall)
}

pub(crate) fn copy_prefix<E>(dst: &mut [u8], src: &[u8]) -> Result<(), Error<E>> {
    let target = prefix_mut(dst, src.len())?;
    for (byte, &value) in target.iter_mut().zip(src) {
        *byte = value;
    }
    Ok(())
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
        assert_eq!(
            sector_addr::<()>(0, usize::MAX, 2),
            Err(Error::InvalidLayout)
        );
        assert_eq!(prefix::<()>(&[1], 2), Err(Error::BufferTooSmall));
        assert_eq!(prefix_mut::<()>(&mut [1], 2), Err(Error::BufferTooSmall));
        assert_eq!(read_byte::<()>(&[], 0), Err(Error::BufferTooSmall));
        assert_eq!(read_u16::<()>(&[1]), Err(Error::BufferTooSmall));
        assert_eq!(read_u32::<()>(&[1, 2, 3]), Err(Error::BufferTooSmall));
    }

    #[test]
    fn copy_prefix_checks_capacity_before_mutation() {
        let mut dst = [0xa5; 4];
        assert_eq!(
            copy_prefix::<()>(&mut dst, &[1; 5]),
            Err(Error::BufferTooSmall)
        );
        assert_eq!(dst, [0xa5; 4]);
        for len in 0..=4 {
            let mut dst = [0xa5; 4];
            let src = &[1, 2, 3, 4][..len];
            copy_prefix::<()>(&mut dst, src).unwrap();
            assert_eq!(&dst[..len], src);
            assert!(dst[len..].iter().all(|&b| b == 0xa5));
        }
    }
}
