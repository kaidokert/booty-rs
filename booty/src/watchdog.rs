//! Progress-based watchdog servicing during image hashing.

use core::convert::Infallible;

use crate::image::{ImageHasher, SignatureHasher};

/// Hasher wrapper that reloads a non-windowed watchdog on reset, each 1024-byte chunk, and finalization.
pub struct WatchdogHasher<H, F, const RELOAD_BEFORE_FINISH: bool = false> {
    inner: H,
    reload: F,
}

impl<H, F> WatchdogHasher<H, F> {
    /// Reload after successful finalization only, skipping failed attempts.
    pub const fn new(inner: H, reload: F) -> Self {
        Self { inner, reload }
    }
}

impl<H, F> WatchdogHasher<H, F, true> {
    /// Reload immediately before each finalization attempt, even if it fails.
    pub const fn reload_before_finish(inner: H, reload: F) -> Self {
        Self { inner, reload }
    }
}

impl<H, F, const BEFORE: bool> WatchdogHasher<H, F, BEFORE> {
    /// Recover the wrapped hasher so the caller can release its peripheral.
    #[must_use]
    pub fn into_inner(self) -> H {
        self.inner
    }
}

impl<H: SignatureHasher, F: FnMut(), const BEFORE: bool> SignatureHasher
    for WatchdogHasher<H, F, BEFORE>
{
}

impl<H: ImageHasher, F: FnMut(), const BEFORE: bool> ImageHasher for WatchdogHasher<H, F, BEFORE> {
    const HASH_SIZE: usize = H::HASH_SIZE;

    fn reset(&mut self) {
        self.inner.reset();
        (self.reload)();
    }

    fn update(&mut self, bytes: &[u8]) {
        for chunk in bytes.chunks(1024) {
            self.inner.update(chunk);
            (self.reload)();
        }
    }

    fn finish(&mut self, output: &mut [u8]) -> Result<(), crate::Error<Infallible>> {
        if BEFORE {
            (self.reload)();
            return self.inner.finish(output);
        }
        self.inner.finish(output)?;
        (self.reload)();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use core::cell::{Cell, RefCell};

    use super::*;
    use crate::integrity::Crc32Hasher;

    fn preserves_digest<H: ImageHasher + Default>() {
        let data = [0x5a; 4097];
        let feeds = Cell::new(0);
        let mut serviced = WatchdogHasher::new(H::default(), || feeds.set(feeds.get() + 1));
        let mut plain = H::default();
        let mut expected = [0; 32];
        let mut actual = [0; 32];
        plain.reset();
        plain.update(&data);
        plain.finish(&mut expected).unwrap();
        serviced.reset();
        assert_eq!(feeds.get(), 1);
        serviced.update(&[]);
        assert_eq!(feeds.get(), 1);
        serviced.update(&data);
        assert_eq!(feeds.get(), 6);
        serviced.finish(&mut actual).unwrap();
        assert_eq!(feeds.get(), 7);
        assert_eq!(actual, expected);
        serviced.reset();
        serviced.update(&data);
        serviced.finish(&mut actual).unwrap();
        assert_eq!(actual, expected);

        let mut before = WatchdogHasher::reload_before_finish(serviced.into_inner(), || {});
        before.reset();
        before.update(&data);
        actual.fill(0);
        before.finish(&mut actual).unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn bounded_feeds_preserve_crc32() {
        preserves_digest::<Crc32Hasher>();
    }

    #[derive(Debug, PartialEq)]
    enum Event {
        Reset,
        Update(usize),
        Finish,
        Reload,
    }

    struct Trace<'a>(&'a RefCell<Vec<Event>>);

    impl ImageHasher for Trace<'_> {
        const HASH_SIZE: usize = 1;

        fn reset(&mut self) {
            self.0.borrow_mut().push(Event::Reset);
        }

        fn update(&mut self, bytes: &[u8]) {
            self.0.borrow_mut().push(Event::Update(bytes.len()));
        }

        fn finish(&mut self, output: &mut [u8]) -> Result<(), crate::Error<Infallible>> {
            self.0.borrow_mut().push(Event::Finish);
            *output.first_mut().ok_or(crate::Error::BufferTooSmall)? = 42;
            Ok(())
        }
    }

    fn check_order(mut hash: impl ImageHasher, events: &RefCell<Vec<Event>>, finish: &[Event]) {
        hash.reset();
        hash.update(&[]);
        assert_eq!(events.take(), [Event::Reset, Event::Reload]);
        hash.update(&[0; 1024]);
        assert_eq!(events.take(), [Event::Update(1024), Event::Reload]);
        hash.update(&[0; 1025]);
        assert_eq!(
            events.take(),
            [
                Event::Update(1024),
                Event::Reload,
                Event::Update(1),
                Event::Reload,
            ]
        );
        assert_eq!(hash.finish(&mut []), Err(crate::Error::BufferTooSmall));
        let mut output = [0];
        hash.finish(&mut output).unwrap();
        assert_eq!(output, [42]);
        assert_eq!(events.take(), finish);
    }

    #[test]
    fn reload_order_including_failed_finish_and_retry() {
        let events = RefCell::new(Vec::new());
        let reload = || events.borrow_mut().push(Event::Reload);
        check_order(
            WatchdogHasher::new(Trace(&events), reload),
            &events,
            &[Event::Finish, Event::Finish, Event::Reload],
        );
        check_order(
            WatchdogHasher::reload_before_finish(Trace(&events), reload),
            &events,
            &[Event::Reload, Event::Finish, Event::Reload, Event::Finish],
        );
    }
}
