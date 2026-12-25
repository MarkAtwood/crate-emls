//! A cursor over input bytes that tracks its offset for error reporting.

use crate::{DecodeError, DecodeErrorKind, varint::MAX_VARINT};
use core::any::Any;
use core::cell::Cell;

/// What a streaming decoder learns from a pass over the input it has so far.
///
/// A Read-based decoder runs the ordinary slice decoder over a prefix,
/// then uses this to read exactly the bytes the decoder asked for. Only the
/// outermost reader records: a vector body is already complete in the
/// prefix by the time its sub-reader exists, so a failure inside one is a
/// malformed value, not a request for more input.
#[derive(Debug, Default)]
pub(crate) struct Probe {
    /// How many more bytes the outermost decoder needs, if it stopped at
    /// the end of the prefix.
    pub(crate) shortfall: Cell<usize>,
    /// Set when the outermost decoder asked where the input ends. The
    /// value then extends to the end of the stream, so the caller must
    /// read to EOF before decoding it.
    pub(crate) needs_eof: Cell<bool>,
}

/// A cursor over a byte slice being decoded.
///
/// A reader created by [`Reader::vector`] covers only the body of one
/// vector, but reports error offsets relative to the outermost input and
/// carries the same decode context.
///
/// The decode context is an optional value of the caller's choosing that
/// decoders can look up by type with [`Reader::context`]. MLS uses it for
/// structures whose encoding depends on a registry: a proposal, credential
/// or wire format of a type that is not built in has no length prefix, so
/// only a registered handler knows where it ends.
#[derive(Clone)]
pub struct Reader<'a> {
    /// The bytes not yet consumed.
    rest: &'a [u8],
    /// The offset of `rest[0]` in the outermost input.
    offset: usize,
    /// The decode context, if any.
    context: Option<&'a dyn Any>,
    /// The whole input of the current enclosing vector, or of the
    /// outermost input at the top level.
    base: &'a [u8],
    /// The offset of `base[0]` in the outermost input.
    base_offset: usize,
    /// The streaming probe, at the outermost level only.
    probe: Option<&'a Probe>,
}

impl core::fmt::Debug for Reader<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Reader")
            .field("remaining", &self.rest.len())
            .field("offset", &self.offset)
            .field("has_context", &self.context.is_some())
            .finish()
    }
}

impl<'a> Reader<'a> {
    /// Returns a reader over all of `bytes`.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self {
            rest: bytes,
            offset: 0,
            context: None,
            base: bytes,
            base_offset: 0,
            probe: None,
        }
    }

    /// Returns a reader over all of `bytes` that carries `context`.
    #[must_use]
    pub const fn with_context(bytes: &'a [u8], context: &'a dyn Any) -> Self {
        Self {
            rest: bytes,
            offset: 0,
            context: Some(context),
            base: bytes,
            base_offset: 0,
            probe: None,
        }
    }

    /// Returns a reader over `bytes` that records what a streaming decoder
    /// needs through `probe`.
    #[must_use]
    #[cfg_attr(not(feature = "std"), allow(dead_code))]
    pub(crate) const fn with_probe(
        bytes: &'a [u8],
        context: Option<&'a dyn Any>,
        probe: &'a Probe,
    ) -> Self {
        Self {
            rest: bytes,
            offset: 0,
            context,
            base: bytes,
            base_offset: 0,
            probe: Some(probe),
        }
    }

    /// Records that the decoder asked where the enclosing input ends.
    fn note_end(&self) {
        if let Some(probe) = self.probe {
            probe.needs_eof.set(true);
        }
    }

    /// Returns the bytes consumed since the absolute offset `start`.
    ///
    /// The bytes come from the enclosing vector's body, so this works in a
    /// sub-reader too. It is the allocation-free way to retain exactly the
    /// bytes a value was decoded from.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeErrorKind::UnexpectedEnd`] if `start` is after the
    /// current offset or outside the enclosing input.
    pub fn consumed_since(&self, start: usize) -> Result<&'a [u8], DecodeError> {
        let len = self
            .offset
            .checked_sub(start)
            .ok_or_else(|| self.error(DecodeErrorKind::UnexpectedEnd))?;
        let relative = start
            .checked_sub(self.base_offset)
            .ok_or_else(|| self.error(DecodeErrorKind::UnexpectedEnd))?;
        let end = relative
            .checked_add(len)
            .ok_or_else(|| self.error(DecodeErrorKind::UnexpectedEnd))?;
        self.base
            .get(relative..end)
            .ok_or_else(|| self.error(DecodeErrorKind::UnexpectedEnd))
    }

    /// Returns the decode context if it is a `T`.
    #[must_use]
    pub fn context<T: Any>(&self) -> Option<&'a T> {
        self.context.and_then(|c| c.downcast_ref::<T>())
    }

    /// Returns the bytes not yet consumed.
    #[must_use]
    pub fn rest(&self) -> &'a [u8] {
        self.note_end();
        self.rest
    }

    /// Returns the number of bytes not yet consumed.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.note_end();
        self.rest.len()
    }

    /// Returns `true` if every byte has been consumed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.note_end();
        self.rest.is_empty()
    }

    /// Returns the offset of the next byte in the outermost input.
    #[must_use]
    pub const fn offset(&self) -> usize {
        self.offset
    }

    /// Returns an error of the given kind at the current offset.
    #[must_use]
    pub const fn error(&self, kind: DecodeErrorKind) -> DecodeError {
        DecodeError {
            kind,
            offset: self.offset,
        }
    }

    /// Returns an [`DecodeErrorKind::InvalidValue`] error naming `what`.
    #[must_use]
    pub const fn invalid(&self, what: &'static str) -> DecodeError {
        self.error(DecodeErrorKind::InvalidValue { what })
    }

    /// Fails unless every byte has been consumed.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeErrorKind::TrailingBytes`] if any input is left.
    pub fn finish(&self) -> Result<(), DecodeError> {
        self.note_end();
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(self.error(DecodeErrorKind::TrailingBytes))
        }
    }

    /// Consumes and returns the next `n` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeErrorKind::UnexpectedEnd`] if fewer than `n` bytes
    /// remain.
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        if n > self.rest.len() {
            if let Some(probe) = self.probe {
                let missing = n - self.rest.len();
                if probe.shortfall.get() < missing {
                    probe.shortfall.set(missing);
                }
            }
            return Err(self.error(DecodeErrorKind::UnexpectedEnd));
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        self.offset += n;
        Ok(head)
    }

    /// Consumes `N` bytes as a fixed-size array.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeErrorKind::UnexpectedEnd`] if fewer than `N` bytes
    /// remain.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.bytes(N)?);
        Ok(out)
    }

    /// Decodes one byte.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeErrorKind::UnexpectedEnd`] at the end of input.
    pub fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.array::<1>()?[0])
    }

    /// Decodes a big-endian `uint16`.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeErrorKind::UnexpectedEnd`] if the input is too short.
    pub fn u16(&mut self) -> Result<u16, DecodeError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    /// Decodes a big-endian `uint32`.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeErrorKind::UnexpectedEnd`] if the input is too short.
    pub fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    /// Decodes a big-endian `uint64`.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeErrorKind::UnexpectedEnd`] if the input is too short.
    pub fn u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// Decodes an MLS variable-length integer (RFC 9420 §2.1.2).
    ///
    /// # Errors
    ///
    /// Returns [`DecodeErrorKind::InvalidVarintPrefix`] for the reserved
    /// prefix, [`DecodeErrorKind::NonMinimalVarint`] for a value encoded in
    /// more bytes than necessary, and [`DecodeErrorKind::UnexpectedEnd`] if
    /// the input is too short.
    pub fn varint(&mut self) -> Result<u32, DecodeError> {
        let start = self.clone();
        let first = self.u8()?;
        let value = match first >> 6 {
            0 => u32::from(first),
            1 => {
                let v = u32::from(first & 0x3f) << 8 | u32::from(self.u8()?);
                if v < 1 << 6 {
                    return Err(start.error(DecodeErrorKind::NonMinimalVarint));
                }
                v
            }
            2 => {
                let rest: [u8; 3] = self.array()?;
                let v = u32::from_be_bytes([first & 0x3f, rest[0], rest[1], rest[2]]);
                if v < 1 << 14 {
                    return Err(start.error(DecodeErrorKind::NonMinimalVarint));
                }
                v
            }
            _ => return Err(start.error(DecodeErrorKind::InvalidVarintPrefix)),
        };
        debug_assert!(value <= MAX_VARINT);
        Ok(value)
    }

    /// Consumes a variable-length vector header and returns a reader over
    /// exactly the vector's body.
    ///
    /// # Errors
    ///
    /// Returns a [`DecodeError`] if the length is malformed or exceeds the
    /// remaining input.
    pub fn vector(&mut self) -> Result<Reader<'a>, DecodeError> {
        let len = self.varint()? as usize;
        let offset = self.offset;
        let body = self.bytes(len)?;
        Ok(Reader {
            rest: body,
            offset,
            context: self.context,
            base: body,
            base_offset: offset,
            // A sub-reader's input is already complete, so a short read
            // here is malformed data rather than a request for more.
            probe: None,
        })
    }

    /// Consumes a variable-length vector and returns its body bytes.
    ///
    /// # Errors
    ///
    /// Returns a [`DecodeError`] if the length is malformed or exceeds the
    /// remaining input.
    pub fn opaque(&mut self) -> Result<&'a [u8], DecodeError> {
        Ok(self.vector()?.rest)
    }

    /// Decodes a vector body with `f`, which must consume the whole body.
    ///
    /// # Errors
    ///
    /// Returns a [`DecodeError`] if the header is malformed, `f` fails, or
    /// `f` leaves part of the body unread.
    pub fn with_vector<T>(
        &mut self,
        f: impl FnOnce(&mut Reader<'a>) -> Result<T, DecodeError>,
    ) -> Result<T, DecodeError> {
        let mut body = self.vector()?;
        let value = f(&mut body)?;
        body.finish()?;
        Ok(value)
    }
}
