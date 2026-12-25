//! Decoding one self-delimiting TLS value from a byte stream.
//!
//! The slice decoder in this crate is the strict path: it rejects
//! non-minimal lengths and every malformed value. This module feeds it
//! from a [`std::io::Read`] without reading past the value, so a caller
//! can decode an MLS structure embedded in a larger protocol message
//! whose fields follow it. The bytes that follow stay in the reader.
//!
//! The boundary is bounded and strict:
//!
//! - the caller gives a byte limit; an over-limit value is refused, and
//!   at most one byte past the limit is read to tell it from a value that
//!   ends exactly at the limit;
//! - truncated input is an error, never a panic;
//! - a decoded value is re-encoded and must reproduce its input exactly,
//!   so a decoder that would normalise a non-canonical encoding fails
//!   instead;
//! - a type that has no self-delimiting encoding, because its decoder
//!   asks where the input ends, is decoded against the whole remaining
//!   stream, which must then be exactly that value.
//!
//! There is no `DeserializeBytes` path here. In tls_codec 0.5.0 that path
//! trips a `debug_assert!` on truncated input, so it must not see hostile
//! bytes (bug mimid-1wgh.33).
//!
//! # Limitations
//!
//! - A type whose decoder asks where the enclosing input ends
//!   (`Reader::rest`, `remaining`, `is_empty` or `finish`) is not
//!   self-delimiting. Its value is the whole remaining stream, so the
//!   boundary reads to EOF, up to the limit, and requires the value to
//!   fill it. Such a type cannot be embedded before following fields.
//! - The decoder is re-run once per top-level field of the value, over
//!   the prefix read so far. That is linear in the value for MLS's
//!   structures, whose top-level field count is small, but it is not a
//!   streaming parser. A type with a very large number of top-level
//!   fields, or one that needs a lower constant factor, wants a resumable
//!   `Reader` that can ask the stream for bytes as it decodes.
//! - The limit counts bytes read from the stream. The decoded value can
//!   still have the allocation behaviour the slice codec documents, and
//!   deeply nested values consume stack as they do in slice decoding.

use crate::reader::Probe;
use crate::{Decode, DecodeError, DecodeErrorKind, Encode, EncodeError, Reader, Retained};
use alloc::vec::Vec;
use std::io::{self, Read};

/// A value decoded from a stream, with the exact bytes it was decoded from.
///
/// This is the same [`Retained`] type the slice codec uses for signatures
/// and hashes, so the result of a Read-boundary decode can be passed
/// straight to code that verifies bytes as received.
pub type Decoded<T> = Retained<T>;

/// A failure to decode a value from a stream.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ReadDecodeError {
    /// The bytes were malformed or truncated.
    #[error(transparent)]
    Decode(#[from] DecodeError),
    /// The decoded value could not be encoded again.
    #[error(transparent)]
    Encode(#[from] EncodeError),
    /// The value needs more bytes than the caller allows.
    #[error("the value needs {needed} bytes, over the {limit}-byte limit")]
    LimitExceeded {
        /// The caller's limit.
        limit: usize,
        /// The number of bytes the value needs, or the limit plus one if
        /// the encoding has no self-delimiting end.
        needed: usize,
    },
    /// The decoder accepted bytes that re-encode differently.
    #[error("the value re-encodes differently from the bytes it was decoded from")]
    NonCanonical,
    /// The decoder stopped before the end of the bytes it had read, so the
    /// value is not self-delimiting.
    #[error(
        "the decoder consumed {used} of {buffered} bytes; the value has no self-delimiting end"
    )]
    NotSelfDelimiting {
        /// The bytes the decoder consumed.
        used: usize,
        /// The bytes read while decoding.
        buffered: usize,
    },
    /// The underlying reader failed.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Decodes one `T` from the front of `reader`, accepting at most
/// `max_bytes` of encoding and leaving any following bytes in `reader`.
/// A value whose encoding ends at the limit needs no look-ahead; an
/// over-limit value costs at most one byte of look-ahead before it fails.
///
/// # Errors
///
/// Returns [`ReadDecodeError::LimitExceeded`] if the value is longer than
/// `max_bytes`, a decode error if the input is malformed or truncated, and
/// [`ReadDecodeError::NonCanonical`] if re-encoding the value does not
/// reproduce its input.
pub fn decode_from_read<T, R>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Decoded<T>, ReadDecodeError>
where
    T: Decode + Encode,
    R: Read,
{
    decode_inner(reader, max_bytes, None)
}

/// Decodes one `T` from the front of `reader`, with a decode context that
/// decoders can consult through [`Reader::context`].
///
/// This is [`decode_from_read`] for MLS structures whose add-on types are
/// registered in a context, such as `emls::Registry`.
///
/// # Errors
///
/// Returns the same errors as [`decode_from_read`].
pub fn decode_from_read_with<T, R>(
    reader: &mut R,
    max_bytes: usize,
    context: &dyn core::any::Any,
) -> Result<Decoded<T>, ReadDecodeError>
where
    T: Decode + Encode,
    R: Read,
{
    decode_inner(reader, max_bytes, Some(context))
}

/// Runs the slice decoder over a growing exact prefix until it finds the
/// end of the value.
fn decode_inner<T>(
    reader: &mut dyn Read,
    max_bytes: usize,
    context: Option<&dyn core::any::Any>,
) -> Result<Decoded<T>, ReadDecodeError>
where
    T: Decode + Encode,
{
    let mut buf = Vec::new();
    loop {
        // ponytail: one retry per top-level field, each over the bytes
        // read so far; the ceiling and the resumable-Reader upgrade path
        // are in the module docs.
        let probe = Probe::default();
        let pass = {
            let mut r = Reader::with_probe(&buf, context, &probe);
            match T::decode(&mut r) {
                Ok(value) => Ok((value, r.offset())),
                Err(e) => Err(e),
            }
        };
        match pass {
            Ok((value, used)) => {
                if probe.needs_eof.get() {
                    return decode_to_eof(reader, &mut buf, max_bytes, context);
                }
                if used != buf.len() {
                    return Err(ReadDecodeError::NotSelfDelimiting {
                        used,
                        buffered: buf.len(),
                    });
                }
                check_canonical(&value, &buf)?;
                return Ok(Retained::from_parts(value, buf));
            }
            Err(e) => {
                // A decoder that asked where the input ends may have taken
                // the short prefix for the end, so read the rest and let
                // the exact slice decoder decide.
                if probe.needs_eof.get() {
                    return decode_to_eof(reader, &mut buf, max_bytes, context);
                }
                if e.kind == DecodeErrorKind::UnexpectedEnd {
                    let missing = probe.shortfall.get();
                    if missing > 0 {
                        read_more(reader, &mut buf, missing, max_bytes)?;
                        continue;
                    }
                }
                return Err(e.into());
            }
        }
    }
}

/// The most bytes read from the stream in one allocation step.
///
/// A length field can claim a huge value that the stream does not hold.
/// Allocating the claim up front would let a short hostile input exhaust
/// memory before the truncation is noticed, so the buffer grows only as
/// bytes arrive, in bounded steps.
const READ_CHUNK: usize = 4096;

/// Reads exactly `needed` more bytes, failing if that would exceed `max`.
fn read_more(
    reader: &mut dyn Read,
    buf: &mut Vec<u8>,
    needed: usize,
    max: usize,
) -> Result<(), ReadDecodeError> {
    let new_len = buf
        .len()
        .checked_add(needed)
        .ok_or(ReadDecodeError::LimitExceeded {
            limit: max,
            needed: usize::MAX,
        })?;
    if new_len > max {
        return Err(ReadDecodeError::LimitExceeded {
            limit: max,
            needed: new_len,
        });
    }
    let mut left = needed;
    while left > 0 {
        let chunk = left.min(READ_CHUNK);
        let start = buf.len();
        buf.resize(start + chunk, 0);
        match reader.read_exact(&mut buf[start..]) {
            Ok(()) => left -= chunk,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(DecodeError {
                    kind: DecodeErrorKind::UnexpectedEnd,
                    offset: start,
                }
                .into());
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Reads everything left, up to `max`, then decodes a value that must
/// occupy all of it.
fn decode_to_eof<T>(
    reader: &mut dyn Read,
    buf: &mut Vec<u8>,
    max: usize,
    context: Option<&dyn core::any::Any>,
) -> Result<Decoded<T>, ReadDecodeError>
where
    T: Decode + Encode,
{
    let allowed = max.saturating_sub(buf.len());
    let mut limited = reader.take(u64::try_from(allowed).unwrap_or(u64::MAX).saturating_add(1));
    let before = buf.len();
    limited.read_to_end(buf)?;
    if buf.len() - before > allowed {
        return Err(ReadDecodeError::LimitExceeded {
            limit: max,
            needed: buf.len(),
        });
    }
    let value = match context {
        Some(context) => crate::decode_exact_with::<T>(buf, context)?,
        None => crate::decode_exact::<T>(buf)?,
    };
    check_canonical(&value, buf)?;
    Ok(Retained::from_parts(value, core::mem::take(buf)))
}

/// Re-encodes `value` and requires exactly `bytes`.
fn check_canonical<T: Encode>(value: &T, bytes: &[u8]) -> Result<(), ReadDecodeError> {
    if value.to_bytes()? == bytes {
        Ok(())
    } else {
        Err(ReadDecodeError::NonCanonical)
    }
}
