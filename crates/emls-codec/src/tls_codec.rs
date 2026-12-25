//! A strict boundary to tls_codec 0.5's Read-based traits.
//!
//! tls_codec structures use `std::io::Read`, while this crate decodes from
//! a byte slice. [`TlsValue`] bridges them: it is a tls_codec field type
//! that decodes one self-delimiting emls value from the front of a reader
//! and leaves the following fields in place, then writes the exact bytes
//! it was decoded from.
//!
//! Decoding is bounded by the const parameter `MAX_DECODE_BYTES`, because
//! `tls_codec::Deserialize::tls_deserialize` has no per-call limit
//! argument. Callers that choose the limit at run time use
//! [`crate::read::decode_from_read`] directly.
//!
//! Only the Read-based `Deserialize` trait is implemented.
//! `tls_codec::DeserializeBytes` is deliberately absent: in tls_codec
//! 0.5.0 its `VLBytes` implementation trips a `debug_assert!` on truncated
//! input, which would let hostile input panic a debug build.
//!
//! # Limitations
//!
//! - The trait version is tls_codec 0.5.0, pinned exactly. The traits are
//!   not interchangeable with tls_codec 0.4.x.
//! - A `TlsValue` cannot be a field of a struct deriving
//!   `TlsDeserializeBytes`; use the Read-based `TlsDeserialize` derive.
//! - `MAX_DECODE_BYTES` is a compile-time bound because
//!   `tls_deserialize` has no limit argument. A caller that chooses the
//!   bound at run time calls [`crate::read::decode_from_read`] instead.
//! - `TlsValue::new` does not enforce the bound on a value built locally;
//!   the bound is what this peer accepts when decoding.
//! - `tls_deserialize` has no decode-context argument, so a `TlsValue`
//!   cannot decode an add-on type that needs a registry. Such a type's
//!   `tls_codec::Deserialize` implementation calls
//!   [`crate::read::decode_from_read_with`] directly.
//! - `T` must implement [`Encode`] as well as [`Decode`], because the
//!   boundary re-encodes every decoded value and rejects a mismatch.
//! - See [`crate::read`] for the limits of decoding a value that depends
//!   on the end of its input.

pub use crate::read::{Decoded, ReadDecodeError, decode_from_read, decode_from_read_with};
use crate::{Decode, Encode, EncodeError, Retained};
use alloc::string::ToString;
use alloc::vec::Vec;
use core::ops::Deref;

/// An emls value decoded through tls_codec, with its exact encoding.
///
/// `MAX_DECODE_BYTES` is the most this value may occupy on the wire. A
/// decoder that would need more fails with
/// [`ReadDecodeError::LimitExceeded`] before reading it. Encoding has no
/// such limit; a locally built value can be larger than a peer will accept.
///
/// # Examples
///
/// ```
/// use emls_codec::{Decode, Encode};
/// use emls_codec::tls_codec::TlsValue;
/// use tls_codec::{Deserialize as _, Serialize as _};
///
/// #[derive(Debug, PartialEq, Encode, Decode)]
/// struct Pair {
///     a: u16,
///     b: Vec<u8>,
/// }
///
/// let value = TlsValue::<Pair, 64>::new(Pair { a: 7, b: vec![1, 2] }).unwrap();
/// let bytes = value.tls_serialize_detached().unwrap();
/// let decoded = TlsValue::<Pair, 64>::tls_deserialize_exact(&bytes).unwrap();
/// assert_eq!(decoded.value(), &Pair { a: 7, b: vec![1, 2] });
/// assert_eq!(decoded.bytes(), bytes);
/// ```
///
/// It deliberately has no `DeserializeBytes` implementation:
///
/// ```compile_fail
/// use emls_codec::{Decode, Encode};
/// use emls_codec::tls_codec::TlsValue;
///
/// #[derive(Encode, Decode)]
/// struct Pair {
///     a: u16,
/// }
///
/// fn requires_bytes_decoder<T: tls_codec::DeserializeBytes>() {}
/// requires_bytes_decoder::<TlsValue<Pair, 64>>();
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsValue<T, const MAX_DECODE_BYTES: usize> {
    /// The value and its exact encoding.
    retained: Retained<T>,
}

impl<T, const MAX_DECODE_BYTES: usize> TlsValue<T, MAX_DECODE_BYTES> {
    /// Returns the decoded value.
    #[must_use]
    pub const fn value(&self) -> &T {
        self.retained.value()
    }

    /// Returns the exact encoding the value was decoded from, or the
    /// encoding [`TlsValue::new`] stored.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.retained.bytes()
    }

    /// Returns the value, discarding its encoding.
    #[must_use]
    pub fn into_value(self) -> T {
        self.retained.into_value()
    }

    /// Splits the value into the decoded value and its encoding.
    #[must_use]
    pub fn into_parts(self) -> (T, Vec<u8>) {
        self.retained.into_parts()
    }
}

impl<T: Encode, const MAX_DECODE_BYTES: usize> TlsValue<T, MAX_DECODE_BYTES> {
    /// Encodes `value` and stores the encoding alongside it.
    ///
    /// # Errors
    ///
    /// Returns an [`EncodeError`] if `value` has a vector longer than the
    /// MLS length limit. The const bound applies only to decoding.
    pub fn new(value: T) -> Result<Self, EncodeError> {
        Ok(Self {
            retained: Retained::new(value)?,
        })
    }
}

impl<T, const MAX_DECODE_BYTES: usize> Deref for TlsValue<T, MAX_DECODE_BYTES> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        self.retained.value()
    }
}

impl<T, const MAX_DECODE_BYTES: usize> AsRef<[u8]> for TlsValue<T, MAX_DECODE_BYTES> {
    fn as_ref(&self) -> &[u8] {
        self.retained.bytes()
    }
}

impl<T, const MAX_DECODE_BYTES: usize> ::tls_codec_crate::Size for TlsValue<T, MAX_DECODE_BYTES> {
    fn tls_serialized_len(&self) -> usize {
        self.retained.bytes().len()
    }
}

impl<T, const MAX_DECODE_BYTES: usize> ::tls_codec_crate::Serialize
    for TlsValue<T, MAX_DECODE_BYTES>
{
    fn tls_serialize<W: std::io::Write>(
        &self,
        writer: &mut W,
    ) -> Result<usize, ::tls_codec_crate::Error> {
        let bytes = self.retained.bytes();
        writer.write_all(bytes)?;
        Ok(bytes.len())
    }
}

impl<T, const MAX_DECODE_BYTES: usize> ::tls_codec_crate::SerializeBytes
    for TlsValue<T, MAX_DECODE_BYTES>
{
    fn tls_serialize_bytes(&self) -> Result<Vec<u8>, ::tls_codec_crate::Error> {
        Ok(self.retained.bytes().to_vec())
    }
}

impl<T, const MAX_DECODE_BYTES: usize> ::tls_codec_crate::Deserialize
    for TlsValue<T, MAX_DECODE_BYTES>
where
    T: Decode + Encode,
{
    fn tls_deserialize<R: std::io::Read>(bytes: &mut R) -> Result<Self, ::tls_codec_crate::Error> {
        let retained: Retained<T> = decode_from_read(bytes, MAX_DECODE_BYTES).map_err(tls_error)?;
        Ok(Self { retained })
    }
}

/// Maps the boundary's errors to tls_codec's.
fn tls_error(error: ReadDecodeError) -> ::tls_codec_crate::Error {
    match error {
        ReadDecodeError::Decode(e) => match e.kind {
            crate::DecodeErrorKind::UnexpectedEnd => ::tls_codec_crate::Error::EndOfStream,
            crate::DecodeErrorKind::TrailingBytes => ::tls_codec_crate::Error::TrailingData,
            _ => ::tls_codec_crate::Error::DecodingError(e.to_string()),
        },
        ReadDecodeError::Encode(e) => ::tls_codec_crate::Error::EncodingError(e.to_string()),
        ReadDecodeError::Io(e) => ::tls_codec_crate::Error::from(e),
        ReadDecodeError::LimitExceeded { .. } => ::tls_codec_crate::Error::InvalidVectorLength,
        other => ::tls_codec_crate::Error::DecodingError(other.to_string()),
    }
}
