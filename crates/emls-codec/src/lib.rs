//! Encoding and decoding of the TLS presentation language as profiled by
//! MLS (RFC 9420 §2.1), including the variable-length integer of §2.1.2.
//!
//! Three properties distinguish this codec from a general TLS codec:
//!
//! - Vector lengths use the MLS variable-length integer, and the decoder
//!   rejects any length that is not minimally encoded, as §2.1.2 requires.
//! - [`Retained`] keeps the exact bytes a value was decoded from, so that
//!   signatures and hashes over received structures are computed over the
//!   bytes as received.
//! - Decoding never allocates more than the size of its input: a vector's
//!   byte length is checked against the remaining input before any element
//!   is decoded, and an element that consumes no bytes is rejected. The
//!   caller bounds the size of the input.
#![no_std]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;
// The module below is also named `tls_codec`; keep an unambiguous name for
// the external crate in its implementation.
#[cfg(feature = "tls-codec")]
extern crate tls_codec as tls_codec_crate;

mod error;
mod macros;
mod primitives;
mod reader;
mod retained;
mod varint;
mod writer;

#[cfg(feature = "std")]
pub mod read;
#[cfg(feature = "tls-codec")]
pub mod tls_codec;

#[cfg(feature = "std")]
pub use read::{Decoded, ReadDecodeError, decode_from_read, decode_from_read_with};
#[cfg(feature = "tls-codec")]
pub use tls_codec::TlsValue;

/// Derives [`Encode`] and [`Decode`] for a struct whose encoding is its
/// fields in declaration order, as in the TLS presentation language.
///
/// ```
/// use emls_codec::{Decode, Encode, decode_exact};
/// #[derive(Debug, PartialEq, Encode, Decode)]
/// struct Pair {
///     a: u16,
///     b: Vec<u8>,
/// }
/// let p = Pair { a: 1, b: vec![2] };
/// assert_eq!(p.to_bytes().unwrap(), [0, 1, 1, 2]);
/// assert_eq!(decode_exact::<Pair>(&[0, 1, 1, 2]).unwrap(), p);
/// ```
///
/// An enum is refused, since its tag encoding is the protocol's choice:
///
/// ```compile_fail
/// #[derive(emls_codec::Encode)]
/// enum Tagged { A }
/// ```
pub use emls_codec_derive::{Decode, Encode};
pub use error::{DecodeError, DecodeErrorKind, EncodeError};
pub use reader::Reader;
pub use retained::Retained;
pub use varint::{MAX_VARINT, varint_len};
pub use writer::Writer;

use alloc::vec::Vec;

/// A type with a TLS presentation language encoding.
pub trait Encode {
    /// Appends the encoding of `self` to `w`.
    ///
    /// # Errors
    ///
    /// Returns an [`EncodeError`] if `self` contains a vector whose encoded
    /// length exceeds [`MAX_VARINT`] bytes.
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError>;

    /// Returns the encoding of `self` as a new byte vector.
    ///
    /// # Errors
    ///
    /// Returns an [`EncodeError`] under the same conditions as
    /// [`Encode::encode`].
    fn to_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        self.encode(&mut w)?;
        Ok(w.into_bytes())
    }

    /// Appends `items` as a variable-length vector, the encoding of a
    /// `Vec<Self>`.
    ///
    /// The default encodes one element at a time. Bytes override it to
    /// copy the body in one step, as [`Decode`] does on the way in.
    ///
    /// # Errors
    ///
    /// Returns an [`EncodeError`] if an element fails to encode or the
    /// body is longer than [`MAX_VARINT`] bytes.
    #[doc(hidden)]
    fn encode_vector(items: &[Self], w: &mut Writer) -> Result<(), EncodeError>
    where
        Self: Sized,
    {
        w.vector(|w| items.iter().try_for_each(|item| item.encode(w)))
    }
}

/// A type that can be decoded from its TLS presentation language encoding.
pub trait Decode: Sized {
    /// Decodes one value from the front of `r`, advancing `r` past it.
    ///
    /// # Errors
    ///
    /// Returns a [`DecodeError`] if the input is truncated or malformed.
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError>;

    /// Decodes elements until `r` is empty, as the body of a vector.
    ///
    /// The default decodes one element at a time. Byte vectors override it
    /// to copy the body in one step.
    ///
    /// # Errors
    ///
    /// Returns a [`DecodeError`] if an element is malformed, or if an
    /// element consumes no bytes (which would otherwise allow an unbounded
    /// number of elements).
    #[doc(hidden)]
    fn decode_vector_body(r: &mut Reader<'_>) -> Result<Vec<Self>, DecodeError> {
        let mut out = Vec::new();
        while !r.is_empty() {
            let before = r.remaining();
            out.push(Self::decode(r)?);
            if r.remaining() == before {
                return Err(r.error(DecodeErrorKind::EmptyElement));
            }
        }
        Ok(out)
    }
}

/// Decodes a value that must occupy all of `bytes`.
///
/// # Errors
///
/// Returns a [`DecodeError`] if `bytes` is malformed or has bytes left over
/// after the value.
pub fn decode_exact<T: Decode>(bytes: &[u8]) -> Result<T, DecodeError> {
    let mut r = Reader::new(bytes);
    let value = T::decode(&mut r)?;
    r.finish()?;
    Ok(value)
}

/// Decodes a value that must occupy all of `bytes`, with a decode context
/// that decoders can consult through [`Reader::context`].
///
/// # Errors
///
/// Returns a [`DecodeError`] if `bytes` is malformed or has bytes left over
/// after the value.
pub fn decode_exact_with<T: Decode>(
    bytes: &[u8],
    context: &dyn core::any::Any,
) -> Result<T, DecodeError> {
    let mut r = Reader::with_context(bytes, context);
    let value = T::decode(&mut r)?;
    r.finish()?;
    Ok(value)
}
