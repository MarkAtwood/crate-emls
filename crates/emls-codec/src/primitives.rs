//! Codec implementations for integers, fixed arrays, `optional<T>` and
//! variable-length vectors.

use crate::{Decode, DecodeError, Encode, EncodeError, Reader, Writer};
use alloc::{boxed::Box, vec::Vec};

macro_rules! uint {
    ($t:ty, $m:ident) => {
        impl Encode for $t {
            fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
                w.$m(*self);
                Ok(())
            }
        }
        impl Decode for $t {
            fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
                r.$m()
            }
        }
    };
}
uint!(u16, u16);
uint!(u32, u32);
uint!(u64, u64);

impl Encode for u8 {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.u8(*self);
        Ok(())
    }

    fn encode_vector(items: &[Self], w: &mut Writer) -> Result<(), EncodeError> {
        w.opaque(items)
    }
}

impl Decode for u8 {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        r.u8()
    }

    fn decode_vector_body(r: &mut Reader<'_>) -> Result<Vec<Self>, DecodeError> {
        let n = r.remaining();
        Ok(r.bytes(n)?.to_vec())
    }
}

impl<const N: usize> Encode for [u8; N] {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.bytes(self);
        Ok(())
    }
}

impl<const N: usize> Decode for [u8; N] {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        r.array()
    }
}

/// `optional<T>` (RFC 9420 §2.1.1): a presence byte, then the value.
impl<T: Encode> Encode for Option<T> {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            None => {
                w.u8(0);
                Ok(())
            }
            Some(v) => {
                w.u8(1);
                v.encode(w)
            }
        }
    }
}

impl<T: Decode> Decode for Option<T> {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let at = r.clone();
        match r.u8()? {
            0 => Ok(None),
            1 => Ok(Some(T::decode(r)?)),
            _ => Err(at.invalid("optional presence byte")),
        }
    }
}

/// `T<V>`: a variable-length vector of `T` (RFC 9420 §2.1.2).
impl<T: Encode> Encode for Vec<T> {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        T::encode_vector(self, w)
    }
}

impl<T: Decode> Decode for Vec<T> {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        r.with_vector(T::decode_vector_body)
    }
}

impl<T: Encode + ?Sized> Encode for Box<T> {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        (**self).encode(w)
    }
}

impl<T: Decode> Decode for Box<T> {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        T::decode(r).map(Box::new)
    }
}

impl<T: Encode + ?Sized> Encode for &T {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        (**self).encode(w)
    }
}

/// A byte slice encodes as `opaque<V>`, with a length header. (A fixed-size
/// array `[u8; N]` encodes as `opaque[N]`, without one.)
impl Encode for [u8] {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.opaque(self)
    }
}

#[cfg(test)]
mod tests {
    use crate::{DecodeErrorKind, Encode, Writer, decode_exact};
    use alloc::{vec, vec::Vec};

    /// An `optional<T>` tag other than 0 or 1 is rejected.
    #[test]
    fn optional_bad_tag() {
        let e = decode_exact::<Option<u8>>(&[2, 0]).unwrap_err();
        assert!(matches!(e.kind, DecodeErrorKind::InvalidValue { .. }));
        assert_eq!(e.offset, 0);
    }

    /// A vector whose declared length exceeds the input is rejected without
    /// allocating for the declared length.
    #[test]
    fn vector_longer_than_input() {
        let e = decode_exact::<Vec<u8>>(&[0x80, 0x10, 0x00, 0x00, 1, 2]).unwrap_err();
        assert_eq!(e.kind, DecodeErrorKind::UnexpectedEnd);
    }

    /// A vector of fixed-size elements whose body is not a whole number of
    /// elements is rejected.
    #[test]
    fn vector_partial_element() {
        let e = decode_exact::<Vec<u16>>(&[3, 0, 1, 2]).unwrap_err();
        assert_eq!(e.kind, DecodeErrorKind::UnexpectedEnd);
    }

    /// Nested vectors encode with each length header before its body.
    #[test]
    fn nested_vectors() {
        let v: Vec<Vec<u8>> = vec![vec![1, 2], vec![], vec![3]];
        let bytes = v.to_bytes().unwrap();
        assert_eq!(bytes, [6, 2, 1, 2, 0, 1, 3]);
        assert_eq!(decode_exact::<Vec<Vec<u8>>>(&bytes).unwrap(), v);
    }

    /// The variable-length header of RFC 9420 §2.1.2 for `n`, written
    /// out independently of the codec: 1, 2 or 4 bytes whose top two bits
    /// give the size.
    fn rfc_header(n: usize) -> Vec<u8> {
        let n = u32::try_from(n).expect("test lengths are small");
        match n {
            0..64 => vec![n as u8],
            64..16_384 => (0x4000 | n as u16).to_be_bytes().to_vec(),
            _ => (0x8000_0000 | n).to_be_bytes().to_vec(),
        }
    }

    /// At every header size, a byte vector, a byte slice and a byte
    /// vector built element by element encode as the RFC header then the
    /// bytes, and a vector of `u16` vectors as two nested headers.
    #[test]
    fn vectors_encode_with_rfc_headers() {
        for len in [0, 1, 63, 64, 16_383, 16_384, 70_000] {
            let bytes: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let expected = [rfc_header(len), bytes.clone()].concat();
            assert_eq!(bytes.to_bytes().unwrap(), expected, "{len} bytes");
            assert_eq!(bytes.as_slice().to_bytes().unwrap(), expected);
            let mut by_element = Writer::new();
            by_element
                .vector(|w| bytes.iter().try_for_each(|b| b.encode(w)))
                .unwrap();
            assert_eq!(by_element.into_bytes(), expected);

            let wide: Vec<Vec<u16>> = vec![vec![7; len / 2]];
            let inner = [rfc_header(len / 2 * 2), [0, 7].repeat(len / 2)].concat();
            let expected = [rfc_header(inner.len()), inner].concat();
            assert_eq!(wide.to_bytes().unwrap(), expected, "{len}");
        }
    }

    /// Error offsets inside a nested vector are relative to the outer input.
    #[test]
    fn nested_error_offset() {
        let e = decode_exact::<Vec<Option<u8>>>(&[2, 1, 7, 3]).unwrap_err();
        assert_eq!(e.kind, DecodeErrorKind::TrailingBytes);
        let e = decode_exact::<Vec<Option<u8>>>(&[3, 1, 7, 5]).unwrap_err();
        assert_eq!(e.offset, 3);
    }

    proptest::proptest! {
        /// Byte vectors and vectors of integers round-trip.
        #[test]
        fn round_trip(a in proptest::collection::vec(proptest::num::u8::ANY, 0..300),
                      b in proptest::collection::vec(proptest::num::u32::ANY, 0..50),
                      c in proptest::option::of(proptest::num::u64::ANY)) {
            proptest::prop_assert_eq!(decode_exact::<Vec<u8>>(&a.to_bytes().unwrap()).unwrap(), a);
            proptest::prop_assert_eq!(decode_exact::<Vec<u32>>(&b.to_bytes().unwrap()).unwrap(), b);
            proptest::prop_assert_eq!(decode_exact::<Option<u64>>(&c.to_bytes().unwrap()).unwrap(), c);
        }

        /// Decoding arbitrary bytes never panics.
        #[test]
        fn decode_never_panics(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..64)) {
            let _ = decode_exact::<Vec<Vec<Option<u16>>>>(&bytes);
        }
    }
}
