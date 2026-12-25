//! The Read-based tls_codec boundary: strict, bounded and exact.

#![cfg(feature = "tls-codec")]

use core::panic::AssertUnwindSafe;
use std::panic::catch_unwind;

use emls_codec::read::{decode_from_read, decode_from_read_with};
use emls_codec::tls_codec::TlsValue;
use emls_codec::{Decode, DecodeError, Encode, EncodeError, Reader, Writer};
use tls_codec::{Deserialize as _, Serialize as _};

/// A structure with fields after the value the boundary decodes.
#[derive(Debug, PartialEq, Encode, Decode)]
struct Pair {
    a: u16,
    b: Vec<u8>,
}

/// The boundary value in a larger tls_codec structure, as MIMI embeds MLS
/// values without a length prefix.
#[derive(
    Debug, PartialEq, tls_codec::TlsSize, tls_codec::TlsSerialize, tls_codec::TlsDeserialize,
)]
struct Envelope {
    before: u16,
    value: TlsValue<Pair, 64>,
    after: u16,
}

/// A decoder that accepts a byte but always re-encodes it as zero, to prove
/// that the boundary checks the encoding and not just the decoder's verdict.
#[derive(Debug, PartialEq)]
struct Normalizes;

impl Encode for Normalizes {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.u8(0);
        Ok(())
    }
}

impl Decode for Normalizes {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let _ = r.u8()?;
        Ok(Self)
    }
}

fn pair() -> Pair {
    Pair {
        a: 0x1234,
        b: vec![9, 8, 7],
    }
}

/// A decoded value re-encodes to exactly its input, and the boundary leaves
/// the fields that follow it in the reader.
#[test]
fn a_value_decodes_from_a_larger_read_stream() {
    let encoding = pair().to_bytes().unwrap();
    let mut stream = encoding.clone();
    stream.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    let mut reader = &stream[..];

    let decoded = TlsValue::<Pair, 64>::tls_deserialize(&mut reader).unwrap();
    assert_eq!(decoded.value(), &pair());
    assert_eq!(decoded.bytes(), encoding);
    assert_eq!(reader, &[0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(decoded.tls_serialize_detached().unwrap(), encoding);
}

/// The tls_codec derive sees the boundary as an ordinary field, so the
/// following fields decode too.
#[test]
fn a_tls_codec_struct_decodes_through_the_boundary() {
    let envelope = Envelope {
        before: 1,
        value: TlsValue::new(pair()).unwrap(),
        after: 2,
    };
    let bytes = envelope.tls_serialize_detached().unwrap();
    let decoded = Envelope::tls_deserialize_exact(&bytes).unwrap();
    assert_eq!(decoded, envelope);
    assert_eq!(decoded.value.bytes(), pair().to_bytes().unwrap());
}

/// Every truncation of a valid encoding is an error, not a panic.
#[test]
fn truncated_input_is_an_error_not_a_panic() {
    let encoding = pair().to_bytes().unwrap();
    for end in 0..encoding.len() {
        let mut input = &encoding[..end];
        let result = catch_unwind(AssertUnwindSafe(|| {
            TlsValue::<Pair, 64>::tls_deserialize(&mut input)
        }));
        assert!(
            matches!(result, Ok(Err(_))),
            "prefix of {end} bytes: {result:?}"
        );
    }
}

/// Bytes after a complete value are rejected by the exact entry point.
#[test]
fn trailing_bytes_are_rejected() {
    let mut bytes = pair().to_bytes().unwrap();
    bytes.extend_from_slice(&[0xaa, 0xbb]);
    assert_eq!(
        TlsValue::<Pair, 64>::tls_deserialize_exact(&bytes).unwrap_err(),
        tls_codec::Error::TrailingData
    );
}

/// RFC 9420 section 2.1.2 requires minimal length encodings.
#[test]
fn non_minimal_lengths_are_rejected() {
    // Pair.a = 0x0001, then b<V> whose length 0 is encoded in two bytes.
    let non_minimal = [0x00, 0x01, 0x40, 0x00];
    assert!(
        TlsValue::<Pair, 64>::tls_deserialize(&mut &non_minimal[..]).is_err(),
        "a non-minimal varint must fail"
    );
}

/// A decoder that accepts a non-canonical encoding must not launder it.
#[test]
fn non_canonical_values_are_rejected_by_re_encoding() {
    let mut input = &[0x01][..];
    let err = TlsValue::<Normalizes, 4>::tls_deserialize(&mut input).unwrap_err();
    assert!(
        matches!(&err, tls_codec::Error::DecodingError(m) if m.contains("re-encodes")),
        "{err:?}"
    );
}

/// The const bound is enforced before the declared bytes are read.
#[test]
fn a_value_over_the_bound_is_refused() {
    let encoding = pair().to_bytes().unwrap();
    let err = TlsValue::<Pair, 4>::tls_deserialize(&mut &encoding[..]).unwrap_err();
    assert_eq!(err, tls_codec::Error::InvalidVectorLength);
}

/// The run-time-bounded API is the same boundary without a const.
#[test]
fn the_read_api_accepts_a_runtime_bound() {
    let encoding = pair().to_bytes().unwrap();
    let mut stream = encoding.clone();
    stream.push(0xff);
    let mut reader = &stream[..];
    let decoded = decode_from_read::<Pair, _>(&mut reader, encoding.len()).unwrap();
    assert_eq!(decoded.value(), &pair());
    assert_eq!(decoded.bytes(), encoding);
    assert_eq!(reader, &[0xff]);

    let mut reader = &stream[..];
    assert!(matches!(
        decode_from_read::<Pair, _>(&mut reader, encoding.len() - 1),
        Err(emls_codec::read::ReadDecodeError::LimitExceeded { .. })
    ));
}

/// A truncated variable-length byte vector, the shape that trips
/// tls_codec 0.5.0's `DeserializeBytes` debug assertion, is refused.
#[test]
fn truncated_vlbytes_shaped_input_is_refused() {
    #[derive(Debug, PartialEq, Encode, Decode)]
    struct Blob(Vec<u8>);

    let truncated = [0x05, 0xaa, 0xbb]; // length 5, only 2 bytes follow
    let result = catch_unwind(AssertUnwindSafe(|| {
        TlsValue::<Blob, 16>::tls_deserialize(&mut &truncated[..])
    }));
    assert!(matches!(result, Ok(Err(_))), "{result:?}");
}

/// A huge declared length from a short input must not allocate the claim
/// before the truncation is known.
#[test]
fn a_huge_declared_length_from_a_short_input_is_refused() {
    #[derive(Debug, PartialEq, Encode, Decode)]
    struct Blob(Vec<u8>);

    // opaque<V>: length 2^30 - 1 in four bytes, then only 2 bytes.
    let truncated = [0xbf, 0xff, 0xff, 0xff, 0xaa, 0xbb];
    let result = catch_unwind(AssertUnwindSafe(|| {
        TlsValue::<Blob, { 2 * 1024 * 1024 * 1024 }>::tls_deserialize(&mut &truncated[..])
    }));
    assert!(matches!(result, Ok(Err(_))), "{result:?}");
}

/// The decode context reaches decoders through the boundary.
#[test]
fn the_decode_context_is_available() {
    struct Context(usize);

    #[derive(Debug, PartialEq)]
    struct ContextValue {
        tag: u8,
        body: Vec<u8>,
    }

    impl Encode for ContextValue {
        fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
            w.u8(self.tag);
            w.bytes(&self.body);
            Ok(())
        }
    }

    impl Decode for ContextValue {
        fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
            let tag = r.u8()?;
            let len = r.context::<Context>().map_or(0, |c| c.0);
            Ok(Self {
                tag,
                body: r.bytes(len)?.to_vec(),
            })
        }
    }

    let mut stream = &[0x07, 0xaa, 0xbb, 0xcc][..];
    let decoded = decode_from_read_with::<ContextValue, _>(&mut stream, 8, &Context(2)).unwrap();
    assert_eq!(
        decoded.value(),
        &ContextValue {
            tag: 7,
            body: vec![0xaa, 0xbb]
        }
    );
    assert_eq!(decoded.bytes(), [0x07, 0xaa, 0xbb]);
    assert_eq!(stream, [0xcc]);
}

/// A decoder that asks where the input ends gets the rest of the stream,
/// not the end of the prefix read so far.
#[test]
fn a_decoder_that_needs_eof_gets_the_whole_stream() {
    #[derive(Debug, PartialEq)]
    struct Rest(Vec<u8>);

    impl Encode for Rest {
        fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
            w.bytes(&self.0);
            Ok(())
        }
    }

    impl Decode for Rest {
        fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
            let rest = r.rest().to_vec();
            r.bytes(rest.len())?;
            Ok(Self(rest))
        }
    }

    let mut stream = &[1, 2, 3, 4][..];
    let decoded = TlsValue::<Rest, 8>::tls_deserialize(&mut stream).unwrap();
    assert_eq!(decoded.value(), &Rest(vec![1, 2, 3, 4]));
    assert!(stream.is_empty());
}
