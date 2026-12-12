//! `#[derive(Encode, Decode)]` encodes a struct as its fields in
//! declaration order, for named, tuple, unit and generic structs, and
//! decodes what it encodes.

use emls_codec::{Decode, Encode, decode_exact};

/// A struct with named fields.
#[derive(Debug, PartialEq, Encode, Decode)]
struct Named {
    /// Encoded first.
    a: u16,
    /// Encoded second, as `opaque<V>`.
    b: Vec<u8>,
}

/// A tuple struct.
#[derive(Debug, PartialEq, Encode, Decode)]
struct Tuple(u8, u32);

/// A unit struct, which encodes as nothing.
#[derive(Debug, PartialEq, Encode, Decode)]
struct Unit;

/// A generic struct, whose parameter must be `Encode` and `Decode`.
#[derive(Debug, PartialEq, Encode, Decode)]
struct Wrapper<T> {
    /// A length-prefixed list of `T`.
    items: Vec<T>,
    /// A trailing tag.
    tag: u8,
}

/// Each struct's encoding is its fields', in declaration order, and
/// decoding that encoding gives the struct back.
#[test]
fn a_derived_struct_encodes_its_fields_in_order() {
    let named = Named {
        a: 0x0102,
        b: vec![9],
    };
    assert_eq!(named.to_bytes().unwrap(), [1, 2, 1, 9]);
    assert_eq!(decode_exact::<Named>(&[1, 2, 1, 9]).unwrap(), named);

    let tuple = Tuple(7, 0x0a0b_0c0d);
    assert_eq!(tuple.to_bytes().unwrap(), [7, 0x0a, 0x0b, 0x0c, 0x0d]);
    assert_eq!(
        decode_exact::<Tuple>(&[7, 0x0a, 0x0b, 0x0c, 0x0d]).unwrap(),
        tuple
    );

    assert_eq!(Unit.to_bytes().unwrap(), [0u8; 0]);
    assert_eq!(decode_exact::<Unit>(&[]).unwrap(), Unit);

    let wrapper = Wrapper {
        items: vec![Tuple(1, 2)],
        tag: 3,
    };
    let bytes = wrapper.to_bytes().unwrap();
    assert_eq!(bytes, [5, 1, 0, 0, 0, 2, 3]);
    assert_eq!(decode_exact::<Wrapper<Tuple>>(&bytes).unwrap(), wrapper);
}

/// Decoding stops at the first field that is cut short.
#[test]
fn a_truncated_encoding_does_not_decode() {
    assert!(decode_exact::<Named>(&[1, 2, 2, 9]).is_err());
    assert!(decode_exact::<Tuple>(&[7, 0x0a]).is_err());
}
