//! The MLS variable-length integer of RFC 9420 §2.1.2.

/// The largest value a variable-length integer can hold (2^30 - 1).
pub const MAX_VARINT: u32 = (1 << 30) - 1;

/// Returns the number of bytes the minimal encoding of `value` occupies, or
/// `None` if `value` exceeds [`MAX_VARINT`].
#[must_use]
pub const fn varint_len(value: u32) -> Option<usize> {
    if value < 1 << 6 {
        Some(1)
    } else if value < 1 << 14 {
        Some(2)
    } else if value <= MAX_VARINT {
        Some(4)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DecodeErrorKind, Reader, Writer};
    use alloc::vec::Vec;

    fn enc(v: u32) -> Vec<u8> {
        let mut w = Writer::new();
        w.varint(v as usize).unwrap();
        w.into_bytes()
    }

    fn dec(b: &[u8]) -> Result<u32, DecodeErrorKind> {
        let mut r = Reader::new(b);
        let v = r.varint().map_err(|e| e.kind)?;
        r.finish().map_err(|e| e.kind)?;
        Ok(v)
    }

    /// The three worked examples of RFC 9420 §2.1.2 decode to the stated values.
    #[test]
    fn rfc_examples() {
        assert_eq!(dec(&[0x9d, 0x7f, 0x3e, 0x7d]), Ok(494_878_333));
        assert_eq!(dec(&[0x7b, 0xbd]), Ok(15_293));
        assert_eq!(dec(&[0x25]), Ok(37));
    }

    /// Each encoding-size boundary encodes in the minimal number of bytes.
    #[test]
    fn boundaries_encode_minimally() {
        for (v, len) in [
            (0, 1),
            (63, 1),
            (64, 2),
            (16_383, 2),
            (16_384, 4),
            (MAX_VARINT, 4),
        ] {
            let e = enc(v);
            assert_eq!(e.len(), len, "value {v}");
            assert_eq!(dec(&e), Ok(v));
        }
    }

    /// A value written with more bytes than needed is malformed.
    #[test]
    fn non_minimal_is_rejected() {
        assert_eq!(dec(&[0x40, 0x25]), Err(DecodeErrorKind::NonMinimalVarint));
        assert_eq!(
            dec(&[0x80, 0x00, 0x3f, 0xff]),
            Err(DecodeErrorKind::NonMinimalVarint)
        );
    }

    /// The reserved `0b11` prefix is rejected.
    #[test]
    fn reserved_prefix_is_rejected() {
        assert_eq!(dec(&[0xc0]), Err(DecodeErrorKind::InvalidVarintPrefix));
    }

    /// Lengths above 2^30 - 1 cannot be encoded.
    #[test]
    fn too_large_does_not_encode() {
        assert_eq!(varint_len(MAX_VARINT + 1), None);
        let mut w = Writer::new();
        assert!(w.varint(MAX_VARINT as usize + 1).is_err());
    }

    proptest::proptest! {
        /// Every encodable value round-trips through its minimal encoding.
        #[test]
        fn round_trip(v in 0..=MAX_VARINT) {
            proptest::prop_assert_eq!(dec(&enc(v)), Ok(v));
        }
    }
}
