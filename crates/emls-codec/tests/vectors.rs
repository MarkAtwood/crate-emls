//! The MLS WG `deserialization.json` vectors.

use emls_codec::Reader;
use emls_test_vectors::{Deserialization, load};

/// Every vector header decodes to its stated length, consuming exactly the
/// header, and re-encodes to the same bytes.
#[test]
fn deserialization_json() {
    let cases: Vec<Deserialization> = load("deserialization.json");
    assert!(!cases.is_empty());
    for case in cases {
        let mut r = Reader::new(&case.vlbytes_header);
        assert_eq!(r.varint().unwrap(), case.length, "{case:?}");
        r.finish().unwrap();
        let mut w = emls_codec::Writer::new();
        w.varint(case.length as usize).unwrap();
        assert_eq!(w.as_bytes(), &*case.vlbytes_header, "{case:?}");
    }
}
