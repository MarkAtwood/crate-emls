//! Decoding arbitrary bytes never panics, and whatever decodes re-encodes
//! to exactly the input: the encoding is canonical. The first byte picks
//! what is decoded, modulo 4: a message (0), with every add-on registered
//! (2), a ratchet tree (1), which is also loaded and validated, or a
//! structure an add-on carries in an opaque field (3), chosen by the
//! second byte.
#![no_main]

use emls::messages::{MlsMessage, RatchetTree};
use emls_codec::{Encode, decode_exact_with};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let fixture = emls_fuzz::fixture();
    let Some((&kind, bytes)) = data.split_first() else {
        return;
    };
    match kind % 4 {
        0 | 2 => {
            let registry = if kind % 4 == 0 {
                fixture.registry
            } else {
                emls_fuzz::add_on_registry()
            };
            if let Ok(m) = decode_exact_with::<MlsMessage>(bytes, registry) {
                assert_eq!(m.to_bytes().expect("a decoded message encodes"), bytes);
            }
        }
        1 => {
            if let Ok(t) = decode_exact_with::<RatchetTree>(bytes, fixture.registry) {
                assert_eq!(t.to_bytes().expect("a decoded tree encodes"), bytes);
                let _ = emls_fuzz::check_tree(fixture.registry, &t);
            }
        }
        _ => {
            if let Some((&which, bytes)) = bytes.split_first() {
                emls_fuzz::round_trip_add_on(which, bytes);
            }
        }
    }
});
