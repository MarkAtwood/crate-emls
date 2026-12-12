//! Verifying an arbitrary did:webvh log and witness file never panics:
//! emls-didwebvh-verify's JSON, JCS, base58 and signature handling, all
//! hand-written and fed by any group member's credential.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(credential) = emls_fuzz::didwebvh_credential(data) {
        let _ = emls_didwebvh_verify::verify(&credential);
    }
});
