//! The round trip of `common::round_trip` in every suite mls-rs's
//! RustCrypto backend implements besides suite 1, which `interop.rs`
//! covers: 2, 3 and 7 (RFC 9420 §17.1). mls-rs calls this backend
//! experimental; `awslc.rs` runs the same scenario on its stable one.

mod common;

use common::*;

/// Suite 2 (P-256, AES-128-GCM): every member agrees after every step.
#[test]
fn suite_2() {
    round_trip(rustcrypto(), SUITE_2, 21);
}

/// Suite 3 (X25519, ChaCha20-Poly1305): every member agrees after every
/// step.
#[test]
fn suite_3() {
    round_trip(rustcrypto(), SUITE_3, 23);
}

/// Suite 7 (P-384, AES-256-GCM): every member agrees after every step.
#[test]
fn suite_7() {
    round_trip(rustcrypto(), SUITE_7, 27);
}
