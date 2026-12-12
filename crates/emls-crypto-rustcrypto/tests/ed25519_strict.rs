//! Ed25519 verification refuses small-order public keys and the
//! signatures they make trivially (RFC 8032 permits them; MLS gains
//! nothing from accepting them).

use emls_crypto::{CipherSuite, CryptoError, CryptoProvider};
use emls_crypto_rustcrypto::RustCryptoProvider;

/// The encoding of the Ed25519 identity point, a small-order key.
const IDENTITY: [u8; 32] = {
    let mut p = [0u8; 32];
    p[0] = 1;
    p
};

/// A signature with R the identity point and s zero satisfies the
/// verification equation for the identity key over every message, so
/// both the encoded-key and the prepared-key paths refuse it.
#[test]
fn small_order_ed25519_key_is_refused() {
    let provider = RustCryptoProvider;
    let ops = provider
        .suite(CipherSuite(1))
        .expect("suite 1 is supported");
    let mut signature = [0u8; 64];
    signature[..32].copy_from_slice(&IDENTITY);
    for message in [&b"any message"[..], b"another"] {
        assert_eq!(
            ops.verify(&IDENTITY, message, &signature),
            Err(CryptoError::InvalidSignature)
        );
        if let Ok(prepared) = ops.prepare_verifying_key(&IDENTITY) {
            assert_eq!(
                ops.verify_prepared(&prepared, message, &signature),
                Err(CryptoError::InvalidSignature)
            );
        }
    }
}
