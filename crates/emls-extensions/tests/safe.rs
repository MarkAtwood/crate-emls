//! The Safe Application Interface's labeled operations
//! (draft-ietf-mls-extensions-11 §4.1-§4.3).

use emls_crypto::{CryptoError, CryptoProvider, SuiteOps, labeled};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_extensions::ComponentId;
use emls_extensions::safe::{
    component_operation_label, safe_decrypt_with_label, safe_encrypt_with_label, safe_sign_content,
    safe_verify_with_label,
};
use emls_test_vectors::TestRng;

/// The suite's operations.
fn ops() -> &'static dyn SuiteOps {
    RustCryptoProvider
        .suite(emls::messages::CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519)
        .expect("suite 1 is implemented")
}

/// `ComponentOperationLabel` is `opaque base_label<V>` holding
/// `"MLS Component"`, the component ID as a `uint16`, and `opaque
/// label<V>`.
#[test]
fn the_label_encodes_as_the_draft_specifies() {
    let mut want = vec![13];
    want.extend(b"MLS Component");
    want.extend([0x80, 0x01, 3]);
    want.extend(b"key");
    assert_eq!(
        component_operation_label(ComponentId(0x8001), b"key").unwrap(),
        want
    );
}

/// A ciphertext decrypts for the component, label and context it was made
/// for and for no other component or label; the HPKE info is RFC 9420's
/// `EncryptContext` with the encoded component label as its label.
#[test]
fn encryption_is_bound_to_the_component() {
    let ops = ops();
    let rng = &mut TestRng::new(1);
    let (private, public) = ops.kem_derive_key_pair(&[7; 32]).unwrap();
    let ct = safe_encrypt_with_label(
        ops,
        &public,
        ComponentId(0x8001),
        b"key",
        b"ctx",
        b"secret",
        rng,
    )
    .unwrap();
    assert_eq!(
        safe_decrypt_with_label(ops, &private, ComponentId(0x8001), b"key", b"ctx", &ct).unwrap(),
        b"secret"
    );
    let label = component_operation_label(ComponentId(0x8001), b"key").unwrap();
    assert_eq!(
        labeled::decrypt_with_label(ops, &private, &label, b"ctx", &ct).unwrap(),
        b"secret"
    );
    for (component, label) in [
        (ComponentId(0x8002), &b"key"[..]),
        (ComponentId(0x8001), &b"other"[..]),
    ] {
        assert_eq!(
            safe_decrypt_with_label(ops, &private, component, label, b"ctx", &ct).unwrap_err(),
            CryptoError::HpkeOpen
        );
    }
}

/// A signature verifies for the component and label it was made for and
/// no other, and the signed content is RFC 9420's `SignContent` with the
/// encoded component label as its label.
#[test]
fn signatures_are_bound_to_the_component() {
    let ops = ops();
    let rng = &mut TestRng::new(2);
    let (private, public) = ops.signature_key_pair(rng).unwrap();
    let content = safe_sign_content(ComponentId(0x8001), b"vote", b"yes").unwrap();
    assert_eq!(
        content,
        labeled::sign_content(
            &component_operation_label(ComponentId(0x8001), b"vote").unwrap(),
            b"yes"
        )
        .unwrap()
    );
    let signature = ops.sign(&private, &content).unwrap();
    safe_verify_with_label(
        ops,
        &public,
        ComponentId(0x8001),
        b"vote",
        b"yes",
        &signature,
    )
    .unwrap();
    for (component, label) in [
        (ComponentId(0x8002), &b"vote"[..]),
        (ComponentId(0x8001), &b"veto"[..]),
    ] {
        assert_eq!(
            safe_verify_with_label(ops, &public, component, label, b"yes", &signature).unwrap_err(),
            CryptoError::InvalidSignature
        );
    }
}
