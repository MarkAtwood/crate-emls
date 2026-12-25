//! Which Ed25519 verification equation mls-rs's RustCrypto provider uses.
//!
//! RFC 8032 §5.1.7 permits the cofactored equation `[8][S]B = [8]R +
//! [8][k]A` or the cofactorless one `[S]B = R + [k]A`. They differ only
//! when the difference is a point of small order other than the
//! identity, which no honest signer produces: the key below is an
//! honest key plus a point of order 8, with `S` computed for it, so the
//! difference is `-[k]T`. RFC 9420 names no rule, so a group whose
//! members disagree splits, which is the MLS list thread "Signature
//! verification can split an MLS group" (Ronald Peters, 2026-11-24).
//!
//! emls refuses this signature (`ed25519-dalek`'s `verify_strict`) and
//! Bouncy Castle accepts it (`interop/bcmls`). This records where
//! mls-rs falls, so that the question of which behaviour is the common
//! one is answered by measurement.
//!
//! The bytes are the `SignContent` of a `LeafNodeTBS`, verified at the
//! signature layer so that every implementation in the survey judges
//! the same input.

use mls_rs::crypto::SignaturePublicKey;
use mls_rs::{CipherSuite, CipherSuiteProvider as _, CryptoProvider as _};
use mls_rs_crypto_rustcrypto::RustCryptoProvider;

/// The signed bytes: `SignContent` for label `LeafNodeTBS`.
const SIGN_CONTENT: &str = "134d4c5320312e30204c6561664e6f64655442533761206c656166206e6f64652074686174206576657279206d656d6265722068617320746f206a75646765207468652073616d6520776179";
/// An honest key plus a point of order 8.
const PUBLIC_KEY: &str = "5e3c61e750df5f4b2c2d91c167ef3f6c5636c71b5cdc5e117920f6b9c33d9780";
/// A signature the cofactored equation accepts and the cofactorless one refuses.
const SIGNATURE: &str = "3d4144cb3bf171aff24675965046e551e7e9a75158b190f999ef0ec30ad5db698be087e9b8ec07746b750375184ed095ee4ea88a9fcd12763200ccab7d956504";

/// An ordinary key and signature over the same bytes, as a control.
const HONEST_KEY: &str = "4471ea141f5bf5fbff2979eef4542b3ef8256f036256e2528497de6e19bc319f";
/// The control's signature, which every implementation accepts.
const HONEST_SIG: &str = "aa3410a20115b22168bcd55263c36b57a5bceb9a8caf62562f8ff870cbea635331d7288a11bab6f7364a087805c28bcbd556a3528b74cded16b1d4e09725c204";

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// mls-rs refuses it, as emls does: both verify cofactorless.
#[test]
fn mls_rs_refuses_the_torsion_signature() {
    let suite = RustCryptoProvider::default()
        .cipher_suite_provider(CipherSuite::CURVE25519_AES128)
        .expect("suite 1");
    // A control first: an ordinary signature over the same bytes, which
    // every implementation accepts. Without it a refusal below could
    // mean mis-built input rather than a judgement.
    suite
        .verify(
            &SignaturePublicKey::new(unhex(HONEST_KEY)),
            &unhex(HONEST_SIG),
            &unhex(SIGN_CONTENT),
        )
        .expect("the control signature verifies, or the input is malformed");
    let accepted = suite
        .verify(
            &SignaturePublicKey::new(unhex(PUBLIC_KEY)),
            &unhex(SIGNATURE),
            &unhex(SIGN_CONTENT),
        )
        .is_ok();
    println!("mls-rs accepts the torsion signature: {accepted}");
    assert!(
        !accepted,
        "mls-rs accepted it, so it verifies cofactored and lands opposite emls"
    );
}
