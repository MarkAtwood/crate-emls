//! The dependency crates emls and the crypto crates re-export.

/// `emls::emls_codec` and `emls::emls_crypto` are the crates emls's API is
/// built on: a value of their types passes where emls expects one, so a
/// caller needs no direct dependency on them.
#[test]
fn reexported_crates_are_the_ones_emls_uses() {
    let suite: emls::emls_crypto::CipherSuite =
        emls_crypto::CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;
    let error: emls::Error = emls::emls_crypto::CryptoError::InvalidKey.into();
    assert_eq!(
        error,
        emls::Error::Crypto(emls_crypto::CryptoError::InvalidKey)
    );
    let decode: emls::emls_codec::DecodeError =
        emls_codec::decode_exact::<u8>(&[]).expect_err("an empty input has no u8");
    assert_eq!(emls::Error::from(decode), emls::Error::Decode(decode));
    assert_eq!(suite.0, 1);
}

/// `emls_crypto::emls_codec` is the codec of emls-crypto's types, and
/// `emls_crypto_rustcrypto::emls_crypto` the crate whose traits the
/// backend implements: the same crates emls uses, so a caller of either
/// without emls needs no direct dependency to match their versions.
#[test]
fn the_crypto_crates_reexport_the_crates_their_apis_use() {
    let provider: &dyn emls_crypto_rustcrypto::emls_crypto::CryptoProvider =
        &emls_crypto_rustcrypto::RustCryptoProvider;
    let suite = emls::emls_crypto::CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;
    assert!(provider.suite(suite).is_some());
    let decode: emls_crypto::emls_codec::DecodeError =
        emls::emls_codec::decode_exact::<u8>(&[]).expect_err("an empty input has no u8");
    assert_eq!(emls::Error::from(decode), emls::Error::Decode(decode));
}
