//! `CryptoRngSource`, the adapter from a `rand_core` generator to emls's
//! `RandomSource`.

use emls_crypto::{CipherSuite, CryptoError, CryptoProvider, RandomError, RandomSource};
use emls_crypto_rustcrypto::{CryptoRngSource, RustCryptoProvider, rand_core};

/// The error of [`Failing`].
#[derive(Debug)]
struct Exhausted;

impl core::fmt::Display for Exhausted {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("exhausted")
    }
}

impl core::error::Error for Exhausted {}

/// A generator that yields `0, 1, 2, ...`, or fails if `fail` is set.
/// It claims to be cryptographic, as a test double of one.
struct Counter {
    /// The next byte.
    next: u8,
    /// Whether every request fails.
    fail: bool,
}

impl rand_core::TryRng for Counter {
    type Error = Exhausted;
    fn try_next_u32(&mut self) -> Result<u32, Exhausted> {
        let mut b = [0; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Exhausted> {
        let mut b = [0; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Exhausted> {
        if self.fail {
            return Err(Exhausted);
        }
        for b in dst {
            *b = self.next;
            self.next = self.next.wrapping_add(1);
        }
        Ok(())
    }
}

impl rand_core::TryCryptoRng for Counter {}

/// The adapter fills the whole buffer from the generator, in its order.
#[test]
fn fills_from_the_generator() {
    let mut source = CryptoRngSource(Counter {
        next: 0,
        fail: false,
    });
    let mut buf = [0xff; 5];
    assert_eq!(source.fill(&mut buf), Ok(()));
    assert_eq!(buf, [0, 1, 2, 3, 4]);
}

/// A generator's failure is reported as a `RandomError`.
#[test]
fn a_failing_generator_is_an_error() {
    let mut source = CryptoRngSource(Counter {
        next: 0,
        fail: true,
    });
    assert_eq!(source.fill(&mut [0; 4]), Err(RandomError));
}

/// A source that reports success but always fills with `byte`, as a
/// stuck hardware generator might.
struct Stuck(u8);

impl RandomSource for Stuck {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), RandomError> {
        buf.fill(self.0);
        Ok(())
    }
}

/// ECDSA key generation from a source stuck on bytes that never make a
/// valid scalar (zero, or above the group order) returns a randomness
/// error rather than drawing forever.
#[test]
fn a_stuck_source_fails_ecdsa_key_generation() {
    let provider = RustCryptoProvider;
    for suite in [
        CipherSuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256,
        CipherSuite::MLS_256_DHKEMP384_AES256GCM_SHA384_P384,
        CipherSuite::MLS_256_DHKEMP521_AES256GCM_SHA512_P521,
    ] {
        let ops = provider.suite(suite).expect("supported");
        for byte in [0x00, 0xff] {
            assert_eq!(
                ops.signature_key_pair(&mut Stuck(byte)).map(drop),
                Err(CryptoError::Randomness),
                "suite {suite:?}, byte {byte:#04x}"
            );
        }
    }
}
