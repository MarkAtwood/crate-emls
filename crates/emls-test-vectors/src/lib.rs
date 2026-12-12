//! Loaders for the MLS working group's test vectors
//! (<https://github.com/mlswg/mls-implementations/tree/main/test-vectors>)
//! and NIST's ACVP vectors for ML-KEM and ML-DSA
//! (<https://github.com/usnistgov/ACVP-Server>).
//!
//! The vectors are fetched by `scripts/fetch-test-vectors.sh` into
//! `testdata/`, or found through the `EMLS_TEST_VECTORS` environment
//! variable. This crate is test support: loaders panic with an explanation
//! when the vectors are missing, so a test never passes by skipping them.

use serde::de::DeserializeOwned;
use std::path::PathBuf;

pub mod tree_vectors;
pub mod types;
pub use tree_vectors::*;
pub use types::*;

/// Returns the directory holding the vector JSON files.
#[must_use]
pub fn dir() -> PathBuf {
    std::env::var_os("EMLS_TEST_VECTORS").map_or_else(
        || {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../testdata/mls-implementations/test-vectors")
        },
        PathBuf::from,
    )
}

/// Loads and parses the vector file `name` (for example `"tree-math.json"`).
///
/// # Panics
///
/// Panics if the file is missing or does not parse as `T`; run
/// `scripts/fetch-test-vectors.sh` to fetch the vectors.
#[must_use]
pub fn load<T: DeserializeOwned>(name: &str) -> T {
    let path = dir().join(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "cannot read test vectors at {} ({e}); run scripts/fetch-test-vectors.sh \
             or set EMLS_TEST_VECTORS",
            path.display()
        )
    });
    serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("{} does not match the expected schema: {e}", path.display()))
}

/// Returns the directory holding NIST's ACVP vector sets, one
/// subdirectory per set, fetched by `scripts/fetch-test-vectors.sh` or
/// found through the `EMLS_ACVP_VECTORS` environment variable.
#[must_use]
pub fn acvp_dir() -> PathBuf {
    std::env::var_os("EMLS_ACVP_VECTORS").map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/acvp"),
        PathBuf::from,
    )
}

/// Loads and parses the file `file` (`"prompt"` or `"expectedResults"`)
/// of the ACVP vector set `set` (for example `"ML-DSA-keyGen-FIPS204"`).
///
/// # Panics
///
/// Panics if the file is missing or does not parse as `T`; run
/// `scripts/fetch-test-vectors.sh` to fetch the vectors.
#[must_use]
pub fn load_acvp<T: DeserializeOwned>(set: &str, file: &str) -> T {
    let path = acvp_dir().join(set).join(format!("{file}.json"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "cannot read ACVP vectors at {} ({e}); run scripts/fetch-test-vectors.sh \
             or set EMLS_ACVP_VECTORS",
            path.display()
        )
    });
    serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("{} does not match the expected schema: {e}", path.display()))
}

/// Bytes written in a vector file as a hexadecimal string.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Hex(pub Vec<u8>);

impl core::fmt::Debug for Hex {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", hex::encode(&self.0))
    }
}

impl core::ops::Deref for Hex {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl<'de> serde::Deserialize<'de> for Hex {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        hex::decode(&s).map(Hex).map_err(serde::de::Error::custom)
    }
}

/// A deterministic, seeded [`emls_crypto::RandomSource`] for tests.
///
/// It is splitmix64, which is not cryptographically secure; it exists so
/// tests are reproducible.
#[derive(Debug, Clone)]
pub struct TestRng(u64);

impl TestRng {
    /// Returns a generator seeded with `seed`.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self(seed)
    }
}

impl emls_crypto::RandomSource for TestRng {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), emls_crypto::RandomError> {
        for chunk in buf.chunks_mut(8) {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            chunk.copy_from_slice(&z.to_le_bytes()[..chunk.len()]);
        }
        Ok(())
    }
}
