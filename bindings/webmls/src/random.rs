//! Randomness from the host's `crypto.getRandomValues`.
//!
//! emls never reaches for an OS generator on wasm32 (the main workspace's
//! `scripts/check.sh` fails the build if anything pulls in getrandom
//! there), so the polyfill supplies its own [`RandomSource`]: the Web
//! Crypto generator, which browsers, Workers and Node (from version 19,
//! as `globalThis.crypto`) all provide.

use emls_crypto::{RandomError, RandomSource};
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
extern "C" {
    /// `crypto.getRandomValues(array)`: fills `array` from the host's
    /// cryptographically secure generator, or throws (a
    /// `QuotaExceededError` for more than 65 536 bytes).
    #[wasm_bindgen(js_namespace = crypto, js_name = getRandomValues, catch)]
    fn get_random_values(array: &mut [u8]) -> Result<JsValue, JsValue>;
}

/// The most bytes one `getRandomValues` call may fill (Web Crypto API,
/// `getRandomValues`, step 2).
const MAX_CHUNK: usize = 65_536;

/// Randomness from `crypto.getRandomValues`. Only usable on wasm32 in a
/// host with the Web Crypto API; elsewhere every call panics, as every
/// wasm-bindgen import does.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct WebRandom;

impl RandomSource for WebRandom {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), RandomError> {
        for chunk in buf.chunks_mut(MAX_CHUNK) {
            get_random_values(chunk).map_err(|_| RandomError)?;
        }
        Ok(())
    }
}

#[cfg(all(test, target_arch = "wasm32"))]
mod tests {
    use super::*;

    /// A fill larger than one `getRandomValues` call allows is split into
    /// calls the host accepts, and every chunk is filled.
    #[wasm_bindgen_test::wasm_bindgen_test]
    fn fills_more_than_one_chunk() {
        let mut buf = vec![0u8; MAX_CHUNK + 32];
        WebRandom.fill(&mut buf).expect("the host refused a chunk");
        // Each chunk's tail: all zero after a fill with chance 2^-256.
        assert!(buf[MAX_CHUNK - 32..MAX_CHUNK].iter().any(|&b| b != 0));
        assert!(buf[MAX_CHUNK..].iter().any(|&b| b != 0));
    }
}
