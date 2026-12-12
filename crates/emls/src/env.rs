//! The interfaces and values a caller supplies to every operation.

use crate::{
    error::{Error, Result},
    messages::CipherSuite,
    registry::Registry,
};
use emls_crypto::{CryptoProvider, SuiteOps};

/// Seconds since the Unix epoch, as the caller's clock reports them.
pub type Timestamp = u64;

/// What an operation needs from outside the protocol core: cryptography,
/// the registry of add-on handlers, and the current time. Randomness is
/// passed separately because it is mutable.
#[derive(Clone, Copy)]
pub struct Env<'a> {
    /// The caller's crypto provider.
    pub crypto: &'a dyn CryptoProvider,
    /// Handlers for add-on wire formats, proposals and credentials.
    pub registry: &'a Registry,
    /// The current time.
    pub now: Timestamp,
}

impl core::fmt::Debug for Env<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Env")
            .field("now", &self.now)
            .finish_non_exhaustive()
    }
}

impl<'a> Env<'a> {
    /// Returns the operations of `suite`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedCipherSuite`] if the provider does not
    /// implement it.
    pub fn suite(&self, suite: CipherSuite) -> Result<&'a dyn SuiteOps> {
        self.crypto
            .suite(suite)
            .ok_or(Error::UnsupportedCipherSuite(suite))
    }
}
