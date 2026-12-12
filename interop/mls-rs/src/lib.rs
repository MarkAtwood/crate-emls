//! Interoperability tests live in `tests/`. mls-rs and its crypto
//! providers are dependencies of this empty library only so that cargo
//! features can switch theirs.

use mls_rs as _;
#[cfg(feature = "awslc")]
use mls_rs_crypto_awslc as _;
use mls_rs_crypto_rustcrypto as _;
