//! A polyfill of Firefox's experimental WebMLS API (`window.MLS`, Firefox's
//! `dom/webidl/MLS.webidl`) on emls, compiled to wasm32.
//!
//! This crate is the wasm module. Its one class, [`Polyfill`], holds the
//! origin's MLS state and implements each WebIDL operation on bytes; the
//! JavaScript wrapper in `js/` turns it into `MLS` and `MLSGroupView`
//! with Firefox's argument handling, dictionaries and promises, and
//! persists the state. `README.md` describes the mapping and where it
//! differs from Firefox.
//!
//! What it shares with Firefox, read from Firefox's `dom/mls` and its
//! `mls-platform-api` crate (on mls-rs):
//!
//! - cipher suite `MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519` (0x0001)
//!   and basic credentials, with the credential returned to the page as
//!   an encoded `Credential`;
//! - the client identifier is the suite's hash of the signature public
//!   key, and members are found by it;
//! - group IDs are random, as long as the suite's hash;
//! - epochs are returned as eight bytes, little-endian;
//! - commits and proposals are PublicMessages, application messages
//!   PrivateMessages, and a Welcome carries the ratchet tree;
//! - a commit stays pending until the committer receives it back from
//!   the delivery service, or applies it with `applyPendingCommit`.
//!
//! Persistence: each operation reads the group from an in-memory mirror
//! of the origin's records (`src/store.rs`) and writes emls's [`Changes`] to
//! it; the wrapper takes the writes ([`Polyfill::take_writes`]) and stores
//! them (in IndexedDB) before it resolves the operation's promise, so a
//! message is never handed to the page before the state it used is
//! stored. A failed operation leaves the mirror as it was.
//!
//! Randomness comes from `crypto.getRandomValues` (`src/random.rs`) and time
//! from `Date.now()`; the emls core reaches for neither.
//!
//! [`Changes`]: emls::state::Changes

mod polyfill;
mod random;
mod store;

pub use polyfill::{
    CommitOutput, Details, Exported, Member, Polyfill, Received, ReceivedKind, Write,
};

use wasm_bindgen::{JsError, JsValue};

/// Why a polyfill operation failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// An argument is malformed or names the wrong kind of object.
    #[error("invalid argument: {0}")]
    InvalidArgument(&'static str),
    /// No identity is stored for the client identifier.
    #[error("no identity is stored for this client")]
    UnknownClient,
    /// The client holds no state for the group.
    #[error("the client holds no state for this group")]
    UnknownGroup,
    /// The client already holds a group with the Welcome's group ID.
    #[error("the client already holds a group with this ID")]
    GroupExists,
    /// No member of the group has the client identifier.
    #[error("no member of the group has this client identifier")]
    UnknownMember,
    /// The client holds none of the KeyPackages the Welcome is for.
    #[error("the Welcome is for none of this client's KeyPackages")]
    NoKeyPackage,
    /// The client has no pending commit in the group.
    #[error("there is no pending commit")]
    NoPendingCommit,
    /// emls refused or failed the operation.
    #[error("the MLS operation failed")]
    Protocol(#[from] emls::Error),
    /// A message or a stored record did not decode.
    #[error("decoding failed")]
    Decode(#[from] emls_codec::DecodeError),
    /// A value did not encode.
    #[error("encoding failed")]
    Encode(#[from] emls_codec::EncodeError),
    /// A cryptographic operation failed.
    #[error("a cryptographic operation failed")]
    Crypto(#[from] emls_crypto::CryptoError),
}

/// The error as a JavaScript `Error`, with its sources in the message,
/// for the wrapper to reject the operation's promise with.
impl From<Error> for JsValue {
    fn from(error: Error) -> Self {
        let mut message = error.to_string();
        let mut source = core::error::Error::source(&error);
        while let Some(cause) = source {
            message.push_str(": ");
            message.push_str(&cause.to_string());
            source = cause.source();
        }
        JsError::new(&message).into()
    }
}
