//! Serverless zero-trust services for MLS groups
//! (draft-atwood-mls-zero-trust-services-00): services the members of a
//! group run themselves, with no server, such that no single party can
//! choose or predict the result and every member can check it.
//!
//! The draft adds three application components of
//! draft-ietf-mls-extensions, which this crate implements as
//! [`emls_extensions::Component`]s:
//!
//! - [`commit_reveal`], component `0xF0B1`: every participant's input is
//!   fixed before any is seen, and the run yields random output that no
//!   participant controls.
//! - [`pk_run`], component `0xF0B2`: rounds of signed contributions that
//!   every member checks, for services built on public key cryptography,
//!   each defined by a [`pk_run::Profile`]. The profiles of the companion
//!   drafts are [`sum`] (profile 1), [`ballot`] (profiles 2 and 4) and
//!   [`deal`] (profile 3).
//! - [`standing`], component `0xF0B3`: a value a member keeps, secret to
//!   its owner and auditable by everyone, raised in public by any member
//!   and in secret by its owner with a proof that the amount is one the
//!   group agreed to allow.
//!
//! Register a component by passing it to [`emls_extensions::register`]
//! with the application's other components, list its ID in the group's
//! `app_components`, and have each member list it in its leaf, with
//! [`emls_extensions::leaf_support`].
//!
//! # Learning results
//!
//! A run's result is in the commit that completes it, and computing it
//! needs the group as it was before that commit. Before
//! [`Group::process`](emls::group::Group::process) (or
//! [`merge`](emls::group::Group::merge)) consumes the old state, keep a
//! copy of its context and ratchet tree. Once the commit is processed,
//! build [`Before::new`](emls_extensions::Before::new) from the copy, and
//! pass it with the proposals that
//! [`Received::Commit`](emls::group::Received::Commit) lists, and the same
//! `now`, to [`commit_reveal::outcomes`] or [`pk_run::outcomes`]. For a
//! [`pk_run::Outcome::Completed`] run, the profile's function reads the
//! result from the run's rounds: [`sum::result`], [`ballot::tally`],
//! [`ballot::objected`] or [`deal::cards`].
//!
//! # Checks and time
//!
//! A component checks a commit's updates twice. Its
//! [`update_in`](emls_extensions::Component::update_in) applies them to
//! the state with the rules that need only the group before the commit;
//! its [`validate_epoch`](emls_extensions::Component::validate_epoch)
//! applies them again with the signature, hash and clock checks, which
//! need the group's suite operations and time, and refuses the commit
//! unless both give the same state.
//!
//! A run binds the epoch it opened in into every signature and
//! commitment, so that none carries over to a later run that reuses its
//! ID.
//!
//! The clock is the caller's [`Env::now`](emls::Env::now): an abort
//! without a time proof is accepted only once `now` is past the run's
//! deadline. Members whose clocks differ by more than the sender's margin
//! ([`ABORT_MARGIN`]) can disagree about an abort, and the group then
//! forks; the draft's Security Considerations say so.
#![no_std]

extern crate alloc;

pub mod ballot;
pub mod commit_reveal;
pub mod deal;
pub mod pk_run;
pub mod ristretto;
pub mod run;
pub mod standing;
pub mod sum;

/// Why a participant's helper could not build its contribution or read
/// a result. The group's own checks refuse with
/// [`Refusal`](emls::error::Refusal) instead.
#[derive(Debug, Clone, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The random source failed.
    #[error("the random source failed")]
    Randomness,
    /// The position given is not a participant of the run.
    #[error("the position is not a participant of the run")]
    NotParticipant,
    /// An argument is outside what the operation accepts.
    #[error("an invalid argument: {0}")]
    InvalidInput(&'static str),
    /// The run is not in a state the operation needs, or holds a value
    /// the group would have refused.
    #[error("the run does not allow this")]
    Run(#[source] emls::error::Refusal),
    /// The participant at this leaf sent a share that does not open: the
    /// caller complains against it instead of going on.
    #[error("leaf {leaf_index} sent a share that does not open")]
    Blame {
        /// The sender's leaf.
        leaf_index: u32,
    },
    /// A cryptographic operation failed.
    #[error("a cryptographic operation failed")]
    Crypto(#[source] emls_crypto::CryptoError),
}

impl From<emls::error::Refusal> for Error {
    fn from(refusal: emls::error::Refusal) -> Self {
        Self::Run(refusal)
    }
}

impl From<emls_crypto::CryptoError> for Error {
    fn from(error: emls_crypto::CryptoError) -> Self {
        Self::Crypto(error)
    }
}

/// How long past a run's deadline, in seconds, a member waits by its own
/// clock before it sends an abort without a time proof: the draft's
/// recommended margin, so that members whose clocks differ by less accept
/// it.
pub const ABORT_MARGIN: u64 = 60;

/// `SafeEncryptWithLabel` for the public key run component, whose
/// profiles encrypt with it.
fn safe_encrypt(
    ops: &dyn emls_crypto::SuiteOps,
    public_key: &[u8],
    label: &[u8],
    context: &[u8],
    plaintext: &[u8],
    rng: &mut dyn emls_crypto::RandomSource,
) -> Result<emls_crypto::HpkeCiphertext, emls_crypto::CryptoError> {
    emls_extensions::safe::safe_encrypt_with_label(
        ops,
        public_key,
        pk_run::PUBLIC_KEY_RUN,
        label,
        context,
        plaintext,
        rng,
    )
}

/// `SafeDecryptWithLabel` for the public key run component.
fn safe_decrypt(
    ops: &dyn emls_crypto::SuiteOps,
    private_key: &emls_crypto::HpkePrivateKey,
    label: &[u8],
    context: &[u8],
    ciphertext: &emls_crypto::HpkeCiphertext,
) -> Result<alloc::vec::Vec<u8>, emls_crypto::CryptoError> {
    emls_extensions::safe::safe_decrypt_with_label(
        ops,
        private_key,
        pk_run::PUBLIC_KEY_RUN,
        label,
        context,
        ciphertext,
    )
}
