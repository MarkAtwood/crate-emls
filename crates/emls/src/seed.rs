//! Key material a caller chooses in place of the randomness source.
//!
//! By default every private key and path secret the core makes is drawn
//! from the caller's [`RandomSource`](emls_crypto::RandomSource). Some
//! callers must instead reproduce secrets another client made: several
//! clients that act in a group as one (draft-ietf-mls-virtual-clients,
//! where each *emulator* derives the virtual client's keys from a group the
//! emulators share), or a test that needs the same keys on every run. The
//! operations that make keys take the material from these types instead:
//!
//! - [`create_key_package_with_seeds`](crate::key_package::create_key_package_with_seeds):
//!   a KeyPackage's init and encryption keys ([`KeyPackageSeeds`]);
//! - [`CommitOptions::first_path_secret`](crate::group::CommitOptions::first_path_secret)
//!   and [`LeafChange::encryption_key_seed`](crate::group::LeafChange::encryption_key_seed):
//!   a commit's path, and its new leaf's key;
//! - [`Group::frame_update`](crate::group::Group::frame_update) with
//!   [`LeafChange::encryption_key_seed`](crate::group::LeafChange::encryption_key_seed):
//!   an Update's new leaf key;
//! - [`ExternalJoinParams`](crate::group::ExternalJoinParams): an external
//!   commit's leaf key, path and external init;
//! - [`Group::follow_own_commit`](crate::group::Group::follow_own_commit)
//!   and [`Group::follow_external_commit`](crate::group::Group::follow_external_commit):
//!   following such a commit made by another client that holds the same
//!   material ([`PathSeeds`]).
//!
//! # Hazard: a seed used twice is a key used twice
//!
//! The keys are a pure function of the seed: the same seed gives the same
//! private key. A seed used for two KeyPackages, two Updates or two commits
//! makes them share keys, and whoever learns one of those keys, or sees
//! two path secrets encrypted to different trees, learns the other. Use a
//! seed for one operation only, and derive each from a secret with a
//! context that never repeats, as the virtual-clients draft does with its
//! per-operation generation. A retried operation needs a fresh seed. The
//! seed is the private key in all but name: keep it as secret.
//!
//! The types hold their bytes zeroized on drop, print no bytes in `Debug`,
//! and are not `Clone`, so that one value goes to one operation; a caller
//! that must use the same material twice, as an emulator that follows
//! another's commit does, makes a second value from its own derivation.

use crate::error::{Error, KeyMaterialError, Result};
use alloc::vec::Vec;
use emls_crypto::{Secret, SuiteOps};

/// The input of an HPKE key pair: the private key is
/// `KEM.DeriveKeyPair(seed)` (RFC 9180 §7.1.3), as RFC 9420 derives every
/// leaf and node key (§7.4). It must be at least the suite's
/// `Nsk` bytes long, and as unpredictable as a private key. See the
/// [module documentation](self) for the hazard of using one twice.
#[derive(PartialEq, Eq)]
pub struct KeySeed(Secret);

impl KeySeed {
    /// Wraps `bytes` as a key seed. Its length is checked against the
    /// group's cipher suite when it is used.
    #[must_use]
    pub const fn new(bytes: Vec<u8>) -> Self {
        Self(Secret::new(bytes))
    }

    /// Returns the seed's bytes, after checking that they are long enough
    /// for `ops`'s KEM.
    ///
    /// # Errors
    ///
    /// Returns [`KeyMaterialError::KeySeedLength`] if the seed is shorter
    /// than [`SuiteOps::kem_secret_len`].
    pub(crate) fn bytes_for(&self, ops: &dyn SuiteOps) -> Result<&[u8]> {
        if self.0.len() < ops.kem_secret_len() {
            return Err(Error::KeyMaterial(KeyMaterialError::KeySeedLength));
        }
        Ok(self.0.as_bytes())
    }

    /// Converts the seed into the secret it holds, checked as
    /// [`Self::bytes_for`] checks it.
    ///
    /// # Errors
    ///
    /// Returns [`KeyMaterialError::KeySeedLength`] if the seed is too
    /// short for `ops`'s KEM.
    pub(crate) fn into_secret_for(self, ops: &dyn SuiteOps) -> Result<Secret> {
        self.bytes_for(ops)?;
        Ok(self.0)
    }
}

impl core::fmt::Debug for KeySeed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "KeySeed({} bytes)", self.0.len())
    }
}

/// The path secret of the first node of a commit's filtered direct path
/// (RFC 9420 §7.4: `path_secret[0]`), from which every other path secret,
/// the path's node keys and the commit secret derive. When the path is
/// empty, it is the input of the commit secret alone. It must be exactly
/// the suite's `Nh` bytes, as RFC 9420 draws it. See the
/// [module documentation](self) for the hazard of using one twice.
#[derive(PartialEq, Eq)]
pub struct FirstPathSecret(Secret);

impl FirstPathSecret {
    /// Wraps `bytes` as a first path secret. Its length is checked against
    /// the group's cipher suite when it is used.
    #[must_use]
    pub const fn new(bytes: Vec<u8>) -> Self {
        Self(Secret::new(bytes))
    }

    /// Converts the path secret into the secret it holds, after checking
    /// that it is `Nh` bytes for `ops`.
    ///
    /// # Errors
    ///
    /// Returns [`KeyMaterialError::SecretLength`] if it is not
    /// [`SuiteOps::hash_len`] bytes long.
    pub(crate) fn into_secret_for(self, ops: &dyn SuiteOps) -> Result<Secret> {
        if self.0.len() != ops.hash_len() {
            return Err(Error::KeyMaterial(KeyMaterialError::SecretLength));
        }
        Ok(self.0)
    }
}

impl core::fmt::Debug for FirstPathSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "FirstPathSecret({} bytes)", self.0.len())
    }
}

/// The two seeds of a KeyPackage's HPKE keys, for
/// [`create_key_package_with_seeds`](crate::key_package::create_key_package_with_seeds).
/// They must differ: a KeyPackage's init key may not be its leaf's
/// encryption key (RFC 9420 §10.1).
#[derive(Debug)]
pub struct KeyPackageSeeds {
    /// The seed of the init key, which decrypts the Welcome.
    pub init_key: KeySeed,
    /// The seed of the leaf's encryption key.
    pub encryption_key: KeySeed,
}

/// The material a commit's UpdatePath derives from: the committer's new
/// leaf key and its first path secret. A client that holds the same
/// material as the committer follows the commit as the committer, with
/// [`Group::follow_own_commit`](crate::group::Group::follow_own_commit)
/// or [`Group::follow_external_commit`](crate::group::Group::follow_external_commit).
#[derive(Debug)]
pub struct PathSeeds {
    /// The seed of the committer's new leaf encryption key.
    pub leaf_key: KeySeed,
    /// The path secret of the first node of the committer's filtered
    /// direct path.
    pub first_path_secret: FirstPathSecret,
}

impl PathSeeds {
    /// Converts the seeds into the internal form the path is derived from,
    /// checking each length against `ops`.
    ///
    /// # Errors
    ///
    /// Returns [`KeyMaterialError::KeySeedLength`] or
    /// [`KeyMaterialError::SecretLength`].
    pub(crate) fn into_path_seed(self, ops: &dyn SuiteOps) -> Result<crate::treekem::PathSeed> {
        Ok(crate::treekem::PathSeed {
            leaf_secret: self.leaf_key.into_secret_for(ops)?,
            first: self.first_path_secret.into_secret_for(ops)?,
        })
    }
}
