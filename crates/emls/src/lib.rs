//! A sans-IO implementation of the Messaging Layer Security protocol
//! (RFC 9420).
//!
//! The core performs no I/O and reads no ambient state. Each operation takes
//! the group state, an input, the current time and a randomness source, and
//! returns the new state together with the changes (state parts to persist
//! or erase) that the caller applies. See `docs/design/core-api.md`.
//!
//! The hidden modules `engine`, `schedule` and `treekem` are the
//! protocol machinery, public only so that the RFC 9420 test vectors can
//! drive it. They are not part of the API: they change without notice
//! in any release. The types they define that appear in the API are
//! re-exported where they are used.
#![no_std]
extern crate alloc;

// The crates whose types appear in this one's API, re-exported so a
// caller names them through this crate and gets the same versions.
pub use emls_codec;
pub use emls_crypto;

#[doc(hidden)]
pub mod engine;
pub mod env;
pub mod error;
pub mod export_tree;
pub mod grease;
pub mod group;
pub mod hub;
pub mod key_package;
pub mod messages;
pub mod padding;
pub mod protect;
pub mod registry;
#[doc(hidden)]
pub mod schedule;
pub mod secret_tree;
pub mod seed;
pub mod state;
pub mod step;
pub mod tree;
#[doc(hidden)]
pub mod treekem;
mod vec_map;
pub mod welcome;

pub use env::{Env, Timestamp};
pub use error::{Check, Error, Result};
