//! The ratchet tree and its array representation.

mod error;
mod hash;
pub mod math;
mod ratchet;
mod validate;
pub(crate) use validate::all_listed;

pub use error::TreeError;
pub use hash::parent_hash_of;
pub use math::{LeafIndex, NodeIndex, TreeSize};
pub use ratchet::PublicTree;
pub use validate::{LeafPolicy, is_default_proposal, meets_required, verify_leaf_node};
