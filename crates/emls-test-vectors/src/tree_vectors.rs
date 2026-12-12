//! Schemas of the ratchet-tree vector files, as documented in the
//! mls-implementations `test-vectors.md`.

use crate::Hex;
use serde::Deserialize;

/// One case of `tree-validation.json`: a tree with its resolutions and
/// tree hashes.
#[derive(Debug, Deserialize)]
pub struct TreeValidation {
    /// The cipher suite.
    pub cipher_suite: u16,
    /// The encoded `ratchet_tree` extension body.
    pub tree: Hex,
    /// The group ID that update and commit leaves are signed with.
    pub group_id: Hex,
    /// `resolutions[i]`: the resolution of node `i`.
    pub resolutions: Vec<Vec<u32>>,
    /// `tree_hashes[i]`: the tree hash of node `i`.
    pub tree_hashes: Vec<Hex>,
}

/// One case of `tree-operations.json`: a proposal applied to a tree.
#[derive(Debug, Deserialize)]
pub struct TreeOperations {
    /// The cipher suite.
    pub cipher_suite: u16,
    /// The encoded tree before the proposal.
    pub tree_before: Hex,
    /// The tree hash before the proposal.
    pub tree_hash_before: Hex,
    /// The encoded Add, Update or Remove proposal.
    pub proposal: Hex,
    /// The leaf index of the proposal's sender.
    pub proposal_sender: u32,
    /// The encoded tree after the proposal.
    pub tree_after: Hex,
    /// The tree hash after the proposal.
    pub tree_hash_after: Hex,
}
