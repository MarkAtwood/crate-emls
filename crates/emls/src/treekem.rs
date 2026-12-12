//! TreeKEM: creating and processing UpdatePaths (RFC 9420 §7.4–§7.6,
//! §7.9).
//!
//! All operations are pure. A committer calls [`new_path`], has the new
//! leaf signed, computes the provisional group context from
//! [`PendingPath::tree`] and calls [`PendingPath::encrypt`]. A receiver
//! calls [`merge_update_path`], computes the provisional group context from
//! the merged tree, and calls [`decrypt_update_path`].

use crate::{
    error::{Check, Result},
    messages::{Bytes, LeafNode, LeafNodeSourceData, Node, ParentNode, UpdatePath, UpdatePathNode},
    tree::{LeafIndex, NodeIndex, PublicTree, parent_hash_of},
    vec_map::VecMap,
};
use alloc::{boxed::Box, vec::Vec};
use emls_crypto::{
    CryptoError, HpkeCiphertext, HpkePrivateKey, RandomSource, Secret, SuiteOps, labeled,
};

/// The label of `EncryptWithLabel` for path secrets (§7.6).
const UPDATE_PATH_NODE_LABEL: &[u8] = b"UpdatePathNode";

/// A member's private keys for the ratchet tree: its leaf's key and the
/// keys of the parents on its direct path that it knows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateTree {
    /// The member's leaf.
    leaf: LeafIndex,
    /// The private key of the leaf's encryption key.
    leaf_key: HpkePrivateKey,
    /// Private keys of parent nodes on the leaf's direct path.
    path: VecMap<NodeIndex, HpkePrivateKey>,
}

impl PrivateTree {
    /// Returns the private state of a member at `leaf` that knows only its
    /// leaf key, as after joining without a path secret.
    #[must_use]
    pub const fn new(leaf: LeafIndex, leaf_key: HpkePrivateKey) -> Self {
        Self {
            leaf,
            leaf_key,
            path: VecMap::new(),
        }
    }

    /// Rebuilds the private state from stored parts.
    pub(crate) const fn from_parts(
        leaf: LeafIndex,
        leaf_key: HpkePrivateKey,
        path: VecMap<NodeIndex, HpkePrivateKey>,
    ) -> Self {
        Self {
            leaf,
            leaf_key,
            path,
        }
    }

    /// Returns the leaf's private key.
    pub(crate) const fn leaf_key(&self) -> &HpkePrivateKey {
        &self.leaf_key
    }

    /// Replaces the leaf's private key, for a leaf an Update proposal of
    /// the member's has replaced.
    pub(crate) fn set_leaf_key(&mut self, key: HpkePrivateKey) {
        self.leaf_key = key;
    }

    /// Returns the private keys of the parents the member knows.
    pub(crate) const fn path_keys(&self) -> &VecMap<NodeIndex, HpkePrivateKey> {
        &self.path
    }

    /// Returns the member's leaf index.
    #[must_use]
    pub const fn leaf(&self) -> LeafIndex {
        self.leaf
    }

    /// Returns the private key for `node`, if the member holds it.
    #[must_use]
    pub fn key(&self, node: NodeIndex) -> Option<&HpkePrivateKey> {
        if node == self.leaf.node() {
            Some(&self.leaf_key)
        } else {
            self.path.get(&node)
        }
    }

    /// Sets the key of `node` and each node above it on `path` from a path
    /// secret for `node`, as a joiner does with the path secret in its
    /// Welcome. `path` lists the committer's filtered direct path from
    /// `node` up.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Crypto`](crate::Error::Crypto) if key derivation fails.
    pub fn set_path_secret(
        &mut self,
        ops: &dyn SuiteOps,
        path: &[NodeIndex],
        path_secret: &[u8],
    ) -> Result<()> {
        let mut secret = Secret::new(path_secret.to_vec());
        for (i, &node) in path.iter().enumerate() {
            if i > 0 {
                secret = next_path_secret(ops, secret.as_bytes())?;
            }
            let (key, _) = node_key_pair(ops, secret.as_bytes())?;
            self.path.insert(node, key);
        }
        Ok(())
    }

    /// Checks that every key held matches the public key of a non-blank
    /// node in `tree` (§12.4.3.1).
    ///
    /// # Errors
    ///
    /// Returns [`Check::PathKeyMismatch`] for a key that does not match,
    /// or [`Error::Crypto`](crate::Error::Crypto) if a public key cannot be derived.
    pub fn check(&self, ops: &dyn SuiteOps, tree: &PublicTree) -> Result<()> {
        let leaf = (self.leaf.node(), &self.leaf_key);
        for (node, key) in core::iter::once(leaf).chain(self.path.iter().map(|(n, k)| (*n, k))) {
            let public = match tree.node(node) {
                Some(Node::Leaf(l)) => &l.encryption_key,
                Some(Node::Parent(p)) => &p.encryption_key,
                None => return Err(Check::PathKeyMismatch.into()),
            };
            if ops.kem_public_key(key)? != *public {
                return Err(Check::PathKeyMismatch.into());
            }
        }
        Ok(())
    }

    /// Drops the keys of parents that are blank in `tree`, as after
    /// proposals blank part of the member's direct path.
    pub fn prune(&mut self, tree: &PublicTree) {
        self.path.retain(|n, _| tree.parent(*n).is_some());
    }

    /// Replaces the keys on `sender`'s direct path with `keys`, as a
    /// processed or created UpdatePath requires. A sender's own update also
    /// replaces its leaf key.
    pub fn apply(&mut self, tree: &PublicTree, sender: LeafIndex, keys: PathKeys) {
        for n in tree.size().direct_path(sender.node()) {
            self.path.remove(&n);
        }
        if let Some(leaf_key) = keys.leaf_key {
            self.leaf_key = leaf_key;
        }
        self.path.extend(keys.nodes);
    }
}

/// New private keys from an UpdatePath, for [`PrivateTree::apply`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathKeys {
    /// The sender's new leaf key; set only for the sender itself.
    pub leaf_key: Option<HpkePrivateKey>,
    /// Keys for the path nodes the member now knows.
    pub nodes: Vec<(NodeIndex, HpkePrivateKey)>,
}

/// Derives the key pair of a node from its path secret:
/// `DeriveKeyPair(DeriveSecret(path_secret, "node"))`.
fn node_key_pair(ops: &dyn SuiteOps, path_secret: &[u8]) -> Result<(HpkePrivateKey, Bytes)> {
    let node_secret = labeled::derive_secret(ops, path_secret, b"node")?;
    Ok(ops.kem_derive_key_pair(node_secret.as_bytes())?)
}

/// Derives the next path secret up the path:
/// `DeriveSecret(path_secret, "path")`.
fn next_path_secret(ops: &dyn SuiteOps, path_secret: &[u8]) -> Result<Secret, CryptoError> {
    labeled::derive_secret(ops, path_secret, b"path")
}

/// Returns the child of `parent` that does not cover `leaf`.
fn copath_child(parent: NodeIndex, leaf: LeafIndex) -> NodeIndex {
    let (l, r) = parent
        .left()
        .zip(parent.right())
        .expect("a node on a direct path is a parent");
    if l.covers(leaf.node()) { r } else { l }
}

/// Returns the resolution of `node` without the leaves in `exclude`,
/// which is in ascending order (see [`sorted`]), so that each node is
/// looked up rather than compared with every excluded leaf.
fn resolution_excluding(
    tree: &PublicTree,
    node: NodeIndex,
    exclude: &[LeafIndex],
) -> Vec<NodeIndex> {
    tree.resolution(node)
        .into_iter()
        .filter(|n| {
            !n.leaf()
                .is_some_and(|leaf| exclude.binary_search(&leaf).is_ok())
        })
        .collect()
}

/// Returns `exclude` in ascending order, as [`resolution_excluding`]
/// needs it. The leaves a commit adds are ascending already, as each Add
/// takes the leftmost blank leaf, but the order is not this module's to
/// rely on.
fn sorted(exclude: &[LeafIndex]) -> Vec<LeafIndex> {
    let mut exclude = exclude.to_vec();
    exclude.sort_unstable();
    exclude
}

/// Installs new parents with `keys` on `sender`'s filtered direct path
/// `path`, blanking the rest of its direct path, and sets their parent
/// hashes top-down (§7.9). Returns the parent hash for the sender's leaf.
fn install_path(
    ops: &dyn SuiteOps,
    tree: &mut PublicTree,
    sender: LeafIndex,
    path: &[NodeIndex],
    keys: &[Bytes],
) -> Result<Bytes> {
    tree.blank_direct_path(sender);
    let mut parent_hash = Vec::new();
    for (&node, key) in path.iter().zip(keys).rev() {
        tree.set_node(
            node,
            Some(Node::Parent(Box::new(ParentNode {
                encryption_key: key.clone(),
                parent_hash: parent_hash.clone(),
                unmerged_leaves: Vec::new(),
            }))),
        )?;
        let sibling = tree.cache_subtree_hash(ops, copath_child(node, sender))?;
        parent_hash = parent_hash_of(ops, key, &parent_hash, &sibling)?;
    }
    Ok(parent_hash)
}

/// An UpdatePath being created: the tree with the new path installed and
/// the leaf awaiting its signature.
#[derive(Debug, Clone)]
pub struct PendingPath {
    /// The committer's leaf.
    sender: LeafIndex,
    /// The tree with the new path and leaf.
    tree: PublicTree,
    /// The committer's filtered direct path, bottom-up.
    path: Vec<NodeIndex>,
    /// The path secret of each node of `path`.
    path_secrets: Vec<Secret>,
    /// The new leaf's private key.
    leaf_key: HpkePrivateKey,
    /// The private keys of the nodes of `path`.
    node_keys: Vec<HpkePrivateKey>,
    /// The commit secret.
    commit_secret: Secret,
    /// The randomness the path was derived from.
    seed: PathSeed,
}

/// The two random values an UpdatePath is derived from: the leaf secret
/// and the first path secret. With them and the tree, the committer can
/// derive its path keys again, as it must to follow its own commit after
/// a restart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PathSeed {
    /// The input of the new leaf's key pair.
    pub(crate) leaf_secret: Secret,
    /// The path secret of the first node of the filtered direct path, or
    /// the input of the commit secret when that path is empty.
    pub(crate) first: Secret,
}

/// Starts an UpdatePath for `sender` over `tree`, which already has the
/// commit's proposals applied. `leaf` is the committer's new leaf: its
/// encryption key, source and signature are replaced here.
///
/// # Errors
///
/// Returns [`Error::Crypto`](crate::Error::Crypto) if `rng` or key derivation fails and
/// [`Error::Tree`](crate::Error::Tree) if `sender` is not a member.
pub fn new_path(
    ops: &dyn SuiteOps,
    tree: &PublicTree,
    sender: LeafIndex,
    leaf: LeafNode,
    rng: &mut dyn RandomSource,
) -> Result<PendingPath> {
    new_path_from(ops, tree, sender, leaf, None, None, rng)
}

/// [`new_path`] with the leaf secret, the first path secret, or both
/// supplied by the caller (see [`crate::seed`]); what is not supplied is
/// drawn from `rng`. The caller has checked their lengths.
///
/// # Errors
///
/// The errors of [`new_path`].
pub(crate) fn new_path_from(
    ops: &dyn SuiteOps,
    tree: &PublicTree,
    sender: LeafIndex,
    leaf: LeafNode,
    leaf_secret: Option<Secret>,
    first: Option<Secret>,
    rng: &mut dyn RandomSource,
) -> Result<PendingPath> {
    let mut draw = |len: usize| -> Result<Secret> {
        let mut bytes = alloc::vec![0u8; len];
        rng.fill(&mut bytes).map_err(CryptoError::from)?;
        Ok(Secret::new(bytes))
    };
    let leaf_secret = match leaf_secret {
        Some(s) => s,
        None => draw(ops.kem_secret_len())?,
    };
    let first = match first {
        Some(s) => s,
        None => draw(ops.hash_len())?,
    };
    path_from_seed(ops, tree, sender, leaf, PathSeed { leaf_secret, first })
}

/// Derives the UpdatePath [`new_path`] would draw from `seed`.
pub(crate) fn path_from_seed(
    ops: &dyn SuiteOps,
    tree: &PublicTree,
    sender: LeafIndex,
    mut leaf: LeafNode,
    seed: PathSeed,
) -> Result<PendingPath> {
    if tree.leaf(sender).is_none() {
        return Err(crate::tree::TreeError::BlankLeaf(sender).into());
    }
    let (leaf_key, leaf_public) = ops.kem_derive_key_pair(seed.leaf_secret.as_bytes())?;

    let path = tree.filtered_direct_path(sender);
    let mut secret = seed.first.clone();
    let mut path_secrets = Vec::with_capacity(path.len());
    let mut node_keys = Vec::with_capacity(path.len());
    let mut public = Vec::with_capacity(path.len());
    for i in 0..path.len() {
        if i > 0 {
            secret = next_path_secret(ops, secret.as_bytes())?;
        }
        let (k, p) = node_key_pair(ops, secret.as_bytes())?;
        node_keys.push(k);
        public.push(p);
        path_secrets.push(secret.clone());
    }
    // With an empty path (a sender with no other members below any of its
    // ancestors) the commit secret comes from the fresh secret directly.
    let commit_secret = next_path_secret(ops, secret.as_bytes())?;

    let mut new_tree = tree.clone();
    let parent_hash = install_path(ops, &mut new_tree, sender, &path, &public)?;
    leaf.encryption_key = leaf_public;
    leaf.source = LeafNodeSourceData::Commit(parent_hash);
    leaf.signature = Vec::new();
    new_tree.set_node(sender.node(), Some(Node::Leaf(Box::new(leaf))))?;
    Ok(PendingPath {
        sender,
        tree: new_tree,
        path,
        path_secrets,
        leaf_key,
        node_keys,
        commit_secret,
        seed,
    })
}

impl PendingPath {
    /// Returns the randomness the path was derived from.
    pub(crate) const fn seed(&self) -> &PathSeed {
        &self.seed
    }

    /// Whether `tree` holds this path's public keys on the sender's leaf
    /// and filtered direct path: that is, whether a commit merged into
    /// `tree` carried this path.
    pub(crate) fn matches(&self, tree: &PublicTree) -> bool {
        let key = |t: &PublicTree, n: NodeIndex| match t.node(n) {
            Some(Node::Leaf(l)) => Some(l.encryption_key.clone()),
            Some(Node::Parent(p)) => Some(p.encryption_key.clone()),
            None => None,
        };
        core::iter::once(self.sender.node())
            .chain(self.path.iter().copied())
            .all(|n| key(&self.tree, n).is_some() && key(&self.tree, n) == key(tree, n))
    }

    /// Returns the private keys and commit secret, without encrypting.
    pub(crate) fn into_keys(self) -> (PathKeys, Secret) {
        (
            PathKeys {
                leaf_key: Some(self.leaf_key),
                nodes: self.path.into_iter().zip(self.node_keys).collect(),
            },
            self.commit_secret,
        )
    }

    /// Returns the committer's new leaf, unsigned until [`Self::sign`].
    #[must_use]
    pub fn leaf(&self) -> &LeafNode {
        self.tree
            .leaf(self.sender)
            .expect("new_path installs the sender's leaf")
    }

    /// Returns the bytes to sign for the new leaf.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Encode`](crate::Error::Encode) or [`Error::Crypto`](crate::Error::Crypto) if the leaf is too
    /// large to encode.
    pub fn leaf_signature_content(&self, group_id: &[u8]) -> Result<Vec<u8>> {
        let tbs = self.leaf().tbs(group_id, self.sender)?;
        Ok(labeled::sign_content(
            crate::key_package::LEAF_NODE_LABEL,
            &tbs,
        )?)
    }

    /// Sets the new leaf's signature.
    pub fn sign(&mut self, signature: Vec<u8>) {
        let mut leaf = self.leaf().clone();
        leaf.signature = signature;
        self.tree
            .set_node(self.sender.node(), Some(Node::Leaf(Box::new(leaf))))
            .expect("the sender's position holds a leaf");
    }

    /// Returns the tree as it will be after the commit, from which the
    /// provisional group context's tree hash is computed once the leaf is
    /// signed.
    #[must_use]
    pub const fn tree(&self) -> &PublicTree {
        &self.tree
    }

    /// Returns the tree hash of [`Self::tree`], caching the hashes of its
    /// parents so that the tree the commit creates carries them.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Tree`](crate::Error::Tree) if a node is too large
    /// to encode.
    pub fn tree_hash(&mut self, ops: &dyn SuiteOps) -> Result<Vec<u8>> {
        Ok(self.tree.cache_tree_hash(ops)?)
    }

    /// Returns the path secret for a new member at `leaf`: the secret of
    /// the lowest node of the path above it, with that node's position in
    /// the path (§12.4.3.1).
    #[must_use]
    pub fn path_secret_for(&self, leaf: LeafIndex) -> Option<(usize, &Secret)> {
        self.path
            .iter()
            .position(|n| n.covers(leaf.node()))
            .map(|i| (i, &self.path_secrets[i]))
    }

    /// Encrypts each path secret to the resolution of its copath child,
    /// skipping the leaves in `exclude` (members added by the same commit),
    /// under the encoded provisional `group_context`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Crypto`](crate::Error::Crypto) if a public key in the tree is malformed
    /// or `rng` fails.
    pub fn encrypt(
        self,
        ops: &dyn SuiteOps,
        group_context: &[u8],
        exclude: &[LeafIndex],
        rng: &mut dyn RandomSource,
    ) -> Result<CreatedPath> {
        let exclude = &sorted(exclude);
        let mut nodes = Vec::with_capacity(self.path.len());
        for (&node, secret) in self.path.iter().zip(&self.path_secrets) {
            let parent = self
                .tree
                .parent(node)
                .expect("new_path installs every path node");
            let encrypted_path_secret =
                resolution_excluding(&self.tree, copath_child(node, self.sender), exclude)
                    .into_iter()
                    .map(|r| {
                        labeled::encrypt_with_label(
                            ops,
                            public_key(&self.tree, r),
                            UPDATE_PATH_NODE_LABEL,
                            group_context,
                            secret.as_bytes(),
                            rng,
                        )
                    })
                    .collect::<Result<Vec<HpkeCiphertext>, _>>()?;
            nodes.push(UpdatePathNode {
                encryption_key: parent.encryption_key.clone(),
                encrypted_path_secret,
            });
        }
        let update_path = UpdatePath {
            leaf_node: self.leaf().clone(),
            nodes,
        };
        Ok(CreatedPath {
            update_path,
            keys: PathKeys {
                leaf_key: Some(self.leaf_key),
                nodes: self.path.into_iter().zip(self.node_keys).collect(),
            },
            tree: self.tree,
            commit_secret: self.commit_secret,
        })
    }
}

/// Returns the public key of the non-blank node `node`.
fn public_key(tree: &PublicTree, node: NodeIndex) -> &[u8] {
    match tree.node(node) {
        Some(Node::Leaf(l)) => &l.encryption_key,
        Some(Node::Parent(p)) => &p.encryption_key,
        None => unreachable!("a resolution holds only non-blank nodes"),
    }
}

/// A finished UpdatePath with the committer's new tree and keys.
#[derive(Debug, Clone)]
pub struct CreatedPath {
    /// The UpdatePath to send.
    pub update_path: UpdatePath,
    /// The tree after the commit.
    pub tree: PublicTree,
    /// The committer's new private keys.
    pub keys: PathKeys,
    /// The commit secret.
    pub commit_secret: Secret,
}

/// Returns `tree` with `sender`'s UpdatePath merged in (§12.4.2): the
/// new leaf, new parents on the filtered direct path with their parent
/// hashes, and the rest of the direct path blank. The leaf's parent hash
/// must match the path. The leaf's signature is not checked here.
///
/// `tree` has the commit's proposals applied, and `exclude` lists the
/// leaves they added. Each path node must carry one ciphertext for each
/// node in the resolution of its copath child, less those leaves (§7.6),
/// whichever member it is decrypted by.
///
/// # Errors
///
/// Returns [`Check::UpdatePathShape`] for the wrong number of nodes or of
/// ciphertexts in a node, [`Check::LeafSource`] for a leaf that is not a
/// commit leaf, and [`Check::ParentHash`] if its parent hash does not
/// match.
pub fn merge_update_path(
    ops: &dyn SuiteOps,
    tree: &PublicTree,
    sender: LeafIndex,
    update_path: &UpdatePath,
    exclude: &[LeafIndex],
) -> Result<PublicTree> {
    let exclude = &sorted(exclude);
    let path = tree.filtered_direct_path(sender);
    if path.len() != update_path.nodes.len() {
        return Err(Check::UpdatePathShape.into());
    }
    for (&node, upn) in path.iter().zip(&update_path.nodes) {
        let resolution = resolution_excluding(tree, copath_child(node, sender), exclude);
        if upn.encrypted_path_secret.len() != resolution.len() {
            return Err(Check::UpdatePathShape.into());
        }
    }
    let LeafNodeSourceData::Commit(claimed) = &update_path.leaf_node.source else {
        return Err(Check::LeafSource.into());
    };
    let keys: Vec<Bytes> = update_path
        .nodes
        .iter()
        .map(|n| n.encryption_key.clone())
        .collect();
    let mut new_tree = tree.clone();
    let parent_hash = install_path(ops, &mut new_tree, sender, &path, &keys)?;
    if *claimed != parent_hash {
        return Err(Check::ParentHash.into());
    }
    new_tree.set_node(
        sender.node(),
        Some(Node::Leaf(Box::new(update_path.leaf_node.clone()))),
    )?;
    Ok(new_tree)
}

/// What a receiver learns from an UpdatePath.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedPath {
    /// The path secret decrypted, for the lowest path node above the
    /// receiver.
    pub path_secret: Secret,
    /// The receiver's keys for the path nodes from there up.
    pub keys: PathKeys,
    /// The commit secret.
    pub commit_secret: Secret,
}

/// Decrypts the path secret an UpdatePath holds for `private`'s member and
/// derives the keys above it and the commit secret (§12.4.2). `tree` is the
/// tree before the path was merged (with the commit's proposals applied),
/// `exclude` the leaves added by the commit, and `group_context` the
/// encoded provisional group context.
///
/// # Errors
///
/// Returns [`Check::NoPathKey`] if the member holds none of the keys
/// encrypted to, [`Check::UpdatePathShape`] for a misshapen path,
/// [`Check::PathKeyMismatch`] if a derived public key differs from the
/// path's, and [`Error::Crypto`](crate::Error::Crypto) if decryption fails.
pub fn decrypt_update_path(
    ops: &dyn SuiteOps,
    tree: &PublicTree,
    sender: LeafIndex,
    update_path: &UpdatePath,
    private: &PrivateTree,
    group_context: &[u8],
    exclude: &[LeafIndex],
) -> Result<ReceivedPath> {
    let me = private.leaf().node();
    let path = tree.filtered_direct_path(sender);
    if path.len() != update_path.nodes.len() {
        return Err(Check::UpdatePathShape.into());
    }
    let k = path
        .iter()
        .position(|n| n.covers(me))
        .ok_or(Check::NoPathKey)?;
    let resolution = resolution_excluding(tree, copath_child(path[k], sender), &sorted(exclude));
    let ciphertexts = &update_path.nodes[k].encrypted_path_secret;
    if ciphertexts.len() != resolution.len() {
        return Err(Check::UpdatePathShape.into());
    }
    let (ciphertext, node, key) = resolution
        .iter()
        .zip(ciphertexts)
        .find_map(|(n, ct)| private.key(*n).map(|key| (ct, *n, key)))
        .ok_or(Check::NoPathKey)?;
    // The sender encrypted to the node's public key in `tree`; the
    // backend need not derive it from the private key again.
    let public_key = match tree.node(node) {
        Some(Node::Leaf(leaf)) => &leaf.encryption_key,
        Some(Node::Parent(parent)) => &parent.encryption_key,
        None => return Err(Check::NoPathKey.into()),
    };
    let path_secret = Secret::new(labeled::decrypt_with_key_pair(
        ops,
        key,
        public_key,
        UPDATE_PATH_NODE_LABEL,
        group_context,
        ciphertext,
    )?);

    let mut secret = path_secret.clone();
    let mut nodes = Vec::with_capacity(path.len() - k);
    for (i, (&node, upn)) in path.iter().zip(&update_path.nodes).enumerate().skip(k) {
        if i > k {
            secret = next_path_secret(ops, secret.as_bytes())?;
        }
        let (key, public) = node_key_pair(ops, secret.as_bytes())?;
        if public != upn.encryption_key {
            return Err(Check::PathKeyMismatch.into());
        }
        nodes.push((node, key));
    }
    Ok(ReceivedPath {
        path_secret,
        keys: PathKeys {
            leaf_key: None,
            nodes,
        },
        commit_secret: next_path_secret(ops, secret.as_bytes())?,
    })
}
