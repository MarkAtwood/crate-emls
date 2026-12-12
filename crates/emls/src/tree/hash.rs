//! Tree hashes and parent hashes (RFC 9420 §7.8, §7.9), and the cache of
//! parent tree hashes a [`PublicTree`] carries between operations.

use super::{LeafIndex, NodeIndex, PublicTree, TreeError, TreeSize};
use crate::messages::{Node, ParentNode};
use alloc::{boxed::Box, vec, vec::Vec};
use emls_codec::{Encode, Writer};
use emls_crypto::{CipherSuite, SuiteOps};

/// The tree hashes of a tree's upper parent nodes, as far as they are
/// known.
///
/// A tree hash depends only on the subtree below its node, so after a
/// change only the changed nodes' ancestors need hashing again: the tree
/// marks those stale on every change ([`Self::invalidate`]), and fills
/// the cache when it computes hashes through `&mut self`. Only nodes at
/// level [`Self::MIN_LEVEL`] or above are kept: hashing a stale one then
/// rehashes at most a few nodes below it that are not kept, and the cache
/// is a quarter of the size it would be with every node in it.
///
/// The cache is derived data: it is never encoded or persisted, a tree
/// rebuilt from stored or received nodes starts with it empty, and two
/// trees with the same nodes are equal whatever their caches hold. It is
/// boxed, and absent until a hash is stored, so that a tree too small to
/// keep any hash (fewer than four leaves) carries one pointer for it.
#[derive(Clone, Default)]
pub(super) struct HashCache(Option<Box<Slots>>);

/// The hashes a [`HashCache`] holds.
#[derive(Clone)]
struct Slots {
    /// The suite whose hash function computed the hashes. Hashes are used
    /// only with that suite.
    suite: CipherSuite,
    /// The hash length of `suite`.
    hash_len: usize,
    /// One `hash_len`-byte slot per node kept, by [`HashCache::slot`].
    hashes: Vec<u8>,
    /// Whether each slot holds the current hash.
    valid: Vec<bool>,
}

impl HashCache {
    /// The lowest level of the nodes kept. The nodes of a level `k` are
    /// those whose index ends in `k` one bits.
    const MIN_LEVEL: u32 = 2;

    /// Returns the slot of `node`, or `None` for a node below
    /// [`Self::MIN_LEVEL`]: dropping the `MIN_LEVEL` one bits every kept
    /// node's index ends in numbers the kept nodes from zero.
    const fn slot(node: NodeIndex) -> Option<usize> {
        if node.level() < Self::MIN_LEVEL {
            None
        } else {
            Some((node.0 >> Self::MIN_LEVEL) as usize)
        }
    }

    /// Returns the cached tree hash of `node`, if it is kept, current and
    /// computed by `suite`.
    fn get(&self, suite: CipherSuite, node: NodeIndex) -> Option<&[u8]> {
        let slot = Self::slot(node)?;
        let s = self.0.as_deref()?;
        if s.suite != suite || !s.valid.get(slot).copied().unwrap_or(false) {
            return None;
        }
        Some(&s.hashes[slot * s.hash_len..(slot + 1) * s.hash_len])
    }

    /// Records `hash` as the tree hash of the kept node `node` in a tree
    /// of `size`, computed by `suite`. Hashes of another suite are
    /// dropped first.
    fn put(&mut self, suite: CipherSuite, size: TreeSize, node: NodeIndex, hash: &[u8]) {
        let Some(slot) = Self::slot(node) else {
            return;
        };
        if self
            .0
            .as_deref()
            .is_none_or(|s| s.suite != suite || s.hash_len != hash.len())
        {
            self.0 = Some(Box::new(Slots {
                suite,
                hash_len: hash.len(),
                hashes: Vec::new(),
                valid: Vec::new(),
            }));
        }
        self.resize(size);
        let Some(s) = self.0.as_deref_mut() else {
            return;
        };
        let Some(valid) = s.valid.get_mut(slot) else {
            return;
        };
        *valid = true;
        s.hashes[slot * s.hash_len..(slot + 1) * s.hash_len].copy_from_slice(hash);
    }

    /// Fits the cache to a tree of `size`: slots of nodes a grown tree
    /// added start stale, and those of a shrunk tree's removed nodes go.
    /// Nodes keep their indices when a tree grows or shrinks, and their
    /// subtrees, so the other slots stay current.
    pub(super) fn resize(&mut self, size: TreeSize) {
        let Some(s) = self.0.as_deref_mut() else {
            return;
        };
        let slots = (size.nodes() >> Self::MIN_LEVEL) as usize;
        s.valid.resize(slots, false);
        s.hashes.resize(slots * s.hash_len, 0);
    }

    /// Marks the hashes of `node` and its ancestors in a tree of `size`
    /// stale: the hashes a change to `node` alters.
    pub(super) fn invalidate(&mut self, size: TreeSize, node: NodeIndex) {
        let Some(s) = self.0.as_deref_mut() else {
            return;
        };
        for n in core::iter::once(node).chain(size.direct_path(node)) {
            if let Some(slot) = Self::slot(n)
                && let Some(valid) = s.valid.get_mut(slot)
            {
                *valid = false;
            }
        }
    }

    /// Returns the number of current hashes held, for tests.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.0
            .as_deref()
            .map_or(0, |s| s.valid.iter().filter(|v| **v).count())
    }

    /// Returns the number of slots, current or stale, for tests.
    #[cfg(test)]
    pub(super) fn slots(&self) -> usize {
        self.0.as_deref().map_or(0, |s| s.valid.len())
    }
}

impl PartialEq for HashCache {
    /// Caches never make trees differ: they hold only what the nodes
    /// determine.
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for HashCache {}

impl core::fmt::Debug for HashCache {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut d = f.debug_struct("HashCache");
        if let Some(s) = self.0.as_deref() {
            d.field("suite", &s.suite)
                .field("current", &s.valid.iter().filter(|v| **v).count());
        }
        d.finish()
    }
}

impl PublicTree {
    /// Returns the tree hash of the root: the hash the group context
    /// carries. Uses the hashes cached by [`Self::cache_tree_hash`]
    /// without adding to them.
    ///
    /// # Errors
    ///
    /// Returns [`TreeError::Encode`] if a node is too large to encode.
    pub fn tree_hash(&self, ops: &dyn SuiteOps) -> Result<Vec<u8>, TreeError> {
        self.subtree_hash(ops, self.size().root(), &[], &mut Sink::None)
    }

    /// Returns the tree hash of the root, as [`Self::tree_hash`] does, and
    /// caches the hash of every parent so that the next call after a
    /// change hashes only what the change altered.
    ///
    /// # Errors
    ///
    /// Returns [`TreeError::Encode`] if a node is too large to encode.
    pub fn cache_tree_hash(&mut self, ops: &dyn SuiteOps) -> Result<Vec<u8>, TreeError> {
        let mut fresh = Vec::new();
        let root = self.subtree_hash(ops, self.size().root(), &[], &mut Sink::Fresh(&mut fresh))?;
        self.store_hashes(ops, fresh);
        Ok(root)
    }

    /// Returns the tree hash of every node, indexed by node index. The
    /// cache is neither used nor filled.
    ///
    /// # Errors
    ///
    /// Returns [`TreeError::Encode`] if a node is too large to encode.
    pub fn tree_hashes(&self, ops: &dyn SuiteOps) -> Result<Vec<Vec<u8>>, TreeError> {
        let mut out = vec![Vec::new(); self.size().nodes() as usize];
        self.subtree_hash(ops, self.size().root(), &[], &mut Sink::All(&mut out))?;
        Ok(out)
    }

    /// Returns the tree hash of `node` in the tree modified as the parent
    /// hash's `original_sibling_tree_hash` requires (§7.9): each leaf in
    /// `removed` is blanked and dropped from every parent's unmerged
    /// leaves.
    ///
    /// # Errors
    ///
    /// Returns [`TreeError::Encode`] if a node is too large to encode.
    pub fn original_tree_hash(
        &self,
        ops: &dyn SuiteOps,
        node: NodeIndex,
        removed: &[LeafIndex],
    ) -> Result<Vec<u8>, TreeError> {
        let mut removed = removed.to_vec();
        removed.sort_unstable();
        removed.dedup();
        self.subtree_hash(ops, node, &removed, &mut Sink::None)
    }

    /// Returns the tree hash of `node`, as [`Self::original_tree_hash`]
    /// does with no leaves removed, and caches the hashes of the parents
    /// below it.
    ///
    /// # Errors
    ///
    /// Returns [`TreeError::Encode`] if a node is too large to encode.
    pub(crate) fn cache_subtree_hash(
        &mut self,
        ops: &dyn SuiteOps,
        node: NodeIndex,
    ) -> Result<Vec<u8>, TreeError> {
        let mut fresh = Vec::new();
        let hash = self.subtree_hash(ops, node, &[], &mut Sink::Fresh(&mut fresh))?;
        self.store_hashes(ops, fresh);
        Ok(hash)
    }

    /// Returns the parent hash of the non-blank parent `parent` with copath
    /// child `sibling` (§7.9), from the parent's stored key and
    /// `parent_hash` field.
    ///
    /// # Errors
    ///
    /// Returns [`TreeError::OutOfRange`] if `parent` is blank or not a
    /// parent position, and [`TreeError::Encode`] if a node is too large
    /// to encode.
    pub fn parent_hash(
        &self,
        ops: &dyn SuiteOps,
        parent: NodeIndex,
        sibling: NodeIndex,
    ) -> Result<Vec<u8>, TreeError> {
        let p = self.parent(parent).ok_or(TreeError::OutOfRange(parent))?;
        let sibling_hash = self.original_tree_hash(ops, sibling, &p.unmerged_leaves)?;
        parent_hash_of(ops, &p.encryption_key, &p.parent_hash, &sibling_hash)
    }

    /// Caches `fresh`, parent hashes just computed with `ops`.
    fn store_hashes(&mut self, ops: &dyn SuiteOps, fresh: Vec<(NodeIndex, Vec<u8>)>) {
        let suite = ops.cipher_suite();
        for (node, hash) in fresh {
            let size = self.size();
            self.hashes.put(suite, size, node, &hash);
        }
    }

    /// Computes the tree hash of `node`, treating leaves in `removed`, which
    /// is ascending, as blank, and records the hashes computed in `sink`. Unless `sink`
    /// wants every node's hash, a cached parent hash stands for its
    /// subtree when no leaf in `removed` lies below it.
    fn subtree_hash(
        &self,
        ops: &dyn SuiteOps,
        node: NodeIndex,
        removed: &[LeafIndex],
        sink: &mut Sink<'_>,
    ) -> Result<Vec<u8>, TreeError> {
        let mut w = Writer::new();
        if let Some(leaf) = node.leaf() {
            w.u8(1);
            leaf.encode(&mut w)?;
            let value = self
                .leaf(leaf)
                .filter(|_| removed.binary_search(&leaf).is_err());
            value.encode(&mut w)?;
        } else {
            // The leaves below `node` are contiguous: the first removed leaf
            // at or after the leftmost one is below it, or none is.
            let leftmost = node.0 - ((1 << node.level()) - 1);
            let affected = removed
                .get(removed.partition_point(|l| l.node().0 < leftmost))
                .is_some_and(|l| node.covers(l.node()));
            if !affected
                && !matches!(sink, Sink::All(_))
                && let Some(hash) = self.hashes.get(ops.cipher_suite(), node)
            {
                return Ok(hash.to_vec());
            }
            let (l, r) = node
                .left()
                .zip(node.right())
                .expect("an odd node index is a parent with two children");
            let left = self.subtree_hash(ops, l, removed, sink)?;
            let right = self.subtree_hash(ops, r, removed, sink)?;
            w.u8(2);
            match self.node(node) {
                Some(Node::Parent(p)) if affected => {
                    let p = ParentNode {
                        unmerged_leaves: p
                            .unmerged_leaves
                            .iter()
                            .copied()
                            .filter(|l| removed.binary_search(l).is_err())
                            .collect(),
                        ..(**p).clone()
                    };
                    Some(p).encode(&mut w)?;
                }
                Some(Node::Parent(p)) => Some(p).encode(&mut w)?,
                _ => w.u8(0),
            }
            w.opaque(&left)?;
            w.opaque(&right)?;
            let hash = ops.hash(w.as_bytes());
            if !affected
                && HashCache::slot(node).is_some()
                && let Sink::Fresh(fresh) = sink
            {
                fresh.push((node, hash.clone()));
            }
            if let Sink::All(out) = sink {
                out[node.0 as usize].clone_from(&hash);
            }
            return Ok(hash);
        }
        let hash = ops.hash(w.as_bytes());
        if let Sink::All(out) = sink {
            out[node.0 as usize].clone_from(&hash);
        }
        Ok(hash)
    }
}

/// Where [`PublicTree::subtree_hash`] records the hashes it computes.
enum Sink<'a> {
    /// Nowhere.
    None,
    /// Parent hashes of unmodified subtrees, for the cache.
    Fresh(&'a mut Vec<(NodeIndex, Vec<u8>)>),
    /// Every node's hash, by node index.
    All(&'a mut Vec<Vec<u8>>),
}

/// Hashes a `ParentHashInput` (§7.9): a parent's encryption key, its own
/// `parent_hash` field (empty at the root), and the original tree hash of
/// its copath child.
///
/// # Errors
///
/// Returns [`TreeError::Encode`] if an input is too long to encode.
pub fn parent_hash_of(
    ops: &dyn SuiteOps,
    encryption_key: &[u8],
    parent_hash: &[u8],
    original_sibling_tree_hash: &[u8],
) -> Result<Vec<u8>, TreeError> {
    let mut w = Writer::new();
    w.opaque(encryption_key)?;
    w.opaque(parent_hash)?;
    w.opaque(original_sibling_tree_hash)?;
    Ok(ops.hash(w.as_bytes()))
}

#[cfg(test)]
mod tests {
    //! The parent hash cache: after any sequence of changes, every hash
    //! it holds is the one a tree without a cache computes.

    use super::*;
    use crate::messages::{Capabilities, Credential, Extensions, LeafNode, LeafNodeSourceData};
    use emls_crypto::CryptoProvider;
    use emls_crypto_rustcrypto::RustCryptoProvider;
    use proptest::prelude::*;

    /// The suite whose hash the tests use.
    const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

    /// The suite's operations.
    fn ops() -> &'static dyn SuiteOps {
        RustCryptoProvider
            .suite(SUITE)
            .expect("the backend implements the mandatory-to-implement suite")
    }

    /// An unsigned leaf whose fields are filled from `seed`; hashing does
    /// not check signatures.
    fn leaf(seed: u8) -> LeafNode {
        LeafNode {
            encryption_key: vec![seed; 32],
            signature_key: vec![seed ^ 0xff; 32],
            credential: Credential::Basic {
                identity: vec![seed],
            },
            capabilities: Capabilities::default(),
            source: LeafNodeSourceData::Update,
            extensions: Extensions::default(),
            signature: vec![seed; 64],
        }
    }

    /// A change to the tree, each kind a commit or a proposal makes.
    #[derive(Debug, Clone)]
    enum Change {
        /// An Add, which may grow the tree and adds unmerged leaves.
        Add(u8),
        /// An Update of the `n`th member, which blanks its direct path.
        Update(usize, u8),
        /// A Remove of the `n`th member, which may truncate the tree.
        Remove(usize),
        /// An UpdatePath from the `n`th member: its direct path replaced
        /// by new parents, as `treekem::install_path` installs them.
        Path(usize, u8),
        /// The `n`th member's leaf replaced in place, as signing a new
        /// path's leaf replaces it.
        Sign(usize, u8),
        /// A blanked direct path alone.
        Blank(usize),
        /// The hashes computed and cached, as each operation's tree hash
        /// does.
        Fill,
    }

    /// Any change.
    fn change() -> impl Strategy<Value = Change> {
        prop_oneof![
            3 => any::<u8>().prop_map(Change::Add),
            1 => (any::<usize>(), any::<u8>()).prop_map(|(n, s)| Change::Update(n, s)),
            1 => any::<usize>().prop_map(Change::Remove),
            2 => (any::<usize>(), any::<u8>()).prop_map(|(n, s)| Change::Path(n, s)),
            1 => (any::<usize>(), any::<u8>()).prop_map(|(n, s)| Change::Sign(n, s)),
            1 => any::<usize>().prop_map(Change::Blank),
            2 => Just(Change::Fill),
        ]
    }

    /// The `n`th member's leaf, counting round the members.
    fn member(tree: &PublicTree, n: usize) -> Option<LeafIndex> {
        let leaves: Vec<LeafIndex> = tree.leaves().map(|(i, _)| i).collect();
        (!leaves.is_empty()).then(|| leaves[n % leaves.len()])
    }

    /// Applies `change` to `tree`.
    fn apply(tree: &mut PublicTree, change: &Change) {
        match *change {
            Change::Add(s) => {
                tree.add_leaf(leaf(s)).expect("the tree has room");
            }
            Change::Update(n, s) => {
                if let Some(at) = member(tree, n) {
                    tree.update_leaf(at, leaf(s)).expect("a member");
                }
            }
            Change::Remove(n) => {
                if let Some(at) = member(tree, n)
                    && tree.leaves().count() > 1
                {
                    tree.remove_leaf(at).expect("a member");
                }
            }
            Change::Path(n, s) => {
                if let Some(at) = member(tree, n) {
                    tree.blank_direct_path(at);
                    for (i, node) in tree.filtered_direct_path(at).into_iter().enumerate() {
                        let parent = ParentNode {
                            encryption_key: vec![s, u8::try_from(i).unwrap_or(0)],
                            parent_hash: vec![s; 4],
                            unmerged_leaves: Vec::new(),
                        };
                        tree.set_node(node, Some(Node::Parent(Box::new(parent))))
                            .expect("a parent position");
                    }
                    tree.set_node(at.node(), Some(Node::Leaf(Box::new(leaf(s)))))
                        .expect("a leaf position");
                }
            }
            Change::Sign(n, s) => {
                if let Some(at) = member(tree, n) {
                    tree.set_node(at.node(), Some(Node::Leaf(Box::new(leaf(s)))))
                        .expect("a leaf position");
                }
            }
            Change::Blank(n) => {
                if let Some(at) = member(tree, n) {
                    tree.blank_direct_path(at);
                }
            }
            Change::Fill => {
                tree.cache_tree_hash(ops()).expect("hashes");
            }
        }
    }

    /// Asserts that every hash `tree` caches is the one computed without
    /// the cache, that the cached and uncached tree hashes agree, and that
    /// the cache has no slots beyond the tree's nodes.
    fn assert_current(tree: &PublicTree) {
        assert!(tree.hashes.slots() <= (tree.size().nodes() >> HashCache::MIN_LEVEL) as usize);
        let fresh = tree.tree_hashes(ops()).expect("hashes");
        let root = tree.size().root();
        assert_eq!(
            tree.tree_hash(ops()).expect("hashes"),
            fresh[root.0 as usize]
        );
        for i in 0..tree.size().nodes() {
            if let Some(cached) = tree.hashes.get(SUITE, NodeIndex(i)) {
                assert_eq!(cached, &fresh[i as usize][..], "stale hash at node {i}");
            }
        }
    }

    proptest! {
        /// No change leaves a stale hash in the cache, and filling it
        /// caches every parent.
        #[test]
        fn cached_hashes_stay_current(changes in proptest::collection::vec(change(), 1..60)) {
            let mut tree = PublicTree::with_first_leaf(leaf(0));
            for change in &changes {
                apply(&mut tree, change);
                assert_current(&tree);
            }
            tree.cache_tree_hash(ops()).expect("hashes");
            let kept = (tree.size().nodes() >> HashCache::MIN_LEVEL) as usize;
            prop_assert_eq!(tree.hashes.len(), kept);
            assert_current(&tree);
        }
    }

    /// Returns `tree` modified as `original_tree_hash` describes: each
    /// leaf in `removed` blanked and dropped from every parent's unmerged
    /// leaves.
    fn without(tree: &PublicTree, removed: &[LeafIndex]) -> PublicTree {
        let mut out = PublicTree::from_nodes(tree.size(), tree.nodes().to_vec()).expect("rebuilds");
        for &leaf in removed {
            out.set_node(leaf.node(), None).expect("a leaf position");
        }
        for i in (1..out.size().nodes()).step_by(2) {
            if let Some(Node::Parent(p)) = out.node(NodeIndex(i)) {
                let mut p = p.clone();
                p.unmerged_leaves.retain(|l| !removed.contains(l));
                out.set_node(NodeIndex(i), Some(Node::Parent(p)))
                    .expect("a parent position");
            }
        }
        out
    }

    proptest! {
        /// The tree hash of any node with some leaves removed, given in any
        /// order and with repeats, is that node's hash in the tree with
        /// those leaves blanked and dropped from the unmerged lists,
        /// whether or not the hashes were cached first.
        #[test]
        fn original_tree_hashes_blank_the_removed_leaves(
            changes in proptest::collection::vec(change(), 1..40),
            picks in proptest::collection::vec(any::<usize>(), 1..6),
        ) {
            let mut tree = PublicTree::with_first_leaf(leaf(0));
            for change in &changes {
                apply(&mut tree, change);
            }
            let removed: Vec<LeafIndex> =
                picks.iter().filter_map(|&n| member(&tree, n)).collect();
            let reference = without(&tree, &removed).tree_hashes(ops()).expect("hashes");
            for i in 0..tree.size().nodes() {
                prop_assert_eq!(
                    &tree.original_tree_hash(ops(), NodeIndex(i), &removed).expect("hashes"),
                    &reference[i as usize],
                    "node {}", i
                );
            }
        }
    }

    /// A tree rebuilt from its nodes, as a loaded or received tree is,
    /// starts with no cache and equals the tree it came from, whether its
    /// extension form is copied or taken; that form's nodes and encoding
    /// read without copying equal those of the copy.
    #[test]
    fn a_rebuilt_tree_has_no_cache() {
        let mut tree = PublicTree::with_first_leaf(leaf(0));
        for s in 1..6 {
            tree.add_leaf(leaf(s)).expect("the tree has room");
        }
        tree.cache_tree_hash(ops()).expect("hashes");
        assert!(tree.hashes.len() > 0);
        // Five leaves: the extension form omits the trailing blank nodes.
        let copied = tree.to_message();
        assert!(copied.0.len() < tree.nodes().len());
        assert_eq!(tree.message_nodes(), copied.0.as_slice());
        assert_eq!(
            tree.message_bytes().expect("encodes"),
            copied.to_bytes().expect("encodes")
        );
        let message = PublicTree::from_message(&copied).expect("rebuilds");
        let owned = PublicTree::from_message_owned(copied).expect("rebuilds");
        let parts = PublicTree::from_nodes(tree.size(), tree.nodes().to_vec()).expect("rebuilds");
        for rebuilt in [message, owned, parts] {
            assert_eq!(rebuilt.hashes.len(), 0);
            assert_eq!(rebuilt, tree);
            assert_eq!(
                rebuilt.tree_hash(ops()).expect("hashes"),
                tree.tree_hash(ops()).expect("hashes")
            );
        }
    }

    /// Hashes cached under one suite are not used under another, even
    /// one with the same hash length, and filling under the other
    /// replaces them.
    #[test]
    fn hashes_of_another_suite_are_not_used() {
        let other = RustCryptoProvider
            .suite(CipherSuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_ED25519)
            .expect("the backend implements suite 3");
        let mut tree = PublicTree::with_first_leaf(leaf(0));
        for s in 1..4 {
            tree.add_leaf(leaf(s)).expect("the tree has room");
        }
        tree.cache_tree_hash(ops()).expect("hashes");
        let root = tree.size().root();
        assert!(tree.hashes.get(SUITE, root).is_some());
        assert!(tree.hashes.get(other.cipher_suite(), root).is_none());
        tree.cache_tree_hash(other).expect("hashes");
        assert!(tree.hashes.get(SUITE, root).is_none());
        assert!(tree.hashes.get(other.cipher_suite(), root).is_some());
    }
}
