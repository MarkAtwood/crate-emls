//! Validity checks on a ratchet tree (RFC 9420 §7.3, §7.9.2, §12.4.3.1).

use super::{LeafIndex, NodeIndex, PublicTree, TreeError};
use crate::key_package::{LEAF_NODE_LABEL, is_default_extension};
use crate::messages::{
    CipherSuite, LeafNode, LeafNodeSourceData, Node, ProposalType, ProtocolVersion,
    RequiredCapabilities,
};
use crate::registry::LeafCheck;
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use emls_crypto::{SuiteOps, labeled};

/// The group parameters and caller inputs that leaf validation checks
/// against (§7.3).
#[derive(Debug, Clone, Copy)]
pub struct LeafPolicy<'a> {
    /// The group's ID, which update and commit leaves are signed with.
    pub group_id: &'a [u8],
    /// The group's cipher suite, which every leaf must support.
    pub cipher_suite: CipherSuite,
    /// The group's `required_capabilities` extension, if it has one.
    pub required: Option<&'a RequiredCapabilities>,
    /// The time in seconds since the Unix epoch to check KeyPackage leaf
    /// lifetimes against; `None` skips the check, which RFC 9420 makes
    /// optional for received leaves.
    pub lifetime_at: Option<u64>,
    /// The longest total lifetime, `not_after - not_before` in seconds, a
    /// KeyPackage leaf may have (§7.2); `None` skips the check.
    pub max_lifetime: Option<u64>,
    /// The registry whose [`ExtensionHandler`](crate::registry::ExtensionHandler)s
    /// also check each leaf.
    pub registry: &'a crate::registry::Registry,
    /// What the handlers are told about the check: why the leaf is
    /// checked, the caller's time, and the group context extensions the
    /// leaf is checked against, the ones `required` comes from.
    pub check: LeafCheck<'a>,
}

impl<'a> LeafPolicy<'a> {
    /// Returns the policy for checking a leaf in the group `group_id` with
    /// `cipher_suite`, for `check`'s reason. `required` is the
    /// `required_capabilities` extension of the group context extensions
    /// `check` names.
    ///
    /// The KeyPackage lifetime bounds come from the leaf's origin, so that
    /// sender and receiver agree on them: a KeyPackage or an Add has its
    /// lifetime checked as `lifetimes` (the group's policy) says, and
    /// every other leaf, which a member signed itself or which a joiner
    /// received in a tree (§7.3 makes that check optional), has none,
    /// and is given no `lifetimes`.
    pub(crate) fn new(
        group_id: &'a [u8],
        cipher_suite: CipherSuite,
        registry: &'a crate::registry::Registry,
        required: Option<&'a RequiredCapabilities>,
        check: LeafCheck<'a>,
        lifetimes: Option<&crate::state::Policy>,
    ) -> Self {
        use crate::registry::LeafOrigin;
        debug_assert_eq!(
            lifetimes.is_some(),
            matches!(check.origin, LeafOrigin::KeyPackage | LeafOrigin::Add),
            "lifetime bounds are given exactly for KeyPackage and Add leaves"
        );
        Self {
            group_id,
            cipher_suite,
            required,
            lifetime_at: lifetimes.and_then(|p| p.lifetime_now(check.now)),
            max_lifetime: lifetimes.and_then(crate::state::Policy::lifetime_bound),
            registry,
            check,
        }
    }

    /// Returns this policy for leaves of `origin`.
    #[must_use]
    pub(crate) const fn for_origin(mut self, origin: crate::registry::LeafOrigin) -> Self {
        self.check.origin = origin;
        self
    }
}

/// Returns `true` for the proposal types RFC 9420 makes default, which
/// capabilities need not list (§7.2).
pub const fn is_default_proposal(ty: ProposalType) -> bool {
    matches!(ty.0, 1..=7)
}

/// Returns whether every one of `wanted` is in `list`. A received leaf
/// sets the length of both, and nothing bounds the repeats in a
/// capabilities list, so a list past a few entries is searched as a set:
/// the cost is then linearithmic, not their product.
pub(crate) fn all_listed<T: Ord>(mut wanted: impl Iterator<Item = T>, list: &[T]) -> bool {
    // ponytail: below this length a scan beats building a set; ordinary
    // leaves list a handful of types.
    const SCAN: usize = 16;
    if list.len() <= SCAN {
        return wanted.all(|t| list.contains(&t));
    }
    let set: BTreeSet<&T> = list.iter().collect();
    wanted.all(|t| set.contains(&t))
}

/// Returns `true` if `leaf`'s capabilities list everything `required`
/// names that RFC 9420 does not make a default (§7.2, §11.1).
#[must_use]
pub fn meets_required(leaf: &LeafNode, required: &RequiredCapabilities) -> bool {
    let caps = &leaf.capabilities;
    all_listed(
        required
            .extension_types
            .iter()
            .copied()
            .filter(|t| !is_default_extension(*t)),
        &caps.extensions,
    ) && all_listed(
        required
            .proposal_types
            .iter()
            .copied()
            .filter(|t| !is_default_proposal(*t)),
        &caps.proposals,
    ) && all_listed(required.credential_types.iter().copied(), &caps.credentials)
}

/// Validates one leaf on its own (§7.3): signature, extension listing,
/// own credential type, group parameters and lifetime. Checks that need the
/// other leaves (credential support, key uniqueness) are
/// [`PublicTree::verify_leaves`] and [`PublicTree::verify_unique_keys`].
///
/// # Errors
///
/// Returns the [`TreeError`] naming the first failed check.
pub fn verify_leaf_node(
    ops: &dyn SuiteOps,
    policy: &LeafPolicy<'_>,
    index: LeafIndex,
    leaf: &LeafNode,
) -> Result<(), TreeError> {
    let i = index;
    let caps = &leaf.capabilities;
    if leaf.extensions.has_duplicates() {
        return Err(TreeError::DuplicateExtension(i));
    }
    if !all_listed(
        leaf.extensions
            .types()
            .filter(|t| !is_default_extension(*t)),
        &caps.extensions,
    ) {
        return Err(TreeError::UnlistedExtension(i));
    }
    if !caps
        .credentials
        .contains(&leaf.credential.credential_type())
    {
        return Err(TreeError::CredentialType(i));
    }
    if !caps.versions.contains(&ProtocolVersion::MLS10)
        || !caps.cipher_suites.contains(&policy.cipher_suite)
    {
        return Err(TreeError::Capability(i));
    }
    if let Some(req) = policy.required
        && !meets_required(leaf, req)
    {
        return Err(TreeError::Capability(i));
    }
    if let LeafNodeSourceData::KeyPackage(lifetime) = &leaf.source {
        if policy
            .lifetime_at
            .is_some_and(|now| now < lifetime.not_before || now > lifetime.not_after)
        {
            return Err(TreeError::Lifetime(i));
        }
        if policy
            .max_lifetime
            .is_some_and(|max| lifetime.not_after.saturating_sub(lifetime.not_before) > max)
        {
            return Err(TreeError::LifetimeTooLong(i));
        }
    }
    for handler in policy.registry.extension_handlers() {
        handler
            .validate_leaf(leaf, &policy.check)
            .map_err(|reason| TreeError::Rejected { leaf: i, reason })?;
    }
    // A key nobody can encrypt to would fail every later commit that must
    // (RFC 9180 §7.1.4); refused on receipt instead.
    ops.kem_check_public_key(&leaf.encryption_key)
        .map_err(|_| TreeError::UnusableEncryptionKey(i))?;
    let tbs = leaf.tbs(policy.group_id, index)?;
    labeled::verify_with_label(
        ops,
        &leaf.signature_key,
        LEAF_NODE_LABEL,
        &tbs,
        &leaf.signature,
    )
    .map_err(|_| TreeError::LeafSignature(i))
}

impl PublicTree {
    /// Runs every check a new member runs on a tree it joins with
    /// (§12.4.3.1), except comparing the tree hash with the GroupInfo:
    /// unmerged leaves, key uniqueness, every leaf, and parent hashes.
    ///
    /// # Errors
    ///
    /// Returns the [`TreeError`] naming the first failed check.
    pub fn validate(&self, ops: &dyn SuiteOps, policy: &LeafPolicy<'_>) -> Result<(), TreeError> {
        self.verify_unmerged_leaves()?;
        self.verify_unique_keys()?;
        self.verify_leaves(ops, policy)?;
        self.verify_parent_hashes(ops)
    }

    /// Validates every leaf (§7.3), including that each supports every
    /// credential type in use in the tree.
    ///
    /// # Errors
    ///
    /// Returns the [`TreeError`] naming the first failed check.
    pub fn verify_leaves(
        &self,
        ops: &dyn SuiteOps,
        policy: &LeafPolicy<'_>,
    ) -> Result<(), TreeError> {
        let mut in_use: Vec<_> = self
            .leaves()
            .map(|(_, l)| l.credential.credential_type())
            .collect();
        in_use.sort_unstable();
        in_use.dedup();
        for (index, leaf) in self.leaves() {
            verify_leaf_node(ops, policy, index, leaf)?;
            if !in_use
                .iter()
                .all(|t| leaf.capabilities.credentials.contains(t))
            {
                return Err(TreeError::CredentialType(index));
            }
        }
        Ok(())
    }

    /// Checks that no encryption key appears in two nodes and no signature
    /// key in two leaves (§7.3, §12.4.3.1).
    ///
    /// # Errors
    ///
    /// Returns [`TreeError::DuplicateEncryptionKey`] or
    /// [`TreeError::DuplicateSignatureKey`] naming the second occurrence.
    pub fn verify_unique_keys(&self) -> Result<(), TreeError> {
        let mut encryption: BTreeMap<&[u8], ()> = BTreeMap::new();
        let mut signature: BTreeMap<&[u8], ()> = BTreeMap::new();
        for i in 0..self.size().nodes() {
            let node = NodeIndex(i);
            let key = match self.node(node) {
                Some(Node::Leaf(l)) => {
                    if signature.insert(&l.signature_key, ()).is_some() {
                        return Err(TreeError::DuplicateSignatureKey(LeafIndex(i >> 1)));
                    }
                    &l.encryption_key
                }
                Some(Node::Parent(p)) => &p.encryption_key,
                None => continue,
            };
            if encryption.insert(key, ()).is_some() {
                return Err(TreeError::DuplicateEncryptionKey(node));
            }
        }
        Ok(())
    }

    /// Checks every parent's unmerged leaves (§7.1, §12.4.3.1): sorted
    /// without repeats, each a non-blank leaf below the parent, and listed
    /// by every non-blank parent between that leaf and this one.
    ///
    /// # Errors
    ///
    /// Returns [`TreeError::UnmergedLeaf`] naming the parent and leaf.
    pub fn verify_unmerged_leaves(&self) -> Result<(), TreeError> {
        let size = self.size();
        // Every list sorted first, so that the lookups below can search:
        // a linear scan per entry is quadratic in a received tree.
        for (node, parent) in self.parents() {
            if let Some(pair) = parent.unmerged_leaves.windows(2).find(|w| w[0] >= w[1]) {
                return Err(TreeError::UnmergedLeaf {
                    node,
                    leaf: pair[1],
                });
            }
        }
        for (node, parent) in self.parents() {
            for &leaf in &parent.unmerged_leaves {
                let bad = TreeError::UnmergedLeaf { node, leaf };
                if !size.contains_leaf(leaf)
                    || self.leaf(leaf).is_none()
                    || !node.covers(leaf.node())
                {
                    return Err(bad);
                }
                let between_listed = size
                    .direct_path(leaf.node())
                    .take_while(|&n| n != node)
                    .filter_map(|n| self.parent(n))
                    .all(|p| p.unmerged_leaves.binary_search(&leaf).is_ok());
                if !between_listed {
                    return Err(bad);
                }
            }
        }
        Ok(())
    }

    /// Checks that every non-blank parent is parent-hash valid (§7.9.2),
    /// top down: each has exactly one descendant whose `parent_hash` field
    /// chains to it.
    ///
    /// # Errors
    ///
    /// Returns [`TreeError::ParentHash`] naming the first parent with no
    /// such descendant or more than one, and [`TreeError::Encode`] if a
    /// node is too large to hash.
    pub fn verify_parent_hashes(&self, ops: &dyn SuiteOps) -> Result<(), TreeError> {
        let hashes = self.tree_hashes(ops)?;
        for (node, parent) in self.parents() {
            let (left, right) = node
                .left()
                .zip(node.right())
                .expect("a parent position has two children");
            let mut chains = 0;
            for (child, sibling) in [(left, right), (right, left)] {
                let unmerged_under_sibling = parent
                    .unmerged_leaves
                    .iter()
                    .any(|l| sibling.covers(l.node()));
                let sibling_hash = if unmerged_under_sibling {
                    self.original_tree_hash(ops, sibling, &parent.unmerged_leaves)?
                } else {
                    hashes[sibling.0 as usize].clone()
                };
                let expected = super::parent_hash_of(
                    ops,
                    &parent.encryption_key,
                    &parent.parent_hash,
                    &sibling_hash,
                )?;
                // A descendant d chains when its field is `expected` and the
                // child's resolution without d is exactly the parent's
                // unmerged leaves below the child. The resolution's nodes
                // are distinct, so only its one node outside that set, when
                // it has exactly one more node, can be d: one comparison,
                // where trying every node in it is quadratic.
                let resolution = self.resolution(child);
                let mut unmerged_under_child: Vec<NodeIndex> = parent
                    .unmerged_leaves
                    .iter()
                    .map(|l| l.node())
                    .filter(|n| child.covers(*n))
                    .collect();
                unmerged_under_child.sort_unstable();
                let mut others = resolution
                    .iter()
                    .filter(|n| unmerged_under_child.binary_search(n).is_err());
                let (Some(&d), None) = (others.next(), others.next()) else {
                    continue;
                };
                // Every unmerged leaf is in the resolution once
                // verify_unmerged_leaves has passed; this keeps the check
                // right on a tree that has not passed it.
                if resolution.len() != unmerged_under_child.len() + 1 {
                    continue;
                }
                let field = match self.node(d) {
                    Some(Node::Leaf(l)) => match &l.source {
                        LeafNodeSourceData::Commit(ph) => ph,
                        _ => continue,
                    },
                    Some(Node::Parent(p)) => &p.parent_hash,
                    None => continue,
                };
                if *field == expected {
                    chains += 1;
                }
            }
            if chains != 1 {
                return Err(TreeError::ParentHash(node));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::all_listed;
    use crate::messages::ExtensionType;
    use alloc::vec::Vec;

    /// On a short list, scanned, and on a long one, searched as a set,
    /// `all_listed` is true exactly when every wanted value is listed.
    #[test]
    fn all_listed_matches_containment() {
        let short = [3u16, 1, 2];
        assert!(all_listed([1u16, 3].into_iter(), &short));
        assert!(!all_listed([1u16, 4].into_iter(), &short));
        assert!(all_listed(core::iter::empty(), &short));
        let long: Vec<u16> = (0..100).rev().collect();
        assert!(all_listed([0u16, 50, 99].into_iter(), &long));
        assert!(!all_listed([0u16, 100].into_iter(), &long));
    }

    /// The shape of a hostile leaf: 60,000 distinct extension types
    /// against a capabilities list of 350,000 repeats of an unused type
    /// followed by those 60,000. Every type is found, and one more is
    /// not, at a cost linearithmic in the lists rather than their
    /// product, which would be some 2e10 comparisons.
    #[test]
    fn a_long_capabilities_list_is_searched_as_a_set() {
        let wanted: Vec<ExtensionType> = (0..60_000u16).map(ExtensionType).collect();
        let mut caps = alloc::vec![ExtensionType(0xffff); 350_000];
        caps.extend(&wanted);
        assert!(all_listed(wanted.iter().copied(), &caps));
        assert!(!all_listed(
            wanted.iter().copied().chain([ExtensionType(0xfffe)]),
            &caps
        ));
    }
}
