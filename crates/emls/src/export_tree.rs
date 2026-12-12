//! The exporter tree of draft-ietf-mls-extensions §4.4: a forward-secure
//! exporter giving each application component one secret per epoch.
//!
//! The tree has the secret tree's shape and derivation (RFC 9420 §9) with
//! 2^16 leaves, one per component ID, and the epoch's
//! `application_export_secret` at its root. Only a frontier of underived
//! nodes is kept: exporting a component's secret removes the node above
//! its leaf, keeps the siblings of the path below it, and keeps nothing of
//! the leaf, so the secret cannot be exported again.

use emls_codec::{Decode, DecodeError, Reader};
use emls_crypto::{Secret, SuiteOps, labeled::expand_with_label};

use crate::error::{Check, Result};
use crate::vec_map::VecMap;

/// The depth of the tree's leaves: one level per bit of a component ID.
const DEPTH: u8 = 16;

/// A node of the tree: its depth below the root and the top `depth` bits
/// of the component IDs below it, right-aligned. The root is `(0, 0)`, and
/// component `c`'s leaf is `(16, c)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExportNode {
    /// The node's depth, from 0 (the root) to 16 (a leaf).
    pub depth: u8,
    /// The bits of the path from the root to the node.
    pub prefix: u16,
}

impl ExportNode {
    /// The root.
    const ROOT: Self = Self {
        depth: 0,
        prefix: 0,
    };

    /// The node at `depth` above component `component_id`'s leaf.
    const fn above(component_id: u16, depth: u8) -> Self {
        let prefix = if depth == 0 {
            0
        } else {
            component_id >> (DEPTH - depth)
        };
        Self { depth, prefix }
    }

    /// Whether the node is one the tree can hold.
    pub(crate) const fn is_valid(self) -> bool {
        self.depth <= DEPTH && (self.depth == DEPTH || (self.prefix as u32) < (1u32 << self.depth))
    }
}

impl Decode for ExportNode {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        let at = r.clone();
        let node = Self {
            depth: r.u8()?,
            prefix: r.u16()?,
        };
        if node.is_valid() {
            Ok(node)
        } else {
            Err(at.invalid("exporter tree node"))
        }
    }
}

/// An epoch's exporter tree: its underived nodes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExportTree {
    /// The underived nodes and their secrets.
    nodes: VecMap<ExportNode, Secret>,
}

impl ExportTree {
    /// A tree with `application_export_secret` at its root.
    pub(crate) fn new(application_export_secret: Secret) -> Self {
        Self {
            nodes: VecMap::from([(ExportNode::ROOT, application_export_secret)]),
        }
    }

    /// Rebuilds a tree from its stored nodes.
    pub(crate) const fn from_nodes(nodes: VecMap<ExportNode, Secret>) -> Self {
        Self { nodes }
    }

    /// The underived nodes, as stored.
    pub(crate) const fn nodes(&self) -> &VecMap<ExportNode, Secret> {
        &self.nodes
    }

    /// Returns component `component_id`'s secret,
    /// `SafeExportSecret(ComponentID)`, and consumes it: the nodes above it
    /// are replaced by the siblings of its path.
    ///
    /// # Errors
    ///
    /// Returns [`Check::SafeExportConsumed`] if the component's secret was
    /// already exported, and [`crate::Error::Crypto`] if a derivation
    /// fails.
    pub(crate) fn export(&mut self, ops: &dyn SuiteOps, component_id: u16) -> Result<Secret> {
        let (mut depth, mut secret) = (0..=DEPTH)
            .find_map(|d| {
                self.nodes
                    .remove(&ExportNode::above(component_id, d))
                    .map(|s| (d, s))
            })
            .ok_or(Check::SafeExportConsumed)?;
        while depth < DEPTH {
            let s = secret.as_bytes();
            let left = expand_with_label(ops, s, b"tree", b"left", ops.hash_len())?;
            let right = expand_with_label(ops, s, b"tree", b"right", ops.hash_len())?;
            let here = ExportNode::above(component_id, depth);
            let go_right = (component_id >> (DEPTH - depth - 1)) & 1 == 1;
            let (next, other) = if go_right {
                (right, left)
            } else {
                (left, right)
            };
            self.nodes.insert(
                ExportNode {
                    depth: depth + 1,
                    prefix: (here.prefix << 1) | u16::from(!go_right),
                },
                other,
            );
            secret = next;
            depth += 1;
        }
        Ok(secret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use emls_crypto::CryptoProvider;
    use emls_crypto_rustcrypto::RustCryptoProvider;

    /// The suite 1 operations.
    fn ops() -> &'static dyn SuiteOps {
        RustCryptoProvider
            .suite(crate::messages::CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519)
            .expect("suite 1 is implemented")
    }

    /// Derives component `c`'s secret from `root` by walking the full
    /// tree, as the secret tree would, without the frontier.
    fn reference(root: &[u8], c: u16) -> Secret {
        let ops = ops();
        let mut secret = Secret::from(root.to_vec());
        for bit in (0..16).rev() {
            let side: &[u8] = if (c >> bit) & 1 == 1 {
                b"right"
            } else {
                b"left"
            };
            secret = expand_with_label(ops, secret.as_bytes(), b"tree", side, 32).unwrap();
        }
        secret
    }

    /// Each component's secret is the leaf the secret tree's derivation
    /// reaches by the bits of its ID, whatever the order of exports; the
    /// kept nodes are all inside the tree, none of them an exported leaf;
    /// and a second export of a component is refused.
    #[test]
    fn exports_follow_the_tree_and_are_consumed() {
        let root = [5u8; 32];
        let mut tree = ExportTree::new(Secret::from(root.to_vec()));
        for c in [0x8001, 0x0000, 0xffff, 0x8000, 0x1234] {
            assert_eq!(
                tree.export(ops(), c).unwrap(),
                reference(&root, c),
                "{c:#06x}"
            );
            assert!(tree.nodes().keys().all(|n| n.is_valid()));
        }
        assert_eq!(
            tree.export(ops(), 0x8001).unwrap_err(),
            crate::Error::Check(Check::SafeExportConsumed)
        );
        assert!(
            !tree.nodes().contains_key(&ExportNode::above(0x1234, 16)),
            "no exported leaf is kept"
        );
    }

    /// A node decodes only if its depth and prefix fit the tree.
    #[test]
    fn nodes_outside_the_tree_do_not_decode() {
        assert!(emls_codec::decode_exact::<ExportNode>(&[16, 0xff, 0xff]).is_ok());
        assert!(emls_codec::decode_exact::<ExportNode>(&[1, 0, 1]).is_ok());
        assert!(emls_codec::decode_exact::<ExportNode>(&[1, 0, 2]).is_err());
        assert!(emls_codec::decode_exact::<ExportNode>(&[17, 0, 0]).is_err());
    }
}
