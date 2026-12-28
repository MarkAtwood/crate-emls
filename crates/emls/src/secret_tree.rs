//! The secret tree and sender ratchets (RFC 9420 §9).
//!
//! The tree is held sparsely: only the node secrets not yet consumed, and
//! the ratchets of senders seen so far. Looking up a key does not change
//! the tree. It returns the key with a [`SecretTreeUpdate`] describing the
//! entries that change, and the caller applies the update only once the key
//! has decrypted (or will encrypt) a message. A forged message therefore
//! never advances a ratchet, and the update names exactly the entries to
//! rewrite or erase: one sender's ratchet, plus the tree nodes on that
//! sender's path the first time it is seen in the epoch.

use crate::tree::{LeafIndex, NodeIndex, TreeSize};
use crate::vec_map::VecMap;
use alloc::{boxed::Box, vec::Vec};
use emls_codec::{Decode, DecodeError, Encode, EncodeError, Reader, Writer};
use emls_crypto::{
    CryptoError, Secret, SuiteOps,
    labeled::{derive_tree_secret, expand_with_label},
};

/// Which of a sender's two ratchets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RatchetKind {
    /// Protects proposals and commits.
    Handshake,
    /// Protects application messages.
    Application,
}

/// Limits on out-of-order decryption, chosen by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RatchetConfig {
    /// How many generations below the newest one received keep their keys,
    /// so late messages can still be decrypted. Each kept key is persisted
    /// until it is used or falls out of the window. A transport that
    /// reorders more than this, such as a fan-out through several relays,
    /// needs a larger value; messages it loses are refused with
    /// [`SecretTreeError::GenerationTooOld`].
    pub out_of_order_tolerance: u32,
    /// How far ahead of the next expected generation a message may be.
    pub maximum_forward_distance: u32,
}

impl RatchetConfig {
    /// The limits, both given. [`Self::default`] is not a `const fn`, so
    /// this is how a `const` item names a configuration; elsewhere prefer
    /// [`Self::default`] with the `with_` methods, which keeps working
    /// when a later version adds a field.
    #[must_use]
    pub const fn new(out_of_order_tolerance: u32, maximum_forward_distance: u32) -> Self {
        Self {
            out_of_order_tolerance,
            maximum_forward_distance,
        }
    }

    /// Sets [`Self::out_of_order_tolerance`], how many generations below
    /// the newest one received keep their keys, so late messages can still
    /// be decrypted.
    #[must_use]
    pub const fn with_out_of_order_tolerance(mut self, out_of_order_tolerance: u32) -> Self {
        self.out_of_order_tolerance = out_of_order_tolerance;
        self
    }

    /// Sets [`Self::maximum_forward_distance`], how far ahead of the next
    /// expected generation a message may be.
    #[must_use]
    pub const fn with_maximum_forward_distance(mut self, maximum_forward_distance: u32) -> Self {
        self.maximum_forward_distance = maximum_forward_distance;
        self
    }
}

impl Default for RatchetConfig {
    /// Keeps 5 generations for late messages and accepts messages up to
    /// 1000 generations ahead.
    fn default() -> Self {
        Self {
            out_of_order_tolerance: 5,
            maximum_forward_distance: 1000,
        }
    }
}

/// Why a key could not be produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SecretTreeError {
    /// The leaf is outside the tree.
    #[error("leaf {0:?} is outside the tree")]
    LeafOutOfRange(LeafIndex),
    /// The generation's key was already used: a replay. A member's own
    /// message come back to it fails the same lookup, and
    /// [`Group::process`](crate::group::Group::process) tells the two
    /// apart by the sender data and reports the own copy as
    /// [`Received::OwnMessage`](crate::group::Received::OwnMessage)
    /// instead of this error.
    #[error("generation {0} was already used")]
    GenerationConsumed(u32),
    /// The generation is older than the out-of-order tolerance keeps keys
    /// for, so its key was discarded unused; a larger tolerance would
    /// have kept it. Judged with the current tolerance, so a tolerance
    /// changed since may misjudge one near the edge.
    #[error("generation {0} is older than the out-of-order tolerance")]
    GenerationTooOld(u32),
    /// The generation is further ahead than the configured maximum.
    #[error("generation {0} is too far ahead")]
    GenerationTooFar(u32),
    /// The ratchet has reached the largest generation.
    #[error("the ratchet is exhausted")]
    Exhausted,
    /// A key derivation failed.
    #[error("key derivation failed")]
    Crypto(#[source] CryptoError),
}

impl From<CryptoError> for SecretTreeError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

/// An AEAD key and nonce for one generation of a ratchet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyNonce {
    /// The generation the key belongs to.
    pub generation: u32,
    /// The AEAD key.
    pub key: Secret,
    /// The AEAD nonce, before the reuse guard is applied.
    pub nonce: Secret,
}

impl Encode for KeyNonce {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.u32(self.generation);
        self.key.encode(w)?;
        self.nonce.encode(w)
    }
}

impl Decode for KeyNonce {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            generation: r.u32()?,
            key: Secret::decode(r)?,
            nonce: Secret::decode(r)?,
        })
    }
}

/// One sender ratchet: the secret for its next generation and the keys kept
/// for late messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SenderRatchet {
    /// The generation `secret` produces next.
    next_generation: u32,
    /// `ratchet_secret_[next_generation]`.
    secret: Secret,
    /// Keys for earlier generations not yet received, by generation.
    kept: VecMap<u32, (Secret, Secret)>,
}

impl SenderRatchet {
    /// Returns a ratchet at generation 0.
    fn new(secret: Secret) -> Self {
        Self {
            next_generation: 0,
            secret,
            kept: VecMap::new(),
        }
    }

    /// Returns the next generation this ratchet will produce.
    #[must_use]
    pub const fn next_generation(&self) -> u32 {
        self.next_generation
    }

    /// Derives the key and nonce of the current generation and the secret
    /// of the next one.
    fn step(&self, ops: &dyn SuiteOps) -> Result<(KeyNonce, Secret), CryptoError> {
        let s = self.secret.as_bytes();
        let j = self.next_generation;
        let key = derive_tree_secret(ops, s, b"key", j, ops.aead_key_len())?;
        let nonce = derive_tree_secret(ops, s, b"nonce", j, ops.aead_nonce_len())?;
        let next = derive_tree_secret(ops, s, b"secret", j, ops.hash_len())?;
        Ok((
            KeyNonce {
                generation: j,
                key,
                nonce,
            },
            next,
        ))
    }

    /// Returns the key for `generation` as a receiver, with the ratchet as
    /// it must be afterwards.
    fn for_decrypt(
        mut self,
        ops: &dyn SuiteOps,
        generation: u32,
        config: RatchetConfig,
    ) -> Result<(KeyNonce, Self), SecretTreeError> {
        if generation < self.next_generation {
            // Advancing to generation g keeps the skipped generations from
            // g - tolerance on, so nothing below that is ever kept.
            let floor = (self.next_generation - 1).saturating_sub(config.out_of_order_tolerance);
            let (key, nonce) = self.kept.remove(&generation).ok_or(if generation < floor {
                SecretTreeError::GenerationTooOld(generation)
            } else {
                SecretTreeError::GenerationConsumed(generation)
            })?;
            return Ok((
                KeyNonce {
                    generation,
                    key,
                    nonce,
                },
                self,
            ));
        }
        if generation - self.next_generation > config.maximum_forward_distance {
            return Err(SecretTreeError::GenerationTooFar(generation));
        }
        let keep_from = generation.saturating_sub(config.out_of_order_tolerance);
        let mut after = self;
        loop {
            let (kn, next) = after.step(ops)?;
            after.secret = next;
            after.next_generation = kn
                .generation
                .checked_add(1)
                .ok_or(SecretTreeError::Exhausted)?;
            if kn.generation == generation {
                after.kept.retain(|&g, _| g >= keep_from);
                return Ok((kn, after));
            }
            if kn.generation >= keep_from {
                after.kept.insert(kn.generation, (kn.key, kn.nonce));
            }
        }
    }

    /// Returns the key for the next generation as a sender, with the
    /// ratchet as it must be afterwards.
    fn for_encrypt(self, ops: &dyn SuiteOps) -> Result<(KeyNonce, Self), SecretTreeError> {
        let (kn, next) = self.step(ops)?;
        let after = Self {
            next_generation: kn
                .generation
                .checked_add(1)
                .ok_or(SecretTreeError::Exhausted)?,
            secret: next,
            kept: self.kept,
        };
        Ok((kn, after))
    }
}

impl Encode for SenderRatchet {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.u32(self.next_generation);
        self.secret.encode(w)?;
        w.vector(|w| {
            for (g, (key, nonce)) in &self.kept {
                w.u32(*g);
                key.encode(w)?;
                nonce.encode(w)?;
            }
            Ok(())
        })
    }
}

impl Decode for SenderRatchet {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let next_generation = r.u32()?;
        let secret = Secret::decode(r)?;
        let kept = r.with_vector(|r| {
            let mut kept = VecMap::new();
            while !r.is_empty() {
                let g = r.u32()?;
                kept.insert(g, (Secret::decode(r)?, Secret::decode(r)?));
            }
            Ok(kept)
        })?;
        Ok(Self {
            next_generation,
            secret,
            kept,
        })
    }
}

impl RatchetKind {
    /// Returns the byte that encodes the kind in part keys.
    pub(crate) const fn code(self) -> u8 {
        match self {
            Self::Handshake => 0,
            Self::Application => 1,
        }
    }

    /// Returns the kind a part-key byte encodes.
    pub(crate) const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Handshake),
            1 => Some(Self::Application),
            _ => None,
        }
    }
}

impl SecretTreeUpdate {
    /// Returns the node secrets the update writes.
    pub(crate) fn set_nodes(&self) -> &[(NodeIndex, Secret)] {
        &self.set_nodes
    }

    /// Returns the node secrets the update erases.
    pub(crate) fn erased_nodes(&self) -> &[NodeIndex] {
        &self.erase_nodes
    }

    /// Returns the ratchets the update writes.
    pub(crate) fn set_ratchet_states(&self) -> &[(LeafIndex, RatchetKind, SenderRatchet)] {
        &self.set_ratchets
    }
}

/// An entry of the secret tree that an update writes or erases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum SecretTreePart {
    /// An underived node secret.
    Node(NodeIndex),
    /// One of a sender's ratchets.
    Ratchet(LeafIndex, RatchetKind),
}

/// The entries a key lookup changes, and the generation of the key it
/// returned; see the module documentation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SecretTreeUpdate {
    /// Node secrets consumed by deriving their children.
    erase_nodes: Vec<NodeIndex>,
    /// Node secrets newly derived and not yet consumed.
    set_nodes: Vec<(NodeIndex, Secret)>,
    /// Ratchets in their new state.
    set_ratchets: Vec<(LeafIndex, RatchetKind, SenderRatchet)>,
    /// The generation of the key the lookup returned; `None` for an
    /// update no lookup produced.
    generation: Option<u32>,
}

impl SecretTreeUpdate {
    /// Returns the generation of the key whose lookup produced this
    /// update, in its sender's ratchet; `None` for an empty update made
    /// with [`Default`], which no lookup produced.
    #[must_use]
    pub const fn generation(&self) -> Option<u32> {
        self.generation
    }

    /// Returns the parts the update writes and the parts it erases. The
    /// erased parts must be deleted from storage for forward secrecy.
    #[must_use]
    pub fn parts(&self) -> (Vec<SecretTreePart>, Vec<SecretTreePart>) {
        let put = self
            .set_nodes
            .iter()
            .map(|(n, _)| SecretTreePart::Node(*n))
            .chain(
                self.set_ratchets
                    .iter()
                    .map(|(l, k, _)| SecretTreePart::Ratchet(*l, *k)),
            )
            .collect();
        let erase = self
            .erase_nodes
            .iter()
            .map(|n| SecretTreePart::Node(*n))
            .collect();
        (put, erase)
    }
}

/// The secret tree of one epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretTree {
    /// The size of the ratchet tree it mirrors.
    size: TreeSize,
    /// Node secrets not yet consumed.
    nodes: VecMap<NodeIndex, Secret>,
    /// Sender ratchets, created when a leaf's secret is first consumed.
    /// Boxed, so that adding a sender to a large group's map shifts
    /// pointers rather than whole ratchets.
    ratchets: VecMap<(LeafIndex, RatchetKind), Box<SenderRatchet>>,
}

impl SecretTree {
    /// Returns the tree of an epoch whose `encryption_secret` is `root`.
    #[must_use]
    pub fn new(size: TreeSize, root: Secret) -> Self {
        let mut nodes = VecMap::new();
        nodes.insert(size.root(), root);
        Self {
            size,
            nodes,
            ratchets: VecMap::new(),
        }
    }

    /// Returns the tree size.
    #[must_use]
    pub const fn size(&self) -> TreeSize {
        self.size
    }

    /// Returns the underived node secrets.
    pub(crate) const fn nodes(&self) -> &VecMap<NodeIndex, Secret> {
        &self.nodes
    }

    /// Returns the sender ratchets.
    pub(crate) const fn ratchets(&self) -> &VecMap<(LeafIndex, RatchetKind), Box<SenderRatchet>> {
        &self.ratchets
    }

    /// Returns whether every leaf can produce both its ratchets: for each
    /// kind, the leaf's ratchet is kept, or a secret on its path is, from
    /// which the ratchet is derived. A tree loaded from parts that lost one
    /// would fail on the leaf's next message.
    pub(crate) fn is_complete(&self) -> bool {
        (0..self.size.leaves()).map(LeafIndex).all(|leaf| {
            let target = leaf.node();
            [RatchetKind::Handshake, RatchetKind::Application]
                .iter()
                .all(|kind| self.ratchets.contains_key(&(leaf, *kind)))
                || core::iter::once(target)
                    .chain(self.size.direct_path(target))
                    .any(|n| self.nodes.contains_key(&n))
        })
    }

    /// Rebuilds a tree from stored parts.
    pub(crate) const fn from_parts(
        size: TreeSize,
        nodes: VecMap<NodeIndex, Secret>,
        ratchets: VecMap<(LeafIndex, RatchetKind), Box<SenderRatchet>>,
    ) -> Self {
        Self {
            size,
            nodes,
            ratchets,
        }
    }

    /// Returns the key for `generation` of `leaf`'s `kind` ratchet, for
    /// decrypting a received message, and the update to apply once the
    /// message has decrypted.
    ///
    /// # Errors
    ///
    /// Returns a [`SecretTreeError`] if the leaf is outside the tree, the
    /// generation's key is gone or too far ahead, or derivation fails.
    pub fn decryption_key(
        &self,
        ops: &dyn SuiteOps,
        leaf: LeafIndex,
        kind: RatchetKind,
        generation: u32,
        config: RatchetConfig,
    ) -> Result<(KeyNonce, SecretTreeUpdate), SecretTreeError> {
        let mut update = SecretTreeUpdate::default();
        let ratchet = self.ratchet(ops, leaf, kind, &mut update)?;
        let (kn, after) = ratchet.for_decrypt(ops, generation, config)?;
        update.set_ratchet(leaf, kind, after);
        update.generation = Some(kn.generation);
        Ok((kn, update))
    }

    /// Returns the generation of the key [`Self::encryption_key`] would
    /// return for `leaf`'s `kind` ratchet, without deriving it: 0 for a
    /// ratchet not used yet. `None` if the leaf is outside the tree.
    #[must_use]
    pub fn next_generation(&self, leaf: LeafIndex, kind: RatchetKind) -> Option<u32> {
        if !self.size.contains_leaf(leaf) {
            return None;
        }
        Some(
            self.ratchets
                .get(&(leaf, kind))
                .map_or(0, |r| r.next_generation()),
        )
    }

    /// Returns the key for the next message `leaf` sends with its `kind`
    /// ratchet, and the update to apply when the message is sent.
    ///
    /// # Errors
    ///
    /// Returns a [`SecretTreeError`] if the leaf is outside the tree, the
    /// ratchet is exhausted, or derivation fails.
    pub fn encryption_key(
        &self,
        ops: &dyn SuiteOps,
        leaf: LeafIndex,
        kind: RatchetKind,
    ) -> Result<(KeyNonce, SecretTreeUpdate), SecretTreeError> {
        let mut update = SecretTreeUpdate::default();
        let ratchet = self.ratchet(ops, leaf, kind, &mut update)?;
        let (kn, after) = ratchet.for_encrypt(ops)?;
        update.set_ratchet(leaf, kind, after);
        update.generation = Some(kn.generation);
        Ok((kn, update))
    }

    /// Returns whether `update`, returned by [`Self::encryption_key`] on
    /// an earlier state of this tree, still applies to this one: nothing
    /// it consumes has been consumed since. A lookup that derived a leaf's
    /// secret erased the one node on the leaf's path that held it, so that
    /// node must still be held, which also means the leaf has no ratchets
    /// yet. A lookup on an existing ratchet must find it still at the
    /// generation the lookup returned. Applying an update that does not
    /// apply would roll ratchets back or restore consumed node secrets.
    pub(crate) fn admits(&self, update: &SecretTreeUpdate) -> bool {
        if update.erase_nodes.is_empty() {
            update.set_ratchets.iter().all(|(l, k, _)| {
                self.ratchets.get(&(*l, *k)).map(|r| r.next_generation()) == update.generation
            })
        } else {
            update
                .erase_nodes
                .iter()
                .all(|n| self.nodes.contains_key(n))
        }
    }

    /// Applies an update returned by a key lookup on this tree, moving
    /// its secrets in.
    pub fn apply(&mut self, update: SecretTreeUpdate) {
        for n in &update.erase_nodes {
            self.nodes.remove(n);
        }
        self.nodes.extend(update.set_nodes);
        for (l, k, r) in update.set_ratchets {
            match self.ratchets.get_mut(&(l, k)) {
                Some(kept) => **kept = r,
                None => {
                    self.ratchets.insert((l, k), Box::new(r));
                }
            }
        }
    }

    /// Returns a copy of the tree in which `leaf`'s `kind` ratchet holds
    /// `keys` again, as keys kept for late messages, so that messages they
    /// protected decrypt once more; `None` if the ratchet has not been
    /// used. The copy is for one decryption and is never stored: a member
    /// decrypts the echo of a commit it sent, whose key sending consumed.
    pub(crate) fn with_restored_keys<'k>(
        &self,
        leaf: LeafIndex,
        kind: RatchetKind,
        keys: impl IntoIterator<Item = &'k KeyNonce>,
    ) -> Option<Self> {
        let mut copy = self.clone();
        let ratchet = copy.ratchets.get_mut(&(leaf, kind))?;
        for kn in keys {
            ratchet
                .kept
                .insert(kn.generation, (kn.key.clone(), kn.nonce.clone()));
        }
        Some(copy)
    }

    /// Returns the current state of `leaf`'s `kind` ratchet, deriving it
    /// down the tree into `update` if this is the leaf's first use.
    fn ratchet(
        &self,
        ops: &dyn SuiteOps,
        leaf: LeafIndex,
        kind: RatchetKind,
        update: &mut SecretTreeUpdate,
    ) -> Result<SenderRatchet, SecretTreeError> {
        if !self.size.contains_leaf(leaf) {
            return Err(SecretTreeError::LeafOutOfRange(leaf));
        }
        if let Some(r) = self.ratchets.get(&(leaf, kind)) {
            return Ok(SenderRatchet::clone(r));
        }
        // The leaf has not been used yet, so exactly one node on its path
        // from the root still holds a secret: the lowest one derived so far.
        let target = leaf.node();
        let mut at = core::iter::once(target)
            .chain(self.size.direct_path(target))
            .find(|n| self.nodes.contains_key(n))
            .expect("an unused leaf has an underived secret on its path");
        let mut secret = self.nodes[&at].clone();
        // Only the starting node is stored; the nodes below it on the path
        // are derived here and consumed at once, so they are never written.
        update.erase_nodes.push(at);
        while at != target {
            let (left, right) = (at.left(), at.right());
            let (left, right) = left.zip(right).expect("a node above a leaf is a parent");
            let s = secret.as_bytes();
            let l = expand_with_label(ops, s, b"tree", b"left", ops.hash_len())?;
            let r = expand_with_label(ops, s, b"tree", b"right", ops.hash_len())?;
            let (next, other, other_secret, next_secret) = if left.covers(target) {
                (left, right, r, l)
            } else {
                (right, left, l, r)
            };
            update.set_nodes.push((other, other_secret));
            at = next;
            secret = next_secret;
        }
        let s = secret.as_bytes();
        let handshake = SenderRatchet::new(expand_with_label(
            ops,
            s,
            b"handshake",
            &[],
            ops.hash_len(),
        )?);
        let application = SenderRatchet::new(expand_with_label(
            ops,
            s,
            b"application",
            &[],
            ops.hash_len(),
        )?);
        let (mine, other_kind, other) = match kind {
            RatchetKind::Handshake => (handshake, RatchetKind::Application, application),
            RatchetKind::Application => (application, RatchetKind::Handshake, handshake),
        };
        update.set_ratchet(leaf, other_kind, other);
        Ok(mine)
    }
}

impl SecretTreeUpdate {
    /// Records `ratchet` as the new state of `leaf`'s `kind` ratchet.
    fn set_ratchet(&mut self, leaf: LeafIndex, kind: RatchetKind, ratchet: SenderRatchet) {
        self.set_ratchets
            .retain(|(l, k, _)| (*l, *k) != (leaf, kind));
        self.set_ratchets.push((leaf, kind, ratchet));
    }
}

/// The key and nonce that protect a `PrivateMessage`'s `SenderData`
/// (RFC 9420 §6.3.2), sampled from the first `Nh` bytes of the content
/// ciphertext.
///
/// # Errors
///
/// Returns a [`CryptoError`] if a KDF step rejects its input.
pub fn sender_data_key_nonce(
    ops: &dyn SuiteOps,
    sender_data_secret: &[u8],
    ciphertext: &[u8],
) -> Result<(Secret, Secret), CryptoError> {
    let sample = &ciphertext[..ciphertext.len().min(ops.hash_len())];
    Ok((
        expand_with_label(ops, sender_data_secret, b"key", sample, ops.aead_key_len())?,
        expand_with_label(
            ops,
            sender_data_secret,
            b"nonce",
            sample,
            ops.aead_nonce_len(),
        )?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::CipherSuite;
    use emls_crypto::CryptoProvider;
    use emls_crypto_rustcrypto::RustCryptoProvider;

    /// A ratchet whose next generation is `next_generation`.
    fn at(next_generation: u32) -> SenderRatchet {
        SenderRatchet {
            next_generation,
            secret: Secret::new(alloc::vec![7; 32]),
            kept: VecMap::new(),
        }
    }

    /// RFC 9420 §15.2: a sender does not exceed the AEAD bounds of an
    /// epoch, so a ratchet gives each generation one key and stops at the
    /// largest. Generation `u32::MAX - 1` is the last a sender can use;
    /// past it, sending and receiving generation `u32::MAX` are refused
    /// with `Exhausted`.
    #[test]
    fn the_ratchet_stops_at_the_largest_generation() {
        let ops = RustCryptoProvider
            .suite(CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519)
            .expect("the backend implements the mandatory-to-implement suite");
        let (kn, after) = at(u32::MAX - 1)
            .for_encrypt(ops)
            .expect("one generation is left");
        assert_eq!(kn.generation, u32::MAX - 1);
        assert_eq!(after.next_generation(), u32::MAX);
        assert_eq!(
            after.clone().for_encrypt(ops).unwrap_err(),
            SecretTreeError::Exhausted
        );
        assert_eq!(
            after
                .for_decrypt(ops, u32::MAX, RatchetConfig::default())
                .unwrap_err(),
            SecretTreeError::Exhausted
        );
    }
}
