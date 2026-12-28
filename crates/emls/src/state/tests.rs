//! Tests of the state parts: applying the reported changes to stored parts
//! always rebuilds the state exactly.

use super::*;
use crate::messages::ProposalRef;
use crate::messages::{
    Capabilities, CipherSuite, Credential, Extensions, LeafNode, LeafNodeSourceData, ParentNode,
    ProtocolVersion,
};
use alloc::vec;
use emls_crypto::{CryptoProvider, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use proptest::prelude::*;

/// The MTI suite's operations.
fn ops() -> &'static dyn SuiteOps {
    RustCryptoProvider
        .suite(CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519)
        .expect("the backend implements the mandatory-to-implement suite")
}

/// A leaf whose fields are filled from `seed`; it is not validly signed,
/// which the state does not check.
fn leaf(seed: u8) -> LeafNode {
    LeafNode {
        encryption_key: alloc::vec![seed; 32],
        signature_key: alloc::vec![seed ^ 0xff; 32],
        credential: Credential::Basic {
            identity: alloc::vec![seed],
        },
        capabilities: Capabilities::default(),
        source: LeafNodeSourceData::Update,
        extensions: Extensions::default(),
        signature: alloc::vec![seed; 64],
    }
}

/// A secret filled with `seed`.
fn secret(seed: u8) -> Secret {
    Secret::new(alloc::vec![seed; 32])
}

/// Retained keys filled from `seed`.
fn keys(seed: u8) -> EpochKeys {
    EpochKeys {
        init_secret: Some(secret(seed)),
        sender_data_secret: secret(seed.wrapping_add(1)),
        membership_key: secret(seed.wrapping_add(2)),
        exporter_secret: secret(seed.wrapping_add(3)),
        resumption_psk: secret(seed.wrapping_add(4)),
        epoch_authenticator: secret(seed.wrapping_add(5)),
        external_secret: Some(secret(seed.wrapping_add(6))),
    }
}

/// A one-member state at epoch 0 holding leaf 0's private key.
fn initial() -> GroupState {
    let tree = PublicTree::with_first_leaf(leaf(0));
    let size = tree.size();
    let mut epochs = VecMap::new();
    epochs.insert(
        0,
        Box::new(EpochState {
            keys: keys(0),
            secret_tree: SecretTree::new(size, secret(9)),
            export_tree: crate::export_tree::ExportTree::new(secret(10)),
            context: None,
            signature_keys: PastSignatureKeys::default(),
            credentials: Some(PastCredentials::default()),
            ended: None,
        }),
    );
    GroupState {
        core: Core {
            context: GroupContext {
                version: ProtocolVersion::MLS10,
                cipher_suite: CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519,
                group_id: b"g".to_vec(),
                epoch: 0,
                tree_hash: alloc::vec![0; 32],
                confirmed_transcript_hash: Vec::new(),
                extensions: Extensions::default(),
            },
            tree_size: size,
            own_leaf: Some(LeafIndex(0)),
            interim_transcript_hash: Vec::new(),
            confirmation_tag: Vec::new(),
            policy: Policy::default(),
            reinit: None,
            forgotten: false,
        },
        tree,
        private: Some(PrivateTree::new(
            LeafIndex(0),
            HpkePrivateKey::new(alloc::vec![1; 32]),
        )),
        epochs,
        proposals: VecMap::new(),
        group_info: None,
        unmerged: Vec::new(),
        pending_updates: Vec::new(),
        verifying_keys: crate::state::VerifyingKeys::default(),
        version: 0,
    }
}

/// One change to a state, as an operation might make.
#[derive(Debug, Clone)]
enum Op {
    /// Add a member.
    Add(u8),
    /// Remove the member at a leaf, if there is one other than us.
    Remove(u32),
    /// Install a parent node somewhere in the tree.
    Parent(u32, u8),
    /// Use a sender ratchet of the current epoch.
    Key(u32, bool, u32),
    /// Start the next epoch, as [`advance_by`] makes it.
    Epoch(u8),
    /// Cache a proposal.
    Propose(u8),
    /// Drop a cached proposal.
    Unpropose(u8),
    /// Learn a private key for a parent node.
    Learn(u32, u8),
}

/// Generates operations.
fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        any::<u8>().prop_map(Op::Add),
        (0u32..8).prop_map(Op::Remove),
        (0u32..8, any::<u8>()).prop_map(|(i, s)| Op::Parent(i, s)),
        (0u32..8, any::<bool>(), 0u32..20).prop_map(|(l, h, g)| Op::Key(l, h, g)),
        any::<u8>().prop_map(Op::Epoch),
        any::<u8>().prop_map(Op::Propose),
        any::<u8>().prop_map(Op::Unpropose),
        (0u32..8, any::<u8>()).prop_map(|(i, s)| Op::Learn(i, s)),
    ]
}

/// Applies `op` to `state`. Ops that do not apply leave it unchanged.
fn apply(state: &mut GroupState, op: &Op) {
    let size = state.tree.size();
    match *op {
        Op::Add(s) => {
            if state.tree.add_leaf(leaf(s)).is_ok() {
                state.core.tree_size = state.tree.size();
            }
        }
        Op::Remove(l) => {
            if l != 0 && state.tree.remove_leaf(LeafIndex(l)).is_ok() {
                state.core.tree_size = state.tree.size();
                if let Some(p) = state.private.as_mut() {
                    p.prune(&state.tree);
                }
            }
        }
        Op::Parent(i, s) => {
            let node = NodeIndex(2 * i + 1);
            if size.contains(node) {
                let p = ParentNode {
                    encryption_key: alloc::vec![s; 32],
                    parent_hash: alloc::vec![s; 4],
                    unmerged_leaves: Vec::new(),
                };
                state
                    .tree
                    .set_node(node, Some(Node::Parent(alloc::boxed::Box::new(p))))
                    .expect("odd nodes are parents");
            }
        }
        Op::Key(l, handshake, g) => {
            let epoch = state.core.context.epoch;
            let current = state
                .epochs
                .get_mut(&epoch)
                .expect("the current epoch is kept");
            let kind = if handshake {
                RatchetKind::Handshake
            } else {
                RatchetKind::Application
            };
            if let Ok((_, u)) = current.secret_tree.decryption_key(
                ops(),
                LeafIndex(l),
                kind,
                g,
                RatchetConfig::default(),
            ) {
                current.secret_tree.apply(u);
            }
        }
        Op::Epoch(s) => advance_by(state, s).apply(state),
        Op::Propose(s) => {
            state.proposals.insert(
                ProposalRef(alloc::vec![s]),
                CachedProposal {
                    sender: Sender::Member(LeafIndex(0)),
                    proposal: Proposal::Remove(LeafIndex(u32::from(s))),
                    arrival: u32::from(s),
                },
            );
        }
        Op::Unpropose(s) => {
            state.proposals.remove(&[s][..]);
        }
        Op::Learn(i, s) => {
            let node = NodeIndex(2 * i + 1);
            if state.tree.parent(node).is_some() {
                let p = state
                    .private
                    .as_ref()
                    .expect("the test state is a member's");
                let mut path = p.path_keys().clone();
                path.insert(node, HpkePrivateKey::new(alloc::vec![s; 32]));
                state.private = Some(PrivateTree::from_parts(
                    p.leaf(),
                    p.leaf_key().clone(),
                    path,
                ));
            }
        }
    }
}

/// Returns a move of `state` to the next epoch, with secrets from `s`. An
/// odd `s` also adds a member, which changes the ending epoch's signature
/// keys, and has the member's own handshake key used, as protecting its
/// own commit does.
fn advance_by(state: &GroupState, s: u8) -> Advance {
    let mut core = state.core.clone();
    core.context.epoch += 1;
    core.interim_transcript_hash = alloc::vec![s; 32];
    let mut tree = state.tree.clone();
    let mut own_update = None;
    if s % 2 == 1 {
        if tree.add_leaf(leaf(s)).is_ok() {
            core.tree_size = tree.size();
        }
        own_update = state.epochs[&state.epoch()]
            .secret_tree
            .encryption_key(ops(), LeafIndex(0), RatchetKind::Handshake)
            .ok()
            .map(|(_, update)| update);
    }
    let mut private = state.private.clone().expect("the test state is a member's");
    private.prune(&tree);
    Advance {
        epoch: EpochState {
            keys: keys(s),
            secret_tree: SecretTree::new(tree.size(), secret(s)),
            export_tree: crate::export_tree::ExportTree::new(secret(s.wrapping_add(1))),
            context: None,
            signature_keys: PastSignatureKeys::default(),
            credentials: Some(PastCredentials::default()),
            ended: None,
        },
        ending_context: state.core.context.clone(),
        ending_signature_keys: PastSignatureKeys::between(&state.tree, &tree),
        ending_credentials: PastCredentials::between(&state.tree, &tree),
        own_update,
        now: u64::from(s) * 10,
        expired: state.expired_epochs(u64::from(s) * 10),
        core,
        tree,
        private,
    }
}

/// Rebuilds a state from a store of parts.
fn rebuild(store: &BTreeMap<PartKey, Bytes>) -> GroupState {
    GroupState::from_parts(
        store.iter().map(|(k, v)| (k, v.as_slice())),
        &Registry::new(),
    )
    .expect("stored parts rebuild")
}

/// RFC 9420 §9.2: once a member enters epoch n, "the init_secret of the
/// previous epoch n-1" is consumed and "MUST be deleted". After a move to
/// the next epoch, the ending epoch, which the member keeps as a past
/// epoch, holds no init secret, nor the external secret from which an
/// external commit's init secret could be derived again, both in the live
/// state and in the state rebuilt from the changes the move reports; the
/// new epoch holds its own, for the commit that ends it.
#[test]
fn a_move_to_the_next_epoch_deletes_the_ending_init_secret() {
    let mut state = initial();
    let mut store = BTreeMap::new();
    state
        .to_parts()
        .expect("the test state encodes")
        .apply_to(&mut store);
    let ending = state.epoch();
    assert!(state.epochs[&ending].keys.init_secret.is_some());
    advance_by(&state, 2)
        .changes(&state)
        .expect("the changes encode")
        .apply_to(&mut store);
    advance_by(&state, 2).apply(&mut state);
    for (what, s) in [("live", &state), ("rebuilt", &rebuild(&store))] {
        let past = s
            .epochs
            .get(&ending)
            .expect("the default policy keeps the ending epoch");
        assert!(past.keys.init_secret.is_none(), "{what}");
        assert!(past.keys.external_secret.is_none(), "{what}");
        let current = &s.epochs[&s.epoch()].keys;
        assert!(
            current.init_secret.is_some() && current.external_secret.is_some(),
            "{what}: the new epoch keeps its own"
        );
    }
}

/// A move into the largest epoch keeps the ending epoch under the
/// default policy: which epochs are kept is judged by subtraction, so the
/// count does not overflow next to the largest epoch.
#[test]
fn a_move_into_the_largest_epoch_keeps_the_ending_one() {
    let mut state = initial();
    let epoch = state.epochs.remove(&0).expect("the initial epoch");
    state.core.context.epoch = u64::MAX - 1;
    state.epochs.insert(u64::MAX - 1, epoch);
    let advance = advance_by(&state, 2);
    let changes = advance.changes(&state).expect("the changes encode");
    assert!(!changes.erase.contains(&PartKey::Epoch(u64::MAX - 1)));
    advance.apply(&mut state);
    assert_eq!(
        state.epochs.keys().copied().collect::<Vec<_>>(),
        [u64::MAX - 1, u64::MAX]
    );
}

/// RFC 9420 §9.2, for a member that rejoined by external commit: the
/// state it had before is adopted as past epochs, and its current epoch,
/// which another member's commit has since ended, keeps no init or
/// external secret.
/// The member's previous state is at epoch 2; its new state, at epoch 5,
/// keeps epochs 4 and 5. After the adoption, epoch 2 is a past epoch
/// without either, live and as rebuilt from the changes reported.
#[test]
fn adopted_epochs_keep_no_init_secret() {
    let mut previous = initial();
    for s in [2, 4] {
        advance_by(&previous, s).apply(&mut previous);
    }
    assert_eq!(previous.epoch(), 2);
    assert!(previous.epochs[&2].keys.init_secret.is_some());
    let mut state = initial();
    state.core.policy.past_epochs = 5;
    for s in [6, 8, 10, 12, 14] {
        advance_by(&state, s).apply(&mut state);
    }
    state.epochs.retain(|e, _| *e >= 4);
    let mut store = BTreeMap::new();
    state
        .to_parts()
        .expect("the test state encodes")
        .apply_to(&mut store);
    state
        .adopt_past_epochs(previous, 50)
        .expect("epoch 2 precedes the kept epochs")
        .apply_to(&mut store);
    for (what, s) in [("live", &state), ("rebuilt", &rebuild(&store))] {
        let adopted = s.epochs.get(&2).expect("the policy keeps epoch 2");
        assert!(adopted.keys.init_secret.is_none(), "{what}");
        assert!(adopted.keys.external_secret.is_none(), "{what}");
    }
}

proptest! {
    /// After any sequence of changes, a store that started from the full
    /// parts and applied each reported diff rebuilds the current state,
    /// and diffing a state against itself reports nothing.
    #[test]
    fn diffs_reproduce_the_state(ops in proptest::collection::vec(op(), 1..40)) {
        let mut state = initial();
        let mut store = BTreeMap::new();
        state.to_parts().unwrap().apply_to(&mut store);
        prop_assert_eq!(&rebuild(&store), &state);
        for op in &ops {
            let before = state.clone();
            apply(&mut state, op);
            let changes = before.diff(&state).unwrap();
            changes.apply_to(&mut store);
            prop_assert_eq!(&rebuild(&store), &state, "after {:?}", op);
            prop_assert!(state.diff(&state).unwrap().is_empty());
        }
    }

    /// The changes of a move to the next epoch, built without the new
    /// state, equal the diff of the whole state, whatever the state holds.
    #[test]
    fn advance_changes_match_diff(ops in proptest::collection::vec(op(), 1..40), s in any::<u8>()) {
        let mut state = initial();
        for op in &ops {
            apply(&mut state, op);
        }
        let advance = advance_by(&state, s);
        let mut fast = advance.changes(&state).unwrap();
        let mut after = state.clone();
        advance_by(&state, s).apply(&mut after);
        let mut slow = state.diff(&after).unwrap();
        for c in [&mut fast, &mut slow] {
            c.put.sort();
            c.erase.sort();
        }
        prop_assert_eq!(fast, slow);
    }

    /// The changes built directly from a secret-tree update equal the
    /// diff of the whole state.
    #[test]
    fn secret_tree_fast_path_matches_diff(uses in proptest::collection::vec((0u32..4, any::<bool>(), 0u32..10), 1..20)) {
        let mut state = initial();
        for s in 1..4 {
            apply(&mut state, &Op::Add(s));
        }
        apply(&mut state, &Op::Epoch(7));
        let epoch = state.epoch();
        for (l, handshake, g) in uses {
            let kind = if handshake { RatchetKind::Handshake } else { RatchetKind::Application };
            let tree = &state.epochs[&epoch].secret_tree;
            let Ok((_, update)) = tree.decryption_key(ops(), LeafIndex(l), kind, g, RatchetConfig::default()) else {
                continue;
            };
            let mut fast = secret_tree_changes(epoch, &update).unwrap();
            let before = state.clone();
            state.epochs.get_mut(&epoch).unwrap().secret_tree.apply(update);
            let mut slow = before.diff(&state).unwrap();
            for c in [&mut fast, &mut slow] {
                c.put.sort();
                c.erase.sort();
            }
            prop_assert_eq!(fast, slow);
        }
    }

    /// Encoded part keys decode to themselves and sort in key order.
    #[test]
    fn part_keys_round_trip_in_order(a in part_key(), b in part_key()) {
        prop_assert_eq!(PartKey::from_bytes(&a.to_bytes()).unwrap(), a.clone());
        prop_assert_eq!(a.cmp(&b), a.to_bytes().cmp(&b.to_bytes()));
    }
}

/// Generates part keys.
fn part_key() -> impl Strategy<Value = PartKey> {
    prop_oneof![
        Just(PartKey::Core),
        any::<u32>().prop_map(|n| PartKey::TreeNode(NodeIndex(n))),
        any::<u32>().prop_map(|n| PartKey::PrivatePath(NodeIndex(n))),
        any::<u64>().prop_map(PartKey::Epoch),
        (any::<u64>(), any::<u32>()).prop_map(|(e, n)| PartKey::SecretTreeNode(e, NodeIndex(n))),
        (any::<u64>(), any::<u32>(), any::<bool>()).prop_map(|(e, l, h)| PartKey::Ratchet(
            e,
            LeafIndex(l),
            if h {
                RatchetKind::Handshake
            } else {
                RatchetKind::Application
            }
        )),
        proptest::collection::vec(any::<u8>(), 0..8)
            .prop_map(|r| PartKey::Proposal(ProposalRef(r))),
        Just(PartKey::GroupInfo),
        Just(PartKey::UnmergedCommit),
        Just(PartKey::PendingUpdate),
        Just(PartKey::Version),
        (any::<u64>(), 0u8..=16, any::<u16>()).prop_map(|(e, depth, bits)| PartKey::ExportNode(
            e,
            crate::export_tree::ExportNode {
                depth,
                prefix: if depth == 0 { 0 } else { bits >> (16 - depth) },
            }
        )),
    ]
}

/// A part in an unknown format is refused rather than misread.
#[test]
fn unknown_part_format_is_refused() {
    let mut store = BTreeMap::new();
    initial().to_parts().unwrap().apply_to(&mut store);
    store.get_mut(&PartKey::Core).unwrap()[0] = PART_FORMAT + 1;
    let err = GroupState::from_parts(
        store.iter().map(|(k, v)| (k, v.as_slice())),
        &Registry::new(),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        Error::Decode(DecodeError {
            kind: DecodeErrorKind::Unsupported {
                what: "part format",
                ..
            },
            ..
        })
    ));
}

/// A member whose store holds a commit staged under part format 1, which
/// recorded the encrypted commit and its content, still follows the
/// commit's echo after an upgrade: the old record decodes, and the echo
/// is recognized by its bytes.
#[test]
fn a_format_1_staged_commit_is_followed() {
    use crate::group::{CommitOptions, CreateParams, Group, NoPsks, Received};
    use crate::messages::{Lifetime, MlsMessageBody, WireFormat};
    use crate::secret_tree::RatchetConfig;
    use crate::step::{KeySigner, drive};
    use crate::{Env, protect};
    use emls_test_vectors::TestRng;

    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(5);
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let signer = KeySigner {
        ops: ops(),
        key: &sig,
    };
    let step = Group::create(
        &env,
        rng,
        CreateParams::new(
            b"upgrade".to_vec(),
            CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519,
            Credential::Basic {
                identity: b"alice".to_vec(),
            },
            public,
            Lifetime {
                not_before: 0,
                not_after: crate::state::DEFAULT_MAX_LEAF_LIFETIME,
            },
        ),
    )
    .expect("creation starts");
    let created = drive(step, &env, rng, &signer).expect("creation completes");
    let mut group = created.group;
    let mut store = BTreeMap::new();
    created.changes.apply_to(&mut store);

    let options = CommitOptions {
        wire_format: WireFormat::PRIVATE_MESSAGE,
        ..CommitOptions::default()
    };
    let step = group
        .commit(&env, rng, options, &NoPsks)
        .expect("commit starts");
    let out = drive(step, &env, rng, &signer).expect("commit completes");
    // What format 1 recorded: the content, read before staging consumes
    // the key that protects it.
    let MlsMessageBody::PrivateMessage(pm) = &out.message.body else {
        panic!("a PrivateMessage commit")
    };
    let state = group.state();
    let current = &state.epochs[&state.epoch()];
    let (content, _) = protect::unprotect_private(
        ops(),
        pm,
        state.context(),
        &current.secret_tree,
        current.keys.sender_data_secret.as_bytes(),
        RatchetConfig::default(),
        &registry,
    )
    .expect("decrypts before staging");
    group
        .stage(&out.staged)
        .expect("same epoch")
        .apply_to(&mut store);
    let record = &group.state().unmerged[0];
    let mut w = Writer::new();
    w.u8(1);
    w.vector(|w| {
        record.confirmation_tag.encode(w)?;
        encode_seed(record.seed.as_ref(), w)?;
        w.u8(1);
        out.message.to_bytes()?.encode(w)?;
        content.encode(w)
    })
    .expect("encodes");
    store.insert(PartKey::UnmergedCommit, w.into_bytes());

    let mut restarted = Group::from_parts(store.iter().map(|(k, v)| (k, v.as_slice())), &registry)
        .expect("the store rebuilds");
    assert!(matches!(
        restarted.state().unmerged[0].echo,
        Some(Echo::Recorded(..))
    ));
    let (received, _) = restarted
        .process(&env, &out.message, &NoPsks)
        .expect("follows its own commit");
    assert!(matches!(received, Received::Commit { epoch: 1, .. }));
    let _ = group.merge(out.staged).expect("merges");
    assert_eq!(restarted, group);
}

/// A past epoch stored in part format 1, with every member's signature
/// key, still answers for its members after an upgrade: a leaf it names
/// has its key then, and a leaf it does not name was blank then, even if
/// the leaf is someone's now.
#[test]
fn a_format_1_past_epoch_keeps_its_signature_keys() {
    let mut state = initial();
    let ended = state.epoch();
    apply(&mut state, &Op::Epoch(2));
    apply(&mut state, &Op::Add(1));
    assert!(state.tree.leaf(LeafIndex(1)).is_some());
    let mut store = BTreeMap::new();
    state.to_parts().unwrap().apply_to(&mut store);

    // Format 1 ended the part with a vector of (leaf, key) for every
    // member; format 3 ends it with the change list's tag, an empty
    // vector, and the time the epoch ended, which format 1 lacks, and
    // format 6 with the credentials.
    let part = store.get_mut(&PartKey::Epoch(ended)).unwrap();
    assert_eq!(part[0], PART_FORMAT);
    strip_credentials(part, &state.epochs[&ended]);
    let mut end_time = vec![1];
    end_time.extend(20u64.to_be_bytes());
    assert_eq!(part.split_off(part.len() - 9), end_time);
    assert_eq!(part.split_off(part.len() - 2), [0, 0]);
    part[0] = 1;
    let old_key = alloc::vec![0xaa; 32];
    let mut w = Writer::new();
    w.vector(|w| {
        w.u32(0);
        old_key.encode(w)
    })
    .unwrap();
    part.extend(w.into_bytes());

    let rebuilt = rebuild(&store);
    assert_eq!(
        rebuilt.signature_key_in(ended, LeafIndex(0)),
        Some(old_key.as_slice())
    );
    assert_eq!(rebuilt.signature_key_in(ended, LeafIndex(1)), None);
    assert_eq!(
        rebuilt.signature_key_in(rebuilt.epoch(), LeafIndex(1)),
        Some(leaf(1).signature_key.as_slice())
    );
    assert_eq!(rebuilt.epochs[&ended].ended, None);
}

/// Removes from the end of `part`, an `Epoch` part in the current format,
/// the credentials of `epoch` that end it, as formats before 6 lacked
/// them.
///
/// # Panics
///
/// Panics if `part` does not end with them.
fn strip_credentials(part: &mut Vec<u8>, epoch: &EpochState) {
    let mut w = Writer::new();
    epoch.credentials.encode(&mut w).unwrap();
    let credentials = w.into_bytes();
    assert_eq!(part.split_off(part.len() - credentials.len()), credentials);
}

/// A past epoch keeps how its members' credentials differ from the next
/// epoch's, so the members of each kept epoch can be recovered: here
/// epochs 1 and 2 each add a member, and epoch 0 had only the first.
#[test]
fn each_kept_epoch_knows_its_members() {
    let mut state = initial();
    state.core.policy.past_epochs = 5;
    apply(&mut state, &Op::Epoch(1));
    apply(&mut state, &Op::Epoch(3));
    let members = |state: &GroupState, e| {
        state.credentials_in(e).map(|m| {
            m.iter()
                .map(|(l, c)| (*l, (*c).clone()))
                .collect::<Vec<_>>()
        })
    };
    let first = (LeafIndex(0), leaf(0).credential);
    let second = (LeafIndex(1), leaf(1).credential);
    let third = (LeafIndex(2), leaf(3).credential);
    assert_eq!(members(&state, 0), Some(vec![first.clone()]));
    assert_eq!(
        members(&state, 1),
        Some(vec![first.clone(), second.clone()])
    );
    assert_eq!(members(&state, 2), Some(vec![first, second, third]));
    assert_eq!(members(&state, 3), None);

    let mut store = BTreeMap::new();
    state.to_parts().unwrap().apply_to(&mut store);
    assert_eq!(rebuild(&store), state);
}

/// A past epoch stored before part format 6 kept no credentials, so
/// neither it nor an epoch before it knows its members, and a group
/// branched from them is refused rather than checked against the wrong
/// members. Later epochs still know theirs.
#[test]
fn a_format_5_past_epoch_does_not_know_its_members() {
    let mut state = initial();
    state.core.policy.past_epochs = 5;
    apply(&mut state, &Op::Epoch(1));
    apply(&mut state, &Op::Epoch(3));
    let mut store = BTreeMap::new();
    state.to_parts().unwrap().apply_to(&mut store);
    let part = store.get_mut(&PartKey::Epoch(1)).unwrap();
    strip_credentials(part, &state.epochs[&1]);
    part[0] = 5;

    let rebuilt = rebuild(&store);
    assert_eq!(rebuilt.epochs[&1].credentials, None);
    assert!(rebuilt.credentials_in(0).is_none());
    assert!(rebuilt.credentials_in(1).is_none());
    assert_eq!(rebuilt.credentials_in(2), state.credentials_in(2));
}

/// Rewrites `part`, `epoch`'s `Epoch` part in the current format, in part
/// format 6, which kept a plain external secret, here `external`, where
/// format 7 keeps an optional one.
///
/// # Panics
///
/// Panics if `part` does not hold `epoch`'s keys.
fn as_format_6(part: &mut Vec<u8>, epoch: &EpochState, external: &Secret) {
    let k = &epoch.keys;
    let mut w = Writer::new();
    w.u32(epoch.secret_tree.size().leaves());
    k.init_secret.encode(&mut w).unwrap();
    for s in [
        &k.sender_data_secret,
        &k.membership_key,
        &k.exporter_secret,
        &k.resumption_psk,
        &k.epoch_authenticator,
    ] {
        s.encode(&mut w).unwrap();
    }
    let at = 1 + w.into_bytes().len();
    let mut w = Writer::new();
    k.external_secret.encode(&mut w).unwrap();
    let optional = w.into_bytes();
    assert_eq!(part[at..at + optional.len()], optional);
    let mut w = Writer::new();
    external.encode(&mut w).unwrap();
    part.splice(at..at + optional.len(), w.into_bytes());
    part[0] = 6;
}

/// Before part format 7 every epoch's part held its external secret. Read
/// from that format, a past epoch drops it, since with the ExternalInit
/// of the commit that ended the epoch it would give the next epoch's init
/// secret again, and the current epoch keeps its own.
#[test]
fn a_format_6_past_epoch_drops_its_external_secret() {
    let mut state = initial();
    let past = state.epoch();
    apply(&mut state, &Op::Epoch(2));
    let current = state.epoch();
    assert_eq!(state.epochs[&past].keys.external_secret, None);
    let mut store = BTreeMap::new();
    state.to_parts().unwrap().apply_to(&mut store);
    let kept = state.epochs[&current].keys.external_secret.clone().unwrap();
    for (e, external) in [(past, secret(0x55)), (current, kept)] {
        let part = store.get_mut(&PartKey::Epoch(e)).unwrap();
        as_format_6(part, &state.epochs[&e], &external);
    }
    assert_eq!(rebuild(&store), state);
}

/// A past epoch stored in part format 2 has no recorded end, so no age
/// bound expires it on its own; it expires with the first later epoch
/// that outlives the bound. Epochs 0 and 1 end at times 10 and 30; with
/// epoch 0's part rewritten in format 2 and an age bound of 25, nothing
/// has expired at time 40, and both expire at time 60.
#[test]
fn a_past_epoch_without_an_end_expires_with_a_later_one() {
    let mut state = initial();
    state.core.policy.past_epochs = 5;
    state.core.policy.past_epoch_max_age = Some(25);
    apply(&mut state, &Op::Epoch(1));
    apply(&mut state, &Op::Epoch(3));
    assert_eq!(state.epochs[&0].ended, Some(10));
    assert_eq!(state.epochs[&1].ended, Some(30));
    let mut store = BTreeMap::new();
    state.to_parts().unwrap().apply_to(&mut store);
    let part = store.get_mut(&PartKey::Epoch(0)).unwrap();
    strip_credentials(part, &state.epochs[&0]);
    part.truncate(part.len() - 9);
    part[0] = 2;

    let mut rebuilt = rebuild(&store);
    assert_eq!(rebuilt.epochs[&0].ended, None);
    assert_eq!(rebuilt.expired_epochs(40), None);
    assert!(rebuilt.expire_past_epochs(40).unwrap().is_empty());
    assert_eq!(rebuilt.expired_epochs(60), Some(1));
    let changes = rebuilt.expire_past_epochs(60).unwrap();
    assert!(changes.erase.contains(&PartKey::Epoch(0)));
    assert!(changes.erase.contains(&PartKey::Epoch(1)));
    assert_eq!(rebuilt.epochs.keys().copied().collect::<Vec<_>>(), [2]);
}

/// A `Core` part stored in part format 1 or 2, whose policy ends with the
/// proposal cache bound, reads with the default maximum total leaf
/// lifetime and no past epoch age bound; format 3 keeps the policy's own.
#[test]
fn an_older_core_reads_with_the_default_lifetime_and_age_bounds() {
    let mut state = initial();
    state.core.policy.max_leaf_lifetime = 7;
    state.core.policy.past_epoch_max_age = Some(9);
    let mut store = BTreeMap::new();
    state.to_parts().unwrap().apply_to(&mut store);
    let policy = rebuild(&store).policy();
    assert_eq!(policy.max_leaf_lifetime, 7);
    assert_eq!(policy.past_epoch_max_age, Some(9));

    // The policy is followed by the optional ReInit, absent here: one 0.
    let part = store.get_mut(&PartKey::Core).unwrap();
    assert_eq!(part[0], PART_FORMAT);
    // Format 8 ends with the forgotten flag, false here; no earlier
    // format carries it.
    assert_eq!(part.pop(), Some(0));
    let end = part.len() - 1;
    assert_eq!(part[end], 0);
    // Format 5's member cap, absent here: one 0.
    assert_eq!(part.remove(end - 1), 0);
    let end = part.len() - 1;
    let mut format_3 = 7u64.to_be_bytes().to_vec();
    format_3.push(1);
    format_3.extend(9u64.to_be_bytes());
    let added: Vec<u8> = part.drain(end - 17..end).collect();
    assert_eq!(added, format_3);
    for format in [1, 2] {
        store.get_mut(&PartKey::Core).unwrap()[0] = format;
        let policy = rebuild(&store).policy();
        assert_eq!(policy.max_leaf_lifetime, DEFAULT_MAX_LEAF_LIFETIME);
        assert_eq!(policy.past_epoch_max_age, None);
        assert_eq!(policy.max_members, None);
    }
}

/// Forgetting drops exactly the two secrets that reach the next epoch,
/// the init secret and the external secret an external commit
/// encapsulates to, along with every private key. The epoch's message
/// secrets stay, so the member goes on reading and writing the epoch it
/// is in and can still check a PublicMessage commit's membership tag.
#[test]
fn forgetting_drops_the_reaching_secrets_and_keeps_the_message_secrets() {
    let mut state = initial();
    let epoch = state.epoch();
    let before = state.epochs[&epoch].keys.clone();
    assert!(before.init_secret.is_some());
    assert!(before.external_secret.is_some());
    assert!(state.private.is_some());

    let changes = state.forget_later_epochs().expect("forgetting encodes");

    let after = &state.epochs[&epoch].keys;
    assert!(after.init_secret.is_none());
    assert!(after.external_secret.is_none());
    assert_eq!(after.sender_data_secret, before.sender_data_secret);
    assert_eq!(after.membership_key, before.membership_key);
    assert_eq!(after.exporter_secret, before.exporter_secret);
    assert_eq!(after.resumption_psk, before.resumption_psk);
    assert_eq!(after.epoch_authenticator, before.epoch_authenticator);
    assert!(state.private.is_none());
    assert!(state.pending_updates.is_empty());
    assert!(state.forgotten());

    // The erasures name the member's own leaf key, and the epoch's part
    // is rewritten rather than left holding the secrets it had.
    assert!(
        changes
            .erase
            .contains(&PartKey::PrivatePath(LeafIndex(0).node()))
    );
    assert!(changes.put.iter().any(|(k, _)| *k == PartKey::Epoch(epoch)));

    // A store that held the full parts and then the erasures rebuilds a
    // state with no init secret: the written part carries none.
    let mut store = BTreeMap::new();
    initial().to_parts().unwrap().apply_to(&mut store);
    changes.apply_to(&mut store);
    let rebuilt = rebuild(&store);
    assert!(rebuilt.epochs[&epoch].keys.init_secret.is_none());
    assert!(rebuilt.epochs[&epoch].keys.external_secret.is_none());
    assert_eq!(
        rebuilt.epochs[&epoch].keys.membership_key,
        before.membership_key
    );
}

/// A `Core` part carries the forgotten flag from part format 8. A
/// forgotten member reads back forgotten and without private keys,
/// whose absence would otherwise be a corrupt store. A part stored in
/// format 7, which ends with the optional ReInit, has no such byte and
/// reads as a member that has not forgotten, as every member stored
/// before forgetting existed had not.
#[test]
fn the_forgotten_flag_reads_back_and_is_false_in_an_older_core() {
    let mut state = initial();
    // The whole state is written below, so the erasures this
    // returns are not needed on their own.
    let _ = state.forget_later_epochs().expect("forgetting encodes");
    let mut store = BTreeMap::new();
    state.to_parts().unwrap().apply_to(&mut store);
    assert_eq!(store.get(&PartKey::Core).unwrap().last(), Some(&1));
    let rebuilt = rebuild(&store);
    assert!(rebuilt.forgotten());
    assert!(rebuilt.private.is_none());

    let mut store = BTreeMap::new();
    initial().to_parts().unwrap().apply_to(&mut store);
    let part = store.get_mut(&PartKey::Core).unwrap();
    assert_eq!(part[0], PART_FORMAT);
    assert_eq!(part.pop(), Some(0));
    part[0] = 7;
    let rebuilt = rebuild(&store);
    assert!(!rebuilt.forgotten());
    assert!(rebuilt.private.is_some());
}

/// A store whose `Core` says the member has forgotten but that still
/// holds a private key is corrupt: forgetting erases every one, so the
/// two cannot both be true.
#[test]
fn private_keys_after_forgetting_are_refused() {
    let state = initial();
    let mut store = BTreeMap::new();
    state.to_parts().unwrap().apply_to(&mut store);
    let private = PartKey::PrivatePath(LeafIndex(0).node());
    assert!(store.contains_key(&private));

    let mut forgotten = initial();
    // The whole state is written below, so the erasures this
    // returns are not needed on their own.
    let _ = forgotten.forget_later_epochs().expect("forgetting encodes");
    let mut with_key = BTreeMap::new();
    forgotten.to_parts().unwrap().apply_to(&mut with_key);
    with_key.insert(private.clone(), store.remove(&private).unwrap());
    let error = GroupState::from_parts(
        with_key.iter().map(|(k, v)| (k, v.as_slice())),
        &Registry::new(),
    )
    .expect_err("a forgotten member holds no private key");
    assert!(
        matches!(error, Error::CorruptState("private keys after forgetting")),
        "{error:?}"
    );
}

/// A `Core` part keeps the policy's member cap in part format 5. One
/// stored in an earlier format, whose policy ends with the maximum past
/// epoch age, reads with no cap, as the group had none then.
#[test]
fn an_older_core_reads_without_a_member_cap() {
    let mut state = initial();
    state.core.policy.max_members = Some(2);
    let mut store = BTreeMap::new();
    state.to_parts().unwrap().apply_to(&mut store);
    assert_eq!(rebuild(&store).policy().max_members, Some(2));

    // The cap comes just before the optional ReInit, absent here: one 0.
    let part = store.get_mut(&PartKey::Core).unwrap();
    assert_eq!(part[0], PART_FORMAT);
    // Format 8's trailing forgotten flag, false here, which the older
    // formats this test reads back do not carry.
    assert_eq!(part.pop(), Some(0));
    let end = part.len() - 1;
    let mut format_5 = alloc::vec![1];
    format_5.extend(2u32.to_be_bytes());
    let added: Vec<u8> = part.drain(end - 5..end).collect();
    assert_eq!(added, format_5);
    // Formats 1 and 2 also lack format 3's fields; the test above reads
    // them without a cap too.
    for format in [3, 4] {
        store.get_mut(&PartKey::Core).unwrap()[0] = format;
        assert_eq!(rebuild(&store).policy().max_members, None);
    }
}

/// A cached proposal keeps its arrival number in part format 4, and the
/// next proposal to arrive gets a higher one. One stored in format 1, 2
/// or 3, which ends after the proposal, reads with arrival 0, as having
/// arrived before every proposal cached since.
#[test]
fn an_older_cached_proposal_reads_as_arrived_first() {
    let mut state = initial();
    apply(&mut state, &Op::Propose(5));
    let mut store = BTreeMap::new();
    state.to_parts().unwrap().apply_to(&mut store);
    let reference = ProposalRef(alloc::vec![5]);
    assert_eq!(rebuild(&store).proposals[&reference].arrival, 5);
    assert_eq!(rebuild(&store).next_arrival(), 6);

    let part = store
        .get_mut(&PartKey::Proposal(reference.clone()))
        .unwrap();
    assert_eq!(part[0], PART_FORMAT);
    let added: Vec<u8> = part.drain(part.len() - 4..).collect();
    assert_eq!(added, 5u32.to_be_bytes());
    for format in [1, 2, 3] {
        store
            .get_mut(&PartKey::Proposal(reference.clone()))
            .unwrap()[0] = format;
        let rebuilt = rebuild(&store);
        assert_eq!(rebuilt.proposals[&reference].arrival, 0);
        assert_eq!(rebuilt.next_arrival(), 1);
    }
}

/// A random source that draws from a [`TestRng`] and keeps a copy of every
/// buffer it fills, so a test can tell which secrets came from the caller.
///
/// [`TestRng`]: emls_test_vectors::TestRng
struct Recording {
    /// The source drawn from.
    inner: emls_test_vectors::TestRng,
    /// Each filled buffer, in the order filled.
    draws: Vec<Vec<u8>>,
}

impl emls_crypto::RandomSource for Recording {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), emls_crypto::RandomError> {
        self.inner.fill(buf)?;
        self.draws.push(buf.to_vec());
        Ok(())
    }
}

/// RFC 9420 §11: a new group's state at epoch 0 has the creator's group
/// ID and extensions, epoch 0, the tree hash of its one-leaf tree and an
/// empty confirmed transcript hash. Its epoch secret is a fresh
/// `KDF.Nh`-byte draw from the caller's random source, its confirmation
/// tag is the MAC of the empty confirmed transcript hash under that
/// epoch's confirmation key, and its interim transcript hash follows from
/// the empty hash and that tag. Two creations draw different epoch
/// secrets.
#[test]
fn a_new_group_starts_at_epoch_zero() {
    use crate::{
        Env,
        group::{CreateParams, Group},
        messages::{Extension, ExtensionType, Lifetime},
        registry::Registry,
        step::{KeySigner, drive},
    };
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let extensions = Extensions(vec![Extension {
        extension_type: ExtensionType::EXTERNAL_SENDERS,
        extension_data: vec![0],
    }]);
    let create = |seed: u64| {
        let mut rng = Recording {
            inner: emls_test_vectors::TestRng::new(seed),
            draws: Vec::new(),
        };
        let (sig, public) = ops().signature_key_pair(&mut rng).unwrap();
        let step = Group::create(
            &env,
            &mut rng,
            CreateParams {
                extensions: extensions.clone(),
                ..CreateParams::new(
                    b"created".to_vec(),
                    CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519,
                    Credential::Basic {
                        identity: b"alice".to_vec(),
                    },
                    public,
                    Lifetime {
                        not_before: 0,
                        not_after: crate::state::DEFAULT_MAX_LEAF_LIFETIME,
                    },
                )
            },
        )
        .unwrap();
        let signer = KeySigner {
            ops: ops(),
            key: &sig,
        };
        let created = drive(step, &env, &mut rng, &signer).unwrap();
        (created.group, rng.draws)
    };

    let (group, draws) = create(1);
    let state = group.state();
    let context = state.context();
    assert_eq!(context.group_id, b"created");
    assert_eq!(context.extensions, extensions);
    assert_eq!(context.epoch, 0);
    assert_eq!(state.tree.leaves().count(), 1);
    assert_eq!(context.tree_hash, state.tree.tree_hash(ops()).unwrap());
    assert!(context.confirmed_transcript_hash.is_empty());

    // The epoch secret is whichever caller draw reproduces the epoch's
    // retained secrets.
    let zero = || Secret::new(crate::schedule::zero_secret(ops()));
    let schedule = |draw: &Vec<u8>| {
        crate::schedule::from_epoch_secret(ops(), zero(), zero(), &Secret::new(draw.clone()))
            .unwrap()
    };
    let secrets = draws
        .iter()
        .filter(|d| d.len() == ops().hash_len())
        .map(schedule)
        .find(|s| s.epoch_authenticator.as_bytes() == group.epoch_authenticator())
        .expect("the epoch secret is a KDF.Nh-byte draw from the caller");
    let tag = crate::protect::confirmation_tag(ops(), secrets.confirmation_key.as_bytes(), &[]);
    assert_eq!(state.confirmation_tag(), tag.as_slice());
    assert_eq!(
        state.core.interim_transcript_hash,
        crate::protect::interim_transcript_hash(ops(), &[], &tag).unwrap()
    );

    let (other, _) = create(2);
    assert_ne!(other.epoch_authenticator(), group.epoch_authenticator());
}
