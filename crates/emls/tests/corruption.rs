//! Corrupted input is refused without effect. Any change to the bytes of a
//! valid message makes a member refuse it and stay unchanged; a changed
//! protocol version is refused by members and hubs; a hub, which cannot
//! check confirmation tags, catches a changed one when given the
//! committer's GroupInfo; and a store whose tree size does not fit its
//! leaves is refused before anything is allocated for it.
//!
//! The version and confirmation-tag cases were found by fuzzing.

extern crate alloc;

mod common;

use common::{Member, commit, group_info, ops, three};
use emls::group::{CommitOptions, Group, NoPsks};
use emls::hub::HubGroup;
use emls::messages::{MlsMessage, MlsMessageBody, Proposal, ProtocolVersion, WireFormat};
use emls::registry::Registry;
use emls::state::{PartKey, Policy};
use emls::tree::{LeafIndex, NodeIndex};
use emls::{Check, Env, Error};
use emls_codec::{Encode, decode_exact};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;
use proptest::prelude::*;
use std::sync::OnceLock;

/// A group, and valid messages from Bob that Alice has not yet processed.
struct Fixture {
    /// The registry.
    registry: Registry,
    /// Alice, before processing `messages`.
    alice: Member,
    /// The encoded messages: proposals, commits and application data, as
    /// PublicMessages and PrivateMessages.
    messages: Vec<Vec<u8>>,
}

/// The test environment.
fn env(registry: &Registry) -> Env<'_> {
    Env {
        crypto: &RustCryptoProvider,
        registry,
        now: 1,
    }
}

/// Returns the fixture, building it once.
fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let registry = Registry::new();
        let env = env(&registry);
        let rng = &mut TestRng::new(51);
        let [alice, mut bob, _] = three(&env, rng);
        // Application data first: the helper persists Bob's store, which
        // the direct sends below leave behind.
        let mut messages = vec![
            common::send_app(&env, rng, &mut bob, b"data")
                .to_bytes()
                .expect("encodes"),
        ];
        for wire_format in [WireFormat::PUBLIC_MESSAGE, WireFormat::PRIVATE_MESSAGE] {
            let unsigned = bob
                .group
                .frame_proposal(
                    &env,
                    Proposal::Remove(LeafIndex(2)),
                    wire_format,
                    b"aad".to_vec(),
                )
                .expect("frames");
            let signature =
                emls_crypto::SuiteOps::sign(ops(), &bob.sig, &unsigned.request().content)
                    .expect("signs");
            let sent = bob
                .group
                .send(&env, rng, unsigned, signature, 8)
                .expect("sends");
            messages.push(sent.message.to_bytes().expect("encodes"));
            let step = bob
                .group
                .commit(
                    &env,
                    rng,
                    CommitOptions {
                        wire_format,
                        include_cached: false,
                        ..CommitOptions::default()
                    },
                    &NoPsks,
                )
                .expect("starts");
            let out = emls::step::drive(
                step,
                &env,
                rng,
                &emls::step::KeySigner {
                    ops: ops(),
                    key: &bob.sig,
                },
            )
            .expect("commits");
            messages.push(out.message.to_bytes().expect("encodes"));
        }
        Fixture {
            registry,
            alice,
            messages,
        }
    })
}

proptest! {
    /// Changing any byte of a valid message makes it undecodable or makes
    /// a member refuse it, leaving the group unchanged.
    #[test]
    fn corrupted_messages_are_refused(pick in 0usize..5, at in any::<usize>(), mask in 1u8..) {
        let f = fixture();
        let env = env(&f.registry);
        let seed = &f.messages[pick % f.messages.len()];
        let mut bytes = seed.clone();
        let at = at % bytes.len();
        bytes[at] ^= mask;
        if let Ok(message) = decode_exact::<MlsMessage>(&bytes) {
            let mut group = common::copy(&env, &f.alice.group);
            let result = group.process(&env, &message, &NoPsks);
            prop_assert!(result.is_err(), "byte {} of message {} changed and accepted", at, pick);
            prop_assert_eq!(&group, &f.alice.group);
        }
    }
}

/// A message whose protocol version was changed is refused by a member and
/// by a hub.
#[test]
fn changed_version_is_refused() {
    let f = fixture();
    let env = env(&f.registry);
    let mut message: MlsMessage = decode_exact(&f.messages[0]).expect("decodes");
    message.version = ProtocolVersion(0x6001);
    let mut group = common::copy(&env, &f.alice.group);
    assert_eq!(
        group.process(&env, &message, &NoPsks).expect_err("refused"),
        Error::Check(Check::Version)
    );
    let gi = group_info(&env, &f.alice, true);
    let (hub, _) = HubGroup::from_group_info(&env, &gi, None, Policy::default()).expect("follows");
    assert_eq!(
        hub.validate(&env, &message, None)
            .expect_err("refused")
            .clone(),
        Error::Check(Check::Version)
    );
}

/// A hub cannot check a commit's confirmation tag, so without the
/// committer's GroupInfo it accepts a commit whose tag was changed; given
/// the GroupInfo, it refuses it.
#[test]
fn hub_catches_a_changed_confirmation_tag_with_the_group_info() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(52);
    let [mut alice, _, _] = three(&env, rng);
    let gi = group_info(&env, &alice, true);
    let (hub, _) = HubGroup::from_group_info(&env, &gi, None, Policy::default()).expect("follows");
    let (mut message, _) = commit(&env, rng, &mut alice, CommitOptions::default());
    let next_gi = group_info(&env, &alice, false);
    let MlsMessageBody::PublicMessage(pm) = &mut message.body else {
        panic!("commits are public by default")
    };
    pm.auth
        .confirmation_tag
        .as_mut()
        .expect("a commit has a tag")[0] ^= 1;
    assert!(hub.validate(&env, &message, None).is_ok());
    assert_eq!(
        hub.validate(&env, &message, Some(&next_gi))
            .expect_err("refused"),
        Error::Check(Check::GroupInfoMismatch)
    );
}

/// A store whose tree lacks its rightmost leaf, so that its size does not
/// fit its leaves, is refused as corrupt.
#[test]
fn store_with_an_ill_fitting_tree_is_refused() {
    let f = fixture();
    let mut store = f.alice.store.clone();
    store.remove(&PartKey::TreeNode(NodeIndex(4)));
    let err = Group::from_parts(store.iter().map(|(k, v)| (k, v.as_slice())), &f.registry)
        .expect_err("refused");
    assert!(matches!(err, Error::CorruptState(_)), "{err:?}");
}

/// A store that lost its current epoch's part, or any one part of a kept
/// epoch's secret tree, is refused as corrupt when loaded, instead of
/// loading a group that panics on first use.
#[test]
fn store_missing_epoch_parts_is_refused() {
    let f = fixture();
    let load = |store: &alloc::collections::BTreeMap<PartKey, Vec<u8>>| {
        Group::from_parts(store.iter().map(|(k, v)| (k, v.as_slice())), &f.registry)
    };
    load(&f.alice.store).expect("the intact store loads");
    let epoch = f.alice.group.state().epoch();
    let removable = f.alice.store.keys().filter(|k| match k {
        PartKey::Epoch(e) => *e == epoch,
        PartKey::SecretTreeNode(..) => true,
        _ => false,
    });
    let mut checked = 0;
    for key in removable {
        let mut store = f.alice.store.clone();
        store.remove(key);
        let err = load(&store).expect_err("refused");
        assert!(matches!(err, Error::CorruptState(_)), "{key:?}: {err:?}");
        checked += 1;
    }
    assert!(checked > 1, "the fixture has secret-tree nodes");
}

/// A store whose current epoch's secret tree is smaller than the group,
/// leaving out the member's own leaf, is refused as corrupt when loaded,
/// even when every leaf it still holds has its ratchets.
#[test]
fn store_with_a_shrunk_secret_tree_is_refused() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(52);
    let [mut alice, mut bob, _] = three(&env, rng);
    let data = common::send_app(&env, rng, &mut alice, b"data");
    common::deliver(&env, &mut bob, &data);
    let epoch = bob.group.state().epoch();
    let part = bob
        .store
        .get_mut(&PartKey::Epoch(epoch))
        .expect("the current epoch");
    // The secret tree's leaf count, a u32 after the format byte, set to
    // one: Alice's leaf alone, whose ratchets Bob holds.
    part[1..5].copy_from_slice(&1u32.to_be_bytes());
    let err = Group::from_parts(bob.store.iter().map(|(k, v)| (k, v.as_slice())), &registry)
        .expect_err("refused");
    assert_eq!(
        err,
        Error::CorruptState("a current epoch whose secret tree is not the group's size")
    );
}

/// A store whose tree lost the member's own leaf is refused as corrupt
/// when loaded.
#[test]
fn store_without_its_own_leaf_is_refused() {
    let f = fixture();
    let mut store = f.alice.store.clone();
    store.remove(&PartKey::TreeNode(NodeIndex(0)));
    let err = Group::from_parts(store.iter().map(|(k, v)| (k, v.as_slice())), &f.registry)
        .expect_err("refused");
    assert_eq!(err, Error::CorruptState("a blank own leaf"));
}
