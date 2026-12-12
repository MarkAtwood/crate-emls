//! A member sends an Update proposal (RFC 9420 §12.1.2) to change its leaf
//! between its own commits: a fresh encryption key, and optionally a new
//! credential, capabilities or extensions. The new leaf's private key is
//! persisted until another member's commit includes the Update, which
//! gives the member that leaf, or until the epoch ends without it. Every
//! step's changes rebuild the member's group from its store.

extern crate alloc;

mod common;

use common::{Member, agree, commit, credential, deliver, ops, send_app, three};
use emls::group::{CommitOptions, LeafChange, NoPsks, Received};
use emls::messages::{Capabilities, MlsMessage, WireFormat};
use emls::registry::Registry;
use emls::state::PartKey;
use emls::step::{KeySigner, drive};
use emls::tree::LeafIndex;
use emls::{Check, Env, Error};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// The test environment.
fn env(registry: &Registry) -> Env<'_> {
    Env {
        crypto: &RustCryptoProvider,
        registry,
        now: 1,
    }
}

/// Frames, signs and sends an Update proposal from `member` with `change`
/// in `wire_format`, and persists the send.
fn send_update(
    env: &Env<'_>,
    rng: &mut TestRng,
    member: &mut Member,
    change: LeafChange,
    wire_format: WireFormat,
) -> Result<MlsMessage, Error> {
    let signer = KeySigner {
        ops: ops(),
        key: &member.sig,
    };
    let step = member
        .group
        .frame_update(env, rng, change, wire_format, Vec::new())?;
    let unsigned = drive(step, env, rng, &signer)?;
    let signature = emls::step::Signer::sign(&signer, &unsigned.request().content)?;
    let sent = member.group.send(env, rng, unsigned, signature, 0)?;
    member.persist(&sent.changes, env.registry);
    Ok(sent.message)
}

/// Returns `member`'s own leaf's encryption key in its tree.
fn own_key(member: &Member, leaf: LeafIndex) -> Vec<u8> {
    member
        .group
        .state()
        .tree()
        .leaf(leaf)
        .expect("a member")
        .encryption_key
        .clone()
}

/// Bob updates his leaf with a new credential, in a PublicMessage and then
/// a PrivateMessage, in a group that [allows identity
/// changes](Registry::allow_identity_changes). Alice commits the first;
/// Bob takes the new leaf, follows the commit, and decrypts later commits
/// through the new leaf's key; his pending key is erased with the epoch.
#[test]
fn a_committed_update_gives_the_member_its_new_leaf() {
    let mut registry = Registry::new();
    registry.allow_identity_changes();
    let env = env(&registry);
    let rng = &mut TestRng::new(101);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let before = own_key(&bob, LeafIndex(1));
    let change = LeafChange {
        credential: Some(credential("bob@2")),
        ..LeafChange::default()
    };
    let update = send_update(&env, rng, &mut bob, change, WireFormat::PUBLIC_MESSAGE)
        .expect("Bob sends an Update");
    assert!(bob.store.contains_key(&PartKey::PendingUpdate));
    for m in [&mut alice, &mut carol] {
        assert!(matches!(
            deliver(&env, m, &update),
            Received::Proposal { .. }
        ));
    }

    let (message, _) = commit(&env, rng, &mut alice, CommitOptions::default());
    deliver(&env, &mut bob, &message);
    deliver(&env, &mut carol, &message);
    agree(&env, &[&alice, &bob, &carol]);
    let after = own_key(&bob, LeafIndex(1));
    assert_ne!(after, before);
    assert_eq!(
        bob.group
            .state()
            .tree()
            .leaf(LeafIndex(1))
            .expect("Bob")
            .credential,
        credential("bob@2")
    );
    assert!(!bob.store.contains_key(&PartKey::PendingUpdate));

    let private = send_update(
        &env,
        rng,
        &mut bob,
        LeafChange::default(),
        WireFormat::PRIVATE_MESSAGE,
    )
    .expect("Bob sends another");
    deliver(&env, &mut carol, &private);
    deliver(&env, &mut alice, &private);
    let (message, _) = commit(&env, rng, &mut carol, CommitOptions::default());
    deliver(&env, &mut alice, &message);
    deliver(&env, &mut bob, &message);
    agree(&env, &[&alice, &bob, &carol]);
    assert_ne!(own_key(&bob, LeafIndex(1)), after);

    let (message, _) = commit(&env, rng, &mut alice, CommitOptions::default());
    deliver(&env, &mut bob, &message);
    let data = send_app(&env, rng, &mut bob, b"after");
    assert!(matches!(
        deliver(&env, &mut alice, &data),
        Received::Application { .. }
    ));
}

/// By default a member keeps its identity (RFC 9420 §5.3.1): Bob cannot
/// send an Update renaming himself, and Alice refuses one that Bob sent
/// where renames are allowed, as she receives it, and then the commit of
/// it by Carol, who allows renames, keeping her group each time; Bob,
/// allowing renames, follows the commit. An Update with
/// fresh keys under Bob's own name is committed and followed by all.
#[test]
fn an_update_may_not_rename_by_default() {
    let registry = Registry::new();
    let env = env(&registry);
    let mut renamable = Registry::new();
    renamable.allow_identity_changes();
    let renamable = Env {
        registry: &renamable,
        ..env
    };
    let rng = &mut TestRng::new(104);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let rename = || LeafChange {
        credential: Some(credential("mallory")),
        ..LeafChange::default()
    };

    assert_eq!(
        send_update(&env, rng, &mut bob, rename(), WireFormat::PUBLIC_MESSAGE).unwrap_err(),
        Error::Check(Check::IdentityChanged)
    );
    let renaming = send_update(
        &renamable,
        rng,
        &mut bob,
        rename(),
        WireFormat::PUBLIC_MESSAGE,
    )
    .expect("allowed renames are sent");
    let before = common::copy(&env, &alice.group);
    assert_eq!(
        alice.group.process(&env, &renaming, &NoPsks).unwrap_err(),
        Error::Check(Check::IdentityChanged)
    );
    assert_eq!(alice.group, before);
    deliver(&renamable, &mut carol, &renaming);
    let (message, _) = commit(&renamable, rng, &mut carol, CommitOptions::default());
    assert_eq!(
        alice.group.process(&env, &message, &NoPsks).unwrap_err(),
        Error::Check(Check::UnknownProposal)
    );
    assert_eq!(alice.group, before);
    deliver(&renamable, &mut bob, &message);
    agree(&renamable, &[&bob, &carol]);
    assert_eq!(
        bob.group
            .state()
            .tree()
            .leaf(LeafIndex(1))
            .expect("Bob")
            .credential,
        credential("mallory")
    );

    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let before = own_key(&alice, LeafIndex(1));
    let fresh = send_update(
        &env,
        rng,
        &mut bob,
        LeafChange::default(),
        WireFormat::PUBLIC_MESSAGE,
    )
    .expect("Bob keeps his name");
    deliver(&env, &mut alice, &fresh);
    deliver(&env, &mut carol, &fresh);
    let (message, _) = commit(&env, rng, &mut alice, CommitOptions::default());
    deliver(&env, &mut bob, &message);
    deliver(&env, &mut carol, &message);
    agree(&env, &[&alice, &bob, &carol]);
    assert_ne!(own_key(&alice, LeafIndex(1)), before);
}

/// An Update the epoch ends without lapses: Bob's own commit cannot
/// include it (§12.2), so his commit leaves it out, his leaf gets the
/// commit's path key instead, and the pending key is erased.
#[test]
fn an_uncommitted_update_lapses() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(102);
    let [mut alice, mut bob, _] = three(&env, rng);
    let update = send_update(
        &env,
        rng,
        &mut bob,
        LeafChange::default(),
        WireFormat::PUBLIC_MESSAGE,
    )
    .expect("Bob sends an Update");
    deliver(&env, &mut alice, &update);
    let (message, _) = commit(&env, rng, &mut bob, CommitOptions::default());
    assert!(!bob.store.contains_key(&PartKey::PendingUpdate));
    assert!(matches!(
        deliver(&env, &mut alice, &message),
        Received::Commit { .. }
    ));
    agree(&env, &[&alice, &bob]);
}

/// An Update another member's commit leaves out lapses too: Alice never
/// received Bob's Update, so her commit does not include it; Bob follows
/// the commit, keeps his old leaf, and his pending key is erased.
#[test]
fn an_update_left_out_of_another_members_commit_lapses() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(103);
    let [mut alice, mut bob, _] = three(&env, rng);
    let before = own_key(&alice, LeafIndex(1));
    let _ = send_update(
        &env,
        rng,
        &mut bob,
        LeafChange::default(),
        WireFormat::PUBLIC_MESSAGE,
    )
    .expect("Bob sends an Update");
    assert!(bob.store.contains_key(&PartKey::PendingUpdate));
    let (message, _) = commit(&env, rng, &mut alice, CommitOptions::default());
    assert!(matches!(
        deliver(&env, &mut bob, &message),
        Received::Commit { .. }
    ));
    assert!(!bob.store.contains_key(&PartKey::PendingUpdate));
    assert_eq!(own_key(&bob, LeafIndex(1)), before);
    agree(&env, &[&alice, &bob]);
}

/// A leaf the group would refuse is refused before it is sent: capabilities
/// without the group's cipher suite fail the leaf checks, and nothing is
/// stored.
#[test]
fn an_invalid_leaf_is_not_sent() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(103);
    let [_, mut bob, _] = three(&env, rng);
    let mut capabilities: Capabilities = bob
        .group
        .state()
        .tree()
        .leaf(LeafIndex(1))
        .expect("Bob")
        .capabilities
        .clone();
    capabilities.cipher_suites.clear();
    let before = common::copy(&env, &bob.group);
    let change = LeafChange {
        capabilities: Some(capabilities),
        ..LeafChange::default()
    };
    assert!(matches!(
        send_update(&env, rng, &mut bob, change, WireFormat::PUBLIC_MESSAGE),
        Err(emls::Error::Tree(emls::tree::TreeError::Capability(
            emls::tree::LeafIndex(1)
        )))
    ));
    assert_eq!(bob.group, before);
}
