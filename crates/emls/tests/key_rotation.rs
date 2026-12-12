//! A member rotates its signature key (OpenMLS #2008, #2009): in an
//! Update proposal another member commits (RFC 9420 §12.1.2), or in its
//! own commit's UpdatePath (§12.4). The new leaf is signed by the new key,
//! which receivers verify it with (§7.3); the proposal or commit that
//! carries it is signed by the old key, the sender's key in the epoch it
//! is framed in (§6.1); a commit's Welcome GroupInfo is signed by the new
//! key, the signer's key in the new epoch (§12.4.3.1). Each
//! [`SignRequest`](emls::step::SignRequest) names the key it wants, and a
//! [`Keyring`] answers it. Messages of the old epoch still verify under
//! the old key, and those of the new epoch only under the new one, also
//! after the groups are rebuilt from their stores.

extern crate alloc;

mod common;

use alloc::collections::BTreeMap;
use common::{Member, agree, commit, credential, deliver, key_package, ops, send_app, three};
use core::cell::RefCell;
use emls::group::{CommitOptions, Group, JoinInput, LeafChange, NoPsks, Received};
use emls::hub::HubGroup;
use emls::messages::{MlsMessage, MlsMessageBody, Proposal, WireFormat};
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::{KeySigner, Keyring, SignRequest, Signer, Step, drive};
use emls::tree::{LeafIndex, TreeError};
use emls::{Check, Env, Error};
use emls_crypto::{CryptoError, SignaturePrivateKey};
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

/// Returns the signature key `member` holds for itself in its tree.
fn own_signature_key(member: &Member) -> Vec<u8> {
    member
        .group
        .state()
        .tree()
        .leaf(member.group.own_leaf())
        .expect("the member's leaf")
        .signature_key
        .clone()
}

/// A signer that records the key each request names, then answers it
/// with the signer it wraps.
struct Recording<'a> {
    /// The signer that answers.
    inner: &'a dyn Signer,
    /// The key each request named, in order.
    keys: RefCell<Vec<Vec<u8>>>,
}

impl Signer for Recording<'_> {
    fn sign(&self, content: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.inner.sign(content)
    }

    fn sign_request(&self, request: &SignRequest) -> Result<Vec<u8>, CryptoError> {
        self.keys.borrow_mut().push(request.public_key.clone());
        self.inner.sign_request(request)
    }
}

/// Sends a PrivateMessage Update from `member` rotating its signature key
/// to `new`, whose private key is `new_sig`, signing through a keyring;
/// returns the message and the key each request named, the proposal's
/// own request last. The member keeps signing with its old key until the
/// Update is committed.
fn send_rotating_update(
    env: &Env<'_>,
    rng: &mut TestRng,
    member: &mut Member,
    new: &[u8],
    new_sig: &SignaturePrivateKey,
) -> (MlsMessage, Vec<Vec<u8>>) {
    let old = own_signature_key(member);
    let old_sig = member.sig.clone();
    let old_signer = KeySigner {
        ops: ops(),
        key: &old_sig,
    };
    let new_signer = KeySigner {
        ops: ops(),
        key: new_sig,
    };
    let signers: [(&[u8], &dyn Signer); 2] = [(&old, &old_signer), (new, &new_signer)];
    let recording = Recording {
        inner: &Keyring { signers: &signers },
        keys: RefCell::new(Vec::new()),
    };
    let change = LeafChange {
        signature_key: Some(new.to_vec()),
        ..LeafChange::default()
    };
    let step = member
        .group
        .frame_update(env, rng, change, WireFormat::PRIVATE_MESSAGE, Vec::new())
        .expect("the Update frames");
    let unsigned = drive(step, env, rng, &recording).expect("the new leaf is signed");
    let signature = recording
        .sign_request(unsigned.request())
        .expect("the proposal is signed");
    let sent = member
        .group
        .send(env, rng, unsigned, signature, 0)
        .expect("the Update is sent");
    member.persist(&sent.changes, env.registry);
    (sent.message, recording.keys.into_inner())
}

/// Sends application data from `member` signed by `sig`, reporting
/// `reported` as the signer's key, so that `send` compares keys and does
/// not verify the signature: how a message signed by a key the group no
/// longer holds would reach receivers.
fn send_app_reporting(
    env: &Env<'_>,
    rng: &mut TestRng,
    member: &mut Member,
    sig: &SignaturePrivateKey,
    reported: &[u8],
) -> MlsMessage {
    let unsigned = member
        .group
        .frame_application(env, b"stale key".to_vec(), Vec::new())
        .expect("frames");
    let signature = ops().sign(sig, &unsigned.request().content).expect("signs");
    let response = emls::step::SignResponse {
        signature,
        public_key: Some(reported),
    };
    let sent = member
        .group
        .send(env, rng, unsigned, response, 0)
        .expect("a reported key equal to the leaf's is not verified");
    member.persist(&sent.changes, env.registry);
    sent.message
}

/// Rebuilds `member`'s group from its store, as after a restart.
fn reload(member: &mut Member, registry: &Registry) {
    member.group = Group::from_parts(
        member.store.iter().map(|(k, v)| (k, v.as_slice())),
        registry,
    )
    .expect("the store rebuilds");
}

/// Bob rotates his signature key in an Update that Alice commits. The new
/// leaf is signed by the new key and the proposal by the old one. A
/// message Bob sent before the Update still verifies for Carol after it,
/// under the old key, also once her group is rebuilt from her store.
/// After the commit Bob's own key is the new one: his messages signed by
/// it verify, his signature by the old key is refused as he sends it, and
/// a message signed by the old key that reaches the group anyway is
/// refused by Alice.
#[test]
fn an_update_rotates_the_signature_key() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(680);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let old = own_signature_key(&bob);
    let (new_sig, new) = ops().signature_key_pair(rng).expect("key generation");

    let late = send_app(&env, rng, &mut bob, b"before the commit");
    let (update, keys) = send_rotating_update(&env, rng, &mut bob, &new, &new_sig);
    assert_eq!(keys, [new.clone(), old.clone()]);
    let old_epoch = bob.group.state().epoch();
    for m in [&mut alice, &mut carol] {
        assert!(matches!(
            deliver(&env, m, &update),
            Received::Proposal { .. }
        ));
    }
    deliver(&env, &mut alice, &late);
    let (message, _) = commit(&env, rng, &mut alice, CommitOptions::default());
    deliver(&env, &mut bob, &message);
    deliver(&env, &mut carol, &message);
    agree(&env, &[&alice, &bob, &carol]);
    assert_eq!(own_signature_key(&bob), new);
    for m in [&alice, &bob, &carol] {
        assert_eq!(
            m.group.signature_key_in(old_epoch, LeafIndex(1)),
            Some(&old[..])
        );
        assert_eq!(
            m.group.signature_key_in(old_epoch + 1, LeafIndex(1)),
            Some(&new[..])
        );
    }

    reload(&mut carol, &registry);
    assert!(matches!(
        deliver(&env, &mut carol, &late),
        Received::Application { .. }
    ));

    reload(&mut bob, &registry);
    let stale = bob.sig.clone();
    bob.sig = new_sig;
    let fresh = send_app(&env, rng, &mut bob, b"after the commit");
    for m in [&mut alice, &mut carol] {
        assert!(matches!(
            deliver(&env, m, &fresh),
            Received::Application { .. }
        ));
    }
    let unsigned = bob
        .group
        .frame_application(&env, b"old key".to_vec(), Vec::new())
        .expect("frames");
    let signature = ops()
        .sign(&stale, &unsigned.request().content)
        .expect("signs");
    let before = common::copy(&env, &bob.group);
    assert_eq!(
        bob.group
            .send(&env, rng, unsigned, signature, 0)
            .unwrap_err(),
        Error::Signer
    );
    assert_eq!(bob.group, before);

    let forged = send_app_reporting(&env, rng, &mut bob, &stale, &new);
    let kept = common::copy(&env, &alice.group);
    assert_eq!(
        alice.group.process(&env, &forged, &NoPsks).unwrap_err(),
        Error::Check(Check::Signature)
    );
    assert_eq!(alice.group, kept);
}

/// Bob rotates his signature key in his own commit, which also adds Dave.
/// The commit's requests name the new key for the path's leaf, the old
/// key for the commit, the sender's key in the epoch it ends, and the new
/// key for the Welcome's GroupInfo, the signer's key in the new epoch.
/// Dave joins from the Welcome; a hub, Alice and Carol follow the commit;
/// Alice and Carol read a
/// message Bob sent before it, and read Bob's messages after it, which
/// are signed by the new key. Bob's group, rebuilt from its store, signs
/// group information with the new key.
#[test]
fn a_commit_rotates_the_signature_key() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(681);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let old = own_signature_key(&bob);
    let (new_sig, new) = ops().signature_key_pair(rng).expect("key generation");
    let late = send_app(&env, rng, &mut bob, b"before the commit");
    let (dave_kp, dave_sig) = key_package(&env, rng, "dave");
    let (mut hub, _) = HubGroup::from_group_info(
        &env,
        &common::group_info(&env, &alice, true),
        None,
        Policy::default(),
    )
    .expect("the hub follows");

    let options = CommitOptions {
        proposals: vec![Proposal::Add(Box::new(dave_kp.key_package.clone()))],
        leaf: Some(LeafChange {
            signature_key: Some(new.clone()),
            ..LeafChange::default()
        }),
        ..CommitOptions::default()
    };
    let old_signer = KeySigner {
        ops: ops(),
        key: &bob.sig,
    };
    let new_signer = KeySigner {
        ops: ops(),
        key: &new_sig,
    };
    let signers: [(&[u8], &dyn Signer); 2] = [(&old, &old_signer), (&new, &new_signer)];
    let recording = Recording {
        inner: &Keyring { signers: &signers },
        keys: RefCell::new(Vec::new()),
    };
    let step = bob
        .group
        .commit(&env, rng, options, &NoPsks)
        .expect("the commit starts");
    let out = drive(step, &env, rng, &recording).expect("the commit completes");
    assert_eq!(
        recording.keys.into_inner(),
        [new.clone(), old.clone(), new.clone()]
    );
    let (_, changes) = bob.group.merge(out.staged).expect("merges");
    bob.persist(&changes, &registry);
    bob.sig = new_sig;
    assert_eq!(own_signature_key(&bob), new);

    let MlsMessageBody::Welcome(welcome) = out.welcome.expect("an Add has a Welcome").body else {
        panic!("expected a Welcome")
    };
    let joined = Group::join(
        &env,
        &welcome,
        JoinInput {
            key_package: &dave_kp.key_package,
            private: &dave_kp.private,
            ratchet_tree: None,
            policy: Policy::default(),
        },
        &NoPsks,
    )
    .expect("Dave joins with the GroupInfo signed by the new key");
    let mut dave = Member {
        group: joined.group,
        sig: dave_sig,
        store: BTreeMap::new(),
    };
    dave.persist(&joined.changes, &registry);
    let staged = hub
        .validate(&env, &out.message, None)
        .expect("the hub accepts the commit");
    let _changes = hub.apply(staged).expect("the hub follows the commit");
    assert_eq!(
        hub.state()
            .tree()
            .leaf(LeafIndex(1))
            .map(|l| &l.signature_key),
        Some(&new)
    );
    for m in [&mut alice, &mut carol] {
        deliver(&env, m, &out.message);
        assert!(matches!(
            deliver(&env, m, &late),
            Received::Application { .. }
        ));
    }
    agree(&env, &[&alice, &bob, &carol, &dave]);

    reload(&mut bob, &registry);
    let fresh = send_app(&env, rng, &mut bob, b"after the commit");
    for m in [&mut alice, &mut carol, &mut dave] {
        assert!(matches!(
            deliver(&env, m, &fresh),
            Received::Application { .. }
        ));
    }
    let step = bob
        .group
        .frame_group_info(&env, emls::group::RatchetTreeExtension::Included)
        .expect("the GroupInfo frames");
    let Step::NeedSignature(request, _) = &step else {
        panic!("a GroupInfo needs a signature")
    };
    assert_eq!(request.public_key, new);
    common::group_info(&env, &bob, true);
}

/// A signer holding only the old key cannot rotate: the new leaf's
/// signature does not verify with the new key, which is
/// [`Error::Signer`]; a keyring without the new key cannot answer the
/// request for it. A signer holding only the new key signs the leaf, but
/// not the commit, which the old key must sign.
#[test]
fn a_rotation_needs_both_keys() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(682);
    let [_alice, bob, _carol] = three(&env, rng);
    let old = own_signature_key(&bob);
    let (new_sig, new) = ops().signature_key_pair(rng).expect("key generation");
    let rotate = || CommitOptions {
        leaf: Some(LeafChange {
            signature_key: Some(new.clone()),
            ..LeafChange::default()
        }),
        ..CommitOptions::default()
    };
    let old_signer = KeySigner {
        ops: ops(),
        key: &bob.sig,
    };
    let new_signer = KeySigner {
        ops: ops(),
        key: &new_sig,
    };
    let step = bob
        .group
        .commit(&env, rng, rotate(), &NoPsks)
        .expect("starts");
    assert_eq!(
        drive(step, &env, rng, &old_signer).unwrap_err(),
        Error::Signer
    );
    let step = bob
        .group
        .commit(&env, rng, rotate(), &NoPsks)
        .expect("starts");
    assert_eq!(
        drive(step, &env, rng, &new_signer).unwrap_err(),
        Error::Signer
    );
    let only_old: [(&[u8], &dyn Signer); 1] = [(&old, &old_signer)];
    let step = bob
        .group
        .commit(&env, rng, rotate(), &NoPsks)
        .expect("starts");
    assert_eq!(
        drive(step, &env, rng, &Keyring { signers: &only_old }).unwrap_err(),
        Error::Crypto(CryptoError::InvalidKey)
    );
}

/// A member cannot rotate to another member's signature key (§7.3), in an
/// Update or in a commit: receivers would refuse the tree.
#[test]
fn a_rotation_to_another_members_key_is_refused() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(683);
    let [alice, bob, _carol] = three(&env, rng);
    let taken = || LeafChange {
        signature_key: Some(own_signature_key(&alice)),
        ..LeafChange::default()
    };
    let duplicate = Error::Tree(TreeError::DuplicateSignatureKey(emls::tree::LeafIndex(0)));
    assert_eq!(
        bob.group
            .frame_update(&env, rng, taken(), WireFormat::PUBLIC_MESSAGE, Vec::new())
            .unwrap_err(),
        duplicate
    );
    let options = CommitOptions {
        leaf: Some(taken()),
        ..CommitOptions::default()
    };
    assert_eq!(
        bob.group.commit(&env, rng, options, &NoPsks).unwrap_err(),
        duplicate
    );
}

/// The default identity rule still holds for a rotation (§5.3.1): Bob may
/// change his key with his credential, but not his `basic` identity.
#[test]
fn a_rotation_keeps_the_identity_rule() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(684);
    let [_alice, bob, _carol] = three(&env, rng);
    let old = own_signature_key(&bob);
    let (new_sig, new) = ops().signature_key_pair(rng).expect("key generation");
    let old_signer = KeySigner {
        ops: ops(),
        key: &bob.sig,
    };
    let new_signer = KeySigner {
        ops: ops(),
        key: &new_sig,
    };
    let signers: [(&[u8], &dyn Signer); 2] = [(&old, &old_signer), (&new, &new_signer)];
    let keyring = Keyring { signers: &signers };
    let options = CommitOptions {
        leaf: Some(LeafChange {
            signature_key: Some(new.clone()),
            credential: Some(credential("mallory")),
            ..LeafChange::default()
        }),
        ..CommitOptions::default()
    };
    let step = bob
        .group
        .commit(&env, rng, options, &NoPsks)
        .expect("starts");
    assert_eq!(
        drive(step, &env, rng, &keyring).unwrap_err(),
        Error::Check(Check::IdentityChanged)
    );
    let step = bob
        .group
        .frame_update(
            &env,
            rng,
            LeafChange {
                signature_key: Some(new.clone()),
                credential: Some(credential("mallory")),
                ..LeafChange::default()
            },
            WireFormat::PUBLIC_MESSAGE,
            Vec::new(),
        )
        .expect("frames");
    assert_eq!(
        drive(step, &env, rng, &keyring).unwrap_err(),
        Error::Check(Check::IdentityChanged)
    );
}
