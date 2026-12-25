//! Members created by this implementation talk to each other: create,
//! add by Welcome, application data, path updates in PrivateMessages,
//! proposals by reference and removal. Every member persists only the
//! Changes it is given, and its store always rebuilds its live state.

extern crate alloc;

mod common;

use alloc::collections::BTreeMap;
use common::{
    MAX_LIFETIME, Member, SUITE, agree, commit, credential, deliver, key_package, ops, send_app,
};
use emls::group::{CommitOptions, CommitOutput, CreateParams, Group, JoinInput, NoPsks, Received};
use emls::key_package::NewKeyPackage;
use emls::messages::{Capabilities, Extensions, MlsMessageBody, Proposal, WireFormat};
use emls::padding::Padding;
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::{KeySigner, Step, drive};
use emls::tree::LeafIndex;
use emls::{Check, Env, Error};
use emls_crypto::SignaturePrivateKey;
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// The scenario described in the module documentation.
#[test]
fn three_members() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(42);

    let (alice_sig, alice_pub) = ops().signature_key_pair(rng).unwrap();
    let step = Group::create(
        &env,
        rng,
        CreateParams {
            group_id: b"round-trip".to_vec(),
            cipher_suite: SUITE,
            credential: credential("alice"),
            signature_key: alice_pub,
            capabilities: Capabilities::default(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
            policy: Policy::default(),
        },
    )
    .unwrap();
    assert!(matches!(step, Step::NeedSignature(..)));
    let created = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &alice_sig,
        },
    )
    .unwrap();
    let mut alice = Member {
        group: created.group,
        sig: alice_sig,
        store: BTreeMap::new(),
    };
    alice.persist(&created.changes, &registry);

    let (bob_kp, bob_sig) = key_package(&env, rng, "bob");
    let (carol_kp, carol_sig) = key_package(&env, rng, "carol");
    let (_, welcome) = commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![
                Proposal::Add(Box::new(bob_kp.key_package.clone())),
                Proposal::Add(Box::new(carol_kp.key_package.clone())),
            ],
            ..CommitOptions::default()
        },
    );
    let MlsMessageBody::Welcome(welcome) = welcome.expect("adds produce a Welcome").body else {
        panic!("expected a Welcome")
    };
    let join = |kp: &NewKeyPackage, sig: SignaturePrivateKey| {
        let joined = Group::join(
            &env,
            &welcome,
            JoinInput {
                key_package: &kp.key_package,
                private: &kp.private,
                ratchet_tree: None,
                policy: Policy::default(),
            },
            &NoPsks,
        )
        .expect("joins");
        assert_eq!(joined.consumed.as_ref(), Some(&kp.reference));
        let mut m = Member {
            group: joined.group,
            sig,
            store: BTreeMap::new(),
        };
        m.persist(&joined.changes, &registry);
        m
    };
    let mut bob = join(&bob_kp, bob_sig);
    let mut carol = join(&carol_kp, carol_sig);
    assert_eq!(bob.group.own_leaf(), LeafIndex(1));
    agree(&env, &[&alice, &bob, &carol]);

    // Application data, including a second message from the same sender.
    for (generation, text) in (0..).zip([&b"hello"[..], b"again"]) {
        let m = send_app(&env, rng, &mut alice, text);
        for r in [&mut bob, &mut carol] {
            let got = deliver(&env, r, &m);
            let Received::Application {
                guard, signature, ..
            } = &got
            else {
                panic!("not application data: {got:?}");
            };
            let (guard, signature) = (guard.clone(), signature.clone());
            assert!(guard.is_some(), "a PrivateMessage reports its reuse guard");
            let Received::Application {
                epoch: got_epoch,
                sender: got_sender,
                generation: got_generation,
                guard: got_guard,
                data: got_data,
                authenticated_data: got_authenticated_data,
                wire_format: got_wire_format,
                signature: got_signature,
                ..
            } = got
            else {
                panic!("not Received::Application")
            };
            assert_eq!(
                (
                    got_epoch,
                    got_sender,
                    got_generation,
                    got_guard,
                    got_data,
                    got_authenticated_data,
                    got_wire_format,
                    got_signature,
                ),
                (
                    1,
                    LeafIndex(0),
                    Some(generation),
                    guard,
                    text.to_vec(),
                    b"aad".to_vec(),
                    emls::messages::WireFormat::PRIVATE_MESSAGE,
                    signature,
                )
            );
        }
    }

    // A path-only commit from Bob, hidden in a PrivateMessage.
    let (m, _) = commit(
        &env,
        rng,
        &mut bob,
        CommitOptions {
            wire_format: WireFormat::PRIVATE_MESSAGE,
            padding: Padding::Bytes(8),
            ..CommitOptions::default()
        },
    );
    deliver(&env, &mut alice, &m);
    deliver(&env, &mut carol, &m);
    agree(&env, &[&alice, &bob, &carol]);

    // Carol proposes removing Alice; Bob commits it by reference.
    let unsigned = carol
        .group
        .frame_proposal(
            &env,
            Proposal::Remove(LeafIndex(0)),
            WireFormat::PUBLIC_MESSAGE,
            vec![],
        )
        .unwrap();
    let signature = ops().sign(&carol.sig, &unsigned.request().content).unwrap();
    let sent = carol.group.send(&env, rng, unsigned, signature, 0).unwrap();
    carol.persist(&sent.changes, &registry);
    let reference = sent
        .proposal_ref
        .expect("proposals are cached by reference");
    for m in [&mut alice, &mut bob] {
        let got = deliver(&env, m, &sent.message);
        assert!(matches!(got, Received::Proposal { reference: ref r, .. } if *r == reference));
    }
    let (m, welcome) = commit(&env, rng, &mut bob, CommitOptions::default());
    assert!(welcome.is_none());
    assert!(matches!(
        deliver(&env, &mut alice, &m),
        Received::Removed { .. }
    ));
    let got = deliver(&env, &mut carol, &m);
    assert!(matches!(got, Received::Commit { ref removed, .. } if removed == &[LeafIndex(0)]));
    agree(&env, &[&bob, &carol]);

    // Bob and Carol still talk; a replayed message is refused.
    let m = send_app(&env, rng, &mut carol, b"just us");
    assert!(matches!(
        deliver(&env, &mut bob, &m),
        Received::Application { .. }
    ));
    let replay = bob.group.process(&env, &m, &NoPsks).unwrap_err();
    assert!(matches!(replay, Error::SecretTree(_)), "{replay:?}");
}

/// A staged commit cannot be merged once the group has left its epoch,
/// and a message framed in an old epoch cannot be sent.
#[test]
fn stale_commit_and_frame_are_refused() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(7);
    let (sig, public) = ops().signature_key_pair(rng).unwrap();
    let step = Group::create(
        &env,
        rng,
        CreateParams {
            group_id: b"stale".to_vec(),
            cipher_suite: SUITE,
            credential: credential("solo"),
            signature_key: public,
            capabilities: Capabilities::default(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
            policy: Policy::default(),
        },
    )
    .unwrap();
    let mut group = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &sig,
        },
    )
    .unwrap()
    .group;
    let signer = KeySigner {
        ops: ops(),
        key: &sig,
    };
    let unsigned = group
        .frame_application(&env, b"x".to_vec(), vec![])
        .unwrap();
    let first = drive(
        group
            .commit(&env, rng, CommitOptions::default(), &NoPsks)
            .unwrap(),
        &env,
        rng,
        &signer,
    )
    .unwrap();
    let second = drive(
        group
            .commit(&env, rng, CommitOptions::default(), &NoPsks)
            .unwrap(),
        &env,
        rng,
        &signer,
    )
    .unwrap();
    let _ = group.merge(first.staged).unwrap();
    assert_eq!(
        group.merge(second.staged).unwrap_err(),
        Error::Check(Check::Epoch)
    );
    let signature = ops().sign(&sig, &unsigned.request().content).unwrap();
    assert_eq!(
        group.send(&env, rng, unsigned, signature, 0).unwrap_err(),
        Error::Check(Check::Epoch)
    );
}

/// A new client joins by external commit from a GroupInfo a member
/// published, and an existing member resynchronizes by external commit
/// that removes its old leaf; everyone ends in the same epoch.
#[test]
fn external_commits() {
    use emls::group::ExternalJoinParams;

    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(99);
    let (alice_sig, alice_pub) = ops().signature_key_pair(rng).unwrap();
    let step = Group::create(
        &env,
        rng,
        CreateParams {
            group_id: b"external".to_vec(),
            cipher_suite: SUITE,
            credential: credential("alice"),
            signature_key: alice_pub,
            capabilities: Capabilities::default(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
            policy: Policy::default(),
        },
    )
    .unwrap();
    let created = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &alice_sig,
        },
    )
    .unwrap();
    let mut alice = Member {
        group: created.group,
        sig: alice_sig,
        store: BTreeMap::new(),
    };
    alice.persist(&created.changes, &registry);

    let publish = |m: &Member| common::group_info(&env, m, true);
    let join =
        |rng: &mut TestRng, gi, name: &str, sig: Option<(SignaturePrivateKey, Vec<u8>)>, resync| {
            let (sig, public) = sig.unwrap_or_else(|| ops().signature_key_pair(rng).unwrap());
            let step = Group::join_external(
                &env,
                rng,
                gi,
                None,
                ExternalJoinParams {
                    credential: credential(name),
                    signature_key: public,
                    capabilities: Capabilities::default(),
                    leaf_extensions: Extensions::default(),
                    resync,
                    authenticated_data: vec![],
                    policy: Policy::default(),
                    pending: Vec::new(),
                    psks: Vec::new(),
                    encryption_key_seed: None,
                    first_path_secret: None,
                    external_init: None,
                    proposals: Vec::new(),
                },
                &NoPsks,
            )
            .unwrap();
            let joined = drive(
                step,
                &env,
                rng,
                &KeySigner {
                    ops: ops(),
                    key: &sig,
                },
            )
            .unwrap();
            let mut m = Member {
                group: joined.group,
                sig,
                store: BTreeMap::new(),
            };
            m.persist(&joined.changes, &registry);
            (m, joined.message)
        };

    let gi = publish(&alice);
    let (mut bob, m) = join(rng, &gi, "bob", None, None);
    deliver(&env, &mut alice, &m);
    agree(&env, &[&alice, &bob]);

    let gi = publish(&bob);
    let (mut dave, m) = join(rng, &gi, "dave", None, None);
    deliver(&env, &mut alice, &m);
    deliver(&env, &mut bob, &m);
    agree(&env, &[&alice, &bob, &dave]);

    // Bob lost his state and rejoins, removing his old leaf.
    let old = bob.group.own_leaf();
    let public = bob
        .group
        .state()
        .tree()
        .leaf(old)
        .unwrap()
        .signature_key
        .clone();
    let gi = publish(&alice);
    let (new_bob, m) = join(rng, &gi, "bob", Some((bob.sig.clone(), public)), Some(old));
    assert!(matches!(
        deliver(&env, &mut bob, &m),
        Received::Removed { .. }
    ));
    deliver(&env, &mut alice, &m);
    deliver(&env, &mut dave, &m);
    agree(&env, &[&alice, &new_bob, &dave]);
    let msg = send_app(&env, rng, &mut dave, b"welcome back");
    let mut new_bob = new_bob;
    assert!(matches!(
        deliver(&env, &mut new_bob, &msg),
        Received::Application { .. }
    ));
}

/// An external joiner checks the epoch its own commit would produce with
/// the registered extension handlers, as every member receiving the
/// commit does: under a rule allowing only one member, it can observe the
/// one-member group but not build a commit that joins it.
#[test]
fn external_joiners_check_their_own_epoch() {
    use emls::group::ExternalJoinParams;
    use emls::registry::{EpochCheck, ExtensionHandler};

    /// Refuses any epoch with more than one member.
    #[derive(Debug)]
    struct OneMember;

    impl ExtensionHandler for OneMember {
        fn validate_epoch(&self, epoch: &EpochCheck<'_>) -> emls::Result<()> {
            if epoch.tree.leaves().count() > 1 {
                return Err(Check::AddOnRule("one member only".into()).into());
            }
            Ok(())
        }
    }

    let mut registry = Registry::new();
    registry.register_extension_handler(
        emls::messages::ExtensionType(0xff77),
        alloc::sync::Arc::new(OneMember),
    );
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(100);
    let (alice_sig, alice_pub) = ops().signature_key_pair(rng).unwrap();
    let step = Group::create(
        &env,
        rng,
        CreateParams {
            group_id: b"one".to_vec(),
            cipher_suite: SUITE,
            credential: credential("alice"),
            signature_key: alice_pub,
            capabilities: Capabilities::default(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
            policy: Policy::default(),
        },
    )
    .unwrap();
    let alice = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &alice_sig,
        },
    )
    .unwrap()
    .group;
    let gi = drive(
        alice
            .frame_group_info(&env, emls::group::RatchetTreeExtension::Included)
            .unwrap(),
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &alice_sig,
        },
    )
    .unwrap();

    let (bob_sig, bob_pub) = ops().signature_key_pair(rng).unwrap();
    let step = Group::join_external(
        &env,
        rng,
        &gi,
        None,
        ExternalJoinParams {
            credential: credential("bob"),
            signature_key: bob_pub,
            capabilities: Capabilities::default(),
            leaf_extensions: Extensions::default(),
            resync: None,
            authenticated_data: vec![],
            policy: Policy::default(),
            pending: Vec::new(),
            psks: Vec::new(),
            encryption_key_seed: None,
            first_path_secret: None,
            external_init: None,
            proposals: Vec::new(),
        },
        &NoPsks,
    )
    .expect("Bob observes the one-member group");
    let err = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &bob_sig,
        },
    )
    .unwrap_err();
    assert_eq!(
        err,
        Error::Check(Check::AddOnRule("one member only".into()))
    );
}

/// A committer may change its own leaf through its commit's path, and
/// receivers check the new leaf as a successor of the old one. By
/// default a basic identity never changes: Alice cannot commit a rename,
/// nor can she where renames are allowed but a handler's rule forbids
/// them; a renaming commit made where they are allowed is refused by
/// Bob, whose group is unchanged, and followed by Carol, who allows
/// them. A commit keeping the name but changing the leaf's extensions is
/// followed.
#[test]
fn leaf_changes_are_checked_as_successors() {
    use emls::group::LeafChange;
    use emls::messages::{Credential, LeafNode};
    use emls::registry::ExtensionHandler;

    /// Refuses a basic credential whose identity changes.
    #[derive(Debug)]
    struct SameName;

    impl ExtensionHandler for SameName {
        fn validate_successor(
            &self,
            old: &LeafNode,
            new: &LeafNode,
            _check: &emls::registry::LeafCheck<'_>,
        ) -> core::result::Result<(), emls::error::Refusal> {
            if old.credential == new.credential {
                Ok(())
            } else {
                Err("a member's name changed".into())
            }
        }
    }

    let mut plain = Registry::new();
    plain.allow_identity_changes();
    let plain_env = Env {
        crypto: &RustCryptoProvider,
        registry: &plain,
        now: 1,
    };
    let mut ruled = plain.clone();
    ruled.register_extension_handler(
        emls::messages::ExtensionType(0xff78),
        alloc::sync::Arc::new(SameName),
    );
    let ruled_env = Env {
        registry: &ruled,
        ..plain_env
    };
    let registry = Registry::new();
    let env = Env {
        registry: &registry,
        ..plain_env
    };
    let rng = &mut TestRng::new(101);
    let [mut alice, mut bob, mut carol] = common::three(&env, rng);

    let rename = || CommitOptions {
        leaf: Some(LeafChange {
            credential: Some(Credential::Basic {
                identity: b"mallory".to_vec(),
            }),
            ..LeafChange::default()
        }),
        ..CommitOptions::default()
    };
    for (env, refusal) in [
        (&env, Check::IdentityChanged),
        (
            &ruled_env,
            Check::AddOnRule("a member's name changed".into()),
        ),
    ] {
        let step = alice.group.commit(env, rng, rename(), &NoPsks).unwrap();
        let refused = drive(
            step,
            env,
            rng,
            &KeySigner {
                ops: ops(),
                key: &alice.sig,
            },
        )
        .unwrap_err();
        assert_eq!(refused, Error::Check(refusal));
    }

    let step = alice
        .group
        .commit(&plain_env, rng, rename(), &NoPsks)
        .unwrap();
    let out = drive(
        step,
        &plain_env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &alice.sig,
        },
    )
    .expect("nothing refuses it without the rule");
    let before = common::copy(&env, &bob.group);
    assert_eq!(
        bob.group.process(&env, &out.message, &NoPsks).unwrap_err(),
        Error::Check(Check::IdentityChanged)
    );
    assert_eq!(bob.group, before);
    let mut renamed = common::copy(&env, &carol.group);
    let _ = renamed
        .process(&plain_env, &out.message, &NoPsks)
        .expect("Carol allows renames");
    assert_eq!(
        renamed
            .state()
            .tree()
            .leaf(LeafIndex(0))
            .unwrap()
            .credential,
        credential("mallory")
    );

    let leaf_extensions = Extensions(vec![emls::messages::Extension {
        extension_type: emls::messages::ExtensionType(0xff79),
        extension_data: b"status".to_vec(),
    }]);
    let mut capabilities = alice
        .group
        .state()
        .tree()
        .leaf(LeafIndex(0))
        .unwrap()
        .capabilities
        .clone();
    capabilities
        .extensions
        .push(emls::messages::ExtensionType(0xff79));
    let (message, _) = commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            leaf: Some(LeafChange {
                capabilities: Some(capabilities),
                extensions: Some(leaf_extensions.clone()),
                ..LeafChange::default()
            }),
            ..CommitOptions::default()
        },
    );
    deliver(&env, &mut bob, &message);
    deliver(&env, &mut carol, &message);
    assert_eq!(
        bob.group
            .state()
            .tree()
            .leaf(LeafIndex(0))
            .unwrap()
            .extensions,
        leaf_extensions
    );
    agree(&env, &[&alice, &bob, &carol]);
}

/// A joiner that removes a leaf by external commit must be a successor of
/// that leaf (§12.4.3.2), as an Update for it would be. By default a
/// basic identity never changes: a joiner refuses to build "mallory"
/// resynchronizing as Bob, as it does where renames are allowed but a
/// handler's rule forbids them; built where renames are allowed, the
/// eviction is refused by a member and a hub, the member's group
/// unchanged, and followed by a member that allows renames. Bob
/// resynchronizing with fresh keys under his own name is accepted by the
/// member and the hub.
#[test]
fn a_resync_must_succeed_the_removed_leaf() {
    use emls::group::{ExternalJoinParams, ExternalJoined};
    use emls::hub::{HubGroup, Verdict};
    use emls::messages::{GroupInfo, LeafNode};
    use emls::registry::ExtensionHandler;

    /// Refuses a basic credential whose identity changes.
    #[derive(Debug)]
    struct SameName;

    impl ExtensionHandler for SameName {
        fn validate_successor(
            &self,
            old: &LeafNode,
            new: &LeafNode,
            _check: &emls::registry::LeafCheck<'_>,
        ) -> core::result::Result<(), emls::error::Refusal> {
            if old.credential == new.credential {
                Ok(())
            } else {
                Err("a member's name changed".into())
            }
        }
    }

    /// Joins by external commit as `name`, with a fresh signature key,
    /// removing `resync`.
    fn join(
        env: &Env<'_>,
        rng: &mut TestRng,
        gi: &GroupInfo,
        name: &str,
        resync: LeafIndex,
    ) -> emls::Result<ExternalJoined> {
        let (sig, public) = ops().signature_key_pair(rng).unwrap();
        let step = Group::join_external(
            env,
            rng,
            gi,
            None,
            ExternalJoinParams {
                credential: credential(name),
                signature_key: public,
                capabilities: Capabilities::default(),
                leaf_extensions: Extensions::default(),
                resync: Some(resync),
                authenticated_data: vec![],
                policy: Policy::default(),
                pending: Vec::new(),
                psks: Vec::new(),
                encryption_key_seed: None,
                first_path_secret: None,
                external_init: None,
                proposals: Vec::new(),
            },
            &NoPsks,
        )?;
        drive(
            step,
            env,
            rng,
            &KeySigner {
                ops: ops(),
                key: &sig,
            },
        )
    }

    let mut plain = Registry::new();
    plain.allow_identity_changes();
    let plain_env = Env {
        crypto: &RustCryptoProvider,
        registry: &plain,
        now: 1,
    };
    let mut ruled = plain.clone();
    ruled.register_extension_handler(
        emls::messages::ExtensionType(0xff78),
        alloc::sync::Arc::new(SameName),
    );
    let ruled_env = Env {
        registry: &ruled,
        ..plain_env
    };
    let registry = Registry::new();
    let env = Env {
        registry: &registry,
        ..plain_env
    };
    let rng = &mut TestRng::new(102);
    let [mut alice, bob, _carol] = common::three(&env, rng);
    let gi = common::group_info(&env, &alice, true);
    let (hub, _) =
        HubGroup::from_group_info(&env, &gi, None, Policy::default()).expect("the hub follows");
    let bob_leaf = bob.group.own_leaf();

    assert_eq!(
        join(&env, rng, &gi, "mallory", bob_leaf).unwrap_err(),
        Error::Check(Check::IdentityChanged)
    );
    assert_eq!(
        join(&ruled_env, rng, &gi, "mallory", bob_leaf).unwrap_err(),
        Error::Check(Check::AddOnRule("a member's name changed".into()))
    );

    let evicting = join(&plain_env, rng, &gi, "mallory", bob_leaf)
        .expect("nothing refuses it where renames are allowed")
        .message;
    let before = common::copy(&env, &alice.group);
    assert_eq!(
        alice.group.process(&env, &evicting, &NoPsks).unwrap_err(),
        Error::Check(Check::IdentityChanged)
    );
    assert_eq!(alice.group, before);
    assert_eq!(
        hub.validate(&env, &evicting, None).unwrap_err(),
        Error::Check(Check::IdentityChanged)
    );
    let mut evicted = common::copy(&env, &alice.group);
    assert!(matches!(
        evicted.process(&plain_env, &evicting, &NoPsks),
        Ok((Received::Commit { .. }, _))
    ));
    assert_eq!(
        evicted.state().tree().leaf(bob_leaf).unwrap().credential,
        credential("mallory"),
        "mallory took Bob's place"
    );

    let rejoin = join(&env, rng, &gi, "bob", bob_leaf)
        .expect("Bob may replace his own leaf")
        .message;
    let staged = hub
        .validate(&env, &rejoin, None)
        .expect("the hub accepts it");
    assert!(matches!(
        staged.verdict,
        Verdict::Commit { ref removed, .. } if *removed == [bob_leaf]
    ));
    deliver(&env, &mut alice, &rejoin);
}

/// A join's changes replace whatever the group had stored: a member
/// removed and added again, whose store still holds its earlier
/// membership's epochs and secrets, is left with exactly the new
/// membership's parts, from which the group rebuilds.
#[test]
fn a_rejoin_replaces_the_stored_group() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(102);
    let [mut alice, mut bob, _carol] = common::three(&env, rng);
    let _ = send_app(&env, rng, &mut bob, b"keys used");
    let (removal, _) = commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Remove(LeafIndex(1))],
            ..CommitOptions::default()
        },
    );
    assert!(matches!(
        bob.group.process(&env, &removal, &NoPsks),
        Ok((Received::Removed { .. }, _))
    ));
    let old_parts = bob.store.len();
    assert!(old_parts > 0);

    let (kp, sig) = key_package(&env, rng, "bob");
    let (_, welcome) = commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(kp.key_package.clone()))],
            ..CommitOptions::default()
        },
    );
    let MlsMessageBody::Welcome(welcome) = welcome.expect("a Welcome").body else {
        panic!("a Welcome")
    };
    let joined = Group::join(
        &env,
        &welcome,
        JoinInput {
            key_package: &kp.key_package,
            private: &kp.private,
            ratchet_tree: None,
            policy: Policy::default(),
        },
        &NoPsks,
    )
    .expect("joins");
    assert!(joined.changes.replace);
    bob.group = joined.group;
    bob.sig = sig;
    bob.persist(&joined.changes, env.registry);
    let fresh: BTreeMap<_, _> = joined.changes.put.iter().cloned().collect();
    assert_eq!(bob.store, fresh);
    agree(&env, &[&alice, &bob]);
}

/// RFC 9420 §12.4.3.2 and §12.4.2: a member refuses an external commit
/// whose signature does not verify under its path leaf's key
/// (`Check::Signature`) or whose confirmation tag is not the new epoch's
/// (`Check::ConfirmationTag`), and its group is left as it was. An
/// external commit has no membership tag, and its signature does not
/// cover the confirmation tag, so only the tag check refuses the second.
#[test]
fn forged_external_commits_are_refused() {
    use emls::group::ExternalJoinParams;
    use emls::messages::MlsMessage;

    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(77);
    let mut alice = common::create(&env, rng, b"forged", "alice", Extensions::default());
    let gi = common::group_info(&env, &alice, true);
    let (sig, public) = ops().signature_key_pair(rng).unwrap();
    let step = Group::join_external(
        &env,
        rng,
        &gi,
        None,
        ExternalJoinParams {
            credential: credential("bob"),
            signature_key: public,
            capabilities: Capabilities::default(),
            leaf_extensions: Extensions::default(),
            resync: None,
            authenticated_data: vec![],
            policy: Policy::default(),
            pending: Vec::new(),
            psks: Vec::new(),
            encryption_key_seed: None,
            first_path_secret: None,
            external_init: None,
            proposals: Vec::new(),
        },
        &NoPsks,
    )
    .unwrap();
    let joined = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &sig,
        },
    )
    .unwrap();

    let tampered = |change: &dyn Fn(&mut emls::messages::PublicMessage)| {
        let mut m: MlsMessage = joined.message.clone();
        let MlsMessageBody::PublicMessage(p) = &mut m.body else {
            panic!("an external commit is a PublicMessage")
        };
        change(p);
        m
    };
    let before = common::copy(&env, &alice.group);
    let forged_signature = tampered(&|p| p.auth.signature[0] ^= 1);
    assert_eq!(
        alice
            .group
            .process(&env, &forged_signature, &NoPsks)
            .unwrap_err(),
        Error::Check(Check::Signature)
    );
    let wrong_tag = tampered(&|p| {
        p.auth
            .confirmation_tag
            .as_mut()
            .expect("a commit has a confirmation tag")[0] ^= 1;
    });
    assert_eq!(
        alice.group.process(&env, &wrong_tag, &NoPsks).unwrap_err(),
        Error::Check(Check::ConfirmationTag)
    );
    assert_eq!(alice.group, before);

    deliver(&env, &mut alice, &joined.message);
    assert_eq!(alice.group.state().epoch(), 1);
}

/// Commits from `member` with `options`, merges at once, and returns the
/// output.
fn commit_output(
    env: &Env<'_>,
    rng: &mut TestRng,
    member: &mut Member,
    options: CommitOptions,
) -> CommitOutput {
    let step = member
        .group
        .commit(env, rng, options, &NoPsks)
        .expect("commit starts");
    let out = drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &member.sig,
        },
    )
    .expect("commit completes");
    let (_, changes) = member.group.merge(out.staged.clone()).expect("merges");
    member.persist(&changes, env.registry);
    out
}

/// A commit no other member processes need not be sent (OpenMLS #1897).
/// Alice, alone, commits adding Bob: the output says the commit has no
/// receivers, and Bob joins from the Welcome alone and agrees with her.
/// Her next commit, which Bob processes, has receivers, and so does one
/// removing Bob, which Bob must see; after it, alone again, her commit has
/// none.
#[test]
fn a_commit_without_receivers_is_flagged() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(8);
    let mut alice = common::create(&env, rng, b"alone", "alice", Extensions::default());
    let (bob_kp, bob_sig) = key_package(&env, rng, "bob");
    let out = commit_output(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(bob_kp.key_package.clone()))],
            ..CommitOptions::default()
        },
    );
    assert!(!out.has_receivers, "only Alice was in the group");
    let MlsMessageBody::Welcome(welcome) = out.welcome.expect("a Welcome").body else {
        panic!("a Welcome")
    };
    let joined = Group::join(
        &env,
        &welcome,
        JoinInput {
            key_package: &bob_kp.key_package,
            private: &bob_kp.private,
            ratchet_tree: None,
            policy: Policy::default(),
        },
        &NoPsks,
    )
    .expect("Bob joins without the commit");
    let mut bob = Member {
        group: joined.group,
        sig: bob_sig,
        store: BTreeMap::new(),
    };
    bob.persist(&joined.changes, &registry);
    agree(&env, &[&alice, &bob]);

    let out = commit_output(&env, rng, &mut alice, CommitOptions::default());
    assert!(out.has_receivers, "Bob processes it");
    deliver(&env, &mut bob, &out.message);
    agree(&env, &[&alice, &bob]);
    let out = commit_output(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Remove(LeafIndex(1))],
            ..CommitOptions::default()
        },
    );
    assert!(out.has_receivers, "Bob learns he was removed");
    let out = commit_output(&env, rng, &mut alice, CommitOptions::default());
    assert!(!out.has_receivers, "Alice is alone again");
}

/// RFC 9420 §12.4.1: a committer populates the path when the proposals
/// require one, whatever [`CommitOptions::force_path`] asks. A Remove and
/// a GroupContextExtensions proposal committed with `force_path: false`
/// carry a path, which the remaining member requires (§12.4.2) and
/// follows; an Add alone may go without one.
#[test]
fn a_required_path_is_sent_without_being_forced() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(906);
    let [mut alice, mut bob, _carol] = common::three(&env, rng);
    for proposal in [
        Proposal::Remove(LeafIndex(2)),
        Proposal::GroupContextExtensions(Extensions::default()),
    ] {
        let (message, _) = commit(
            &env,
            rng,
            &mut alice,
            CommitOptions {
                proposals: vec![proposal],
                force_path: false,
                ..CommitOptions::default()
            },
        );
        assert!(matches!(
            deliver(&env, &mut bob, &message),
            Received::Commit { .. }
        ));
        agree(&env, &[&alice, &bob]);
    }
    let (dave, _) = key_package(&env, rng, "dave");
    let (message, _) = commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(dave.key_package))],
            force_path: false,
            ..CommitOptions::default()
        },
    );
    deliver(&env, &mut bob, &message);
    agree(&env, &[&alice, &bob]);
}

/// RFC 9420 §12.4.3.2: an external commit "MUST NOT include any proposals
/// by reference". A joiner given a member's Remove proposal as pending is
/// refused with [`Check::ExternalCommitProposals`] before it builds the
/// commit; only add-on proposals whose handlers admit them by reference
/// may be pending. A Remove is otherwise allowed in an external commit, so
/// the proposal-list rules alone would let it through.
#[test]
fn an_external_joiner_refuses_a_pending_remove() {
    use emls::group::ExternalJoinParams;

    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(907);
    let [alice, mut bob, _carol] = common::three(&env, rng);
    let remove = common::propose(&env, rng, &mut bob, Proposal::Remove(LeafIndex(2)));
    let gi = common::group_info(&env, &alice, true);
    let (_, dave_pub) = ops().signature_key_pair(rng).unwrap();
    let err = Group::join_external(
        &env,
        rng,
        &gi,
        None,
        ExternalJoinParams {
            credential: credential("dave"),
            signature_key: dave_pub,
            capabilities: Capabilities::default(),
            leaf_extensions: Extensions::default(),
            resync: None,
            authenticated_data: vec![],
            policy: Policy::default(),
            pending: vec![remove],
            psks: Vec::new(),
            encryption_key_seed: None,
            first_path_secret: None,
            external_init: None,
            proposals: Vec::new(),
        },
        &NoPsks,
    )
    .err();
    assert_eq!(err, Some(Error::Check(Check::ExternalCommitProposals)));
}

/// RFC 9420 §7.6: "the resolution of the corresponding copath node MUST
/// exclude all new leaf nodes added as part of the current Commit", for
/// the receiver as for the sender. Alice commits an Add of Dave, who
/// takes leaf 3 beside Carol at leaf 2; the path node above them carries
/// one ciphertext, for Carol alone, and Carol, who decrypts it, follows
/// the commit as Bob does.
#[test]
fn a_receiver_skips_a_leaf_added_beside_it() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(46);
    let [mut alice, mut bob, mut carol] = common::three(&env, rng);
    let (dave, _) = key_package(&env, rng, "dave");
    let (message, _) = commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(dave.key_package))],
            ..CommitOptions::default()
        },
    );
    let MlsMessageBody::PublicMessage(pm) = &message.body else {
        panic!("the default commit is a PublicMessage")
    };
    let emls::messages::Content::Commit(c) = &pm.content.content else {
        panic!("a commit")
    };
    let path = c.path.as_ref().expect("the default commit has a path");
    assert_eq!(
        path.nodes
            .iter()
            .map(|n| n.encrypted_path_secret.len())
            .collect::<Vec<_>>(),
        [1, 1],
        "node 1 is encrypted to Bob, node 3 to Carol but not Dave"
    );
    deliver(&env, &mut bob, &message);
    deliver(&env, &mut carol, &message);
    agree(&env, &[&alice, &bob, &carol]);
}
