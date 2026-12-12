//! The MLS WG `welcome.json` vectors, Welcome construction, and the
//! checks a joiner makes on a Welcome (RFC 9420 §12.4.3.1).

extern crate alloc;

mod common;

use alloc::collections::BTreeMap;
use common::{Member, commit, create, group_info, key_package, rewrap};
use emls::group::{CommitOptions, Group, JoinInput, Joined, NoPsks, PskStore};
use emls::hub::HubGroup;
use emls::key_package::{
    KeyPackageParams, KeyPackagePrivate, NewKeyPackage, create_key_package, key_package_ref,
};
use emls::messages::Node;
use emls::messages::{
    Capabilities, CipherSuite, Extension, ExtensionType, Extensions, GroupContext, GroupInfo,
    GroupSecrets, MlsMessage, MlsMessageBody, PathSecret, PreSharedKeyId, Proposal,
    ProtocolVersion, Psk, RatchetTree, Welcome,
};
use emls::registry::Registry;
use emls::schedule;
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls::tree::{LeafIndex, PublicTree, TreeError};
use emls::welcome::{
    Recipient, build_welcome, build_welcomes, decrypt_group_secrets, group_info_signature_content,
    open_welcome, verify_group_info_signature,
};
use emls::{Check, Error};
use emls::{Env, Result};
use emls_codec::decode_exact;
use emls_crypto::{CryptoProvider, HpkePrivateKey, Secret, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::{TestRng, WelcomeCase, load};

/// No PSKs: the PSK secret is all zeros.
fn no_psks(ops: &dyn SuiteOps) -> impl FnOnce(&GroupSecrets) -> emls::Result<Vec<u8>> {
    move |gs| {
        assert!(gs.psks.is_empty());
        Ok(schedule::zero_secret(ops))
    }
}

/// Each vector Welcome decrypts with its KeyPackage's init key, its
/// confirmation tag matches the derived confirmation key, and its GroupInfo
/// signature verifies.
#[test]
fn welcome_json() {
    let cases: Vec<WelcomeCase> = load("welcome.json");
    let mut tested = 0;
    for case in &cases {
        let suite = CipherSuite(case.cipher_suite);
        let ops = RustCryptoProvider
            .suite(suite)
            .expect("the backend implements every suite in the vectors");
        let MlsMessageBody::KeyPackage(kp) =
            decode_exact::<MlsMessage>(&case.key_package).unwrap().body
        else {
            panic!("expected a KeyPackage")
        };
        let MlsMessageBody::Welcome(welcome) =
            decode_exact::<MlsMessage>(&case.welcome).unwrap().body
        else {
            panic!("expected a Welcome")
        };
        let kp_ref = key_package_ref(ops, &kp).unwrap();
        let init = HpkePrivateKey::new(case.init_priv.to_vec());
        let opened = open_welcome(ops, &welcome, suite, &kp_ref, &init, no_psks(ops)).unwrap();
        verify_group_info_signature(ops, &opened.group_info, &case.signer_pub).unwrap();

        assert_eq!(
            open_welcome(ops, &welcome, suite, &[0; 32], &init, no_psks(ops)).unwrap_err(),
            Error::Check(Check::WelcomeNotForUs)
        );
        tested += 1;
    }
    assert_eq!(tested, 7);
}

/// A Welcome built for two recipients opens for each with the same
/// GroupInfo and epoch secrets; a wrong init key or a tampered GroupInfo
/// ciphertext fails. Built one per recipient, the Welcomes come in the
/// recipients' order, each naming and opening for its recipient alone,
/// with the encrypted GroupInfo of the combined Welcome.
#[test]
fn build_then_open() {
    let suite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;
    let ops = RustCryptoProvider
        .suite(suite)
        .expect("the backend implements the mandatory-to-implement suite");
    let mut rng = TestRng::new(5);
    let (sig_priv, sig_pub) = ops.signature_key_pair(&mut rng).unwrap();
    let joiner = vec![3; 32];
    let psk = schedule::zero_secret(ops);
    let context = GroupContext {
        version: ProtocolVersion::MLS10,
        cipher_suite: suite,
        group_id: b"group".to_vec(),
        epoch: 4,
        tree_hash: vec![1; 32],
        confirmed_transcript_hash: vec![2; 32],
        extensions: Extensions::default(),
    };
    let secrets = schedule::from_joiner(
        ops,
        Secret::new(joiner.clone()),
        &psk,
        &emls_codec::Encode::to_bytes(&context).unwrap(),
    )
    .unwrap();
    let mut gi = GroupInfo {
        confirmation_tag: ops.mac(
            secrets.confirmation_key.as_bytes(),
            &context.confirmed_transcript_hash,
        ),
        group_context: context,
        extensions: Extensions::default(),
        signer: LeafIndex(0),
        signature: vec![],
    };
    gi.signature = ops
        .sign(&sig_priv, &group_info_signature_content(&gi).unwrap())
        .unwrap();

    let keys: Vec<(HpkePrivateKey, Vec<u8>)> = (0..2u8)
        .map(|i| ops.kem_derive_key_pair(&[i; 32]).unwrap())
        .collect();
    let gs = GroupSecrets {
        joiner_secret: joiner,
        path_secret: None,
        psks: vec![],
    };
    let recipients: Vec<Recipient<'_>> = [b"kp-a".as_slice(), b"kp-b"]
        .iter()
        .zip(&keys)
        .map(|(r, (_, pk))| Recipient {
            key_package_ref: r,
            init_key: pk,
            secrets: &gs,
        })
        .collect();
    let welcome = build_welcome(
        ops,
        secrets.welcome_secret.as_bytes(),
        &gi,
        &recipients,
        &mut rng,
    )
    .unwrap();
    let split = build_welcomes(
        ops,
        secrets.welcome_secret.as_bytes(),
        &gi,
        &recipients,
        &mut rng,
    )
    .unwrap();
    assert_eq!(split.len(), 2);
    for (i, (single, (r, (sk, _)))) in split
        .iter()
        .zip([b"kp-a".as_slice(), b"kp-b"].iter().zip(&keys))
        .enumerate()
    {
        assert_eq!(single.cipher_suite, suite);
        assert_eq!(single.encrypted_group_info, welcome.encrypted_group_info);
        assert_eq!(single.secrets.len(), 1);
        assert_eq!(single.secrets[0].new_member[..], r[..]);
        let opened = open_welcome(ops, single, suite, r, sk, no_psks(ops)).unwrap();
        assert_eq!(opened.group_info, gi);
        assert_eq!(opened.epoch_secrets, secrets);
        let other = [b"kp-a".as_slice(), b"kp-b"][1 - i];
        assert!(matches!(
            open_welcome(ops, single, suite, other, sk, no_psks(ops)),
            Err(Error::Check(Check::WelcomeNotForUs))
        ));
    }

    for (r, (sk, _)) in [b"kp-a".as_slice(), b"kp-b"].iter().zip(&keys) {
        let opened = open_welcome(ops, &welcome, suite, r, sk, no_psks(ops)).unwrap();
        assert_eq!(opened.group_info, gi);
        assert_eq!(opened.epoch_secrets, secrets);
        verify_group_info_signature(ops, &opened.group_info, &sig_pub).unwrap();
    }
    assert!(matches!(
        open_welcome(ops, &welcome, suite, b"kp-a", &keys[1].0, no_psks(ops)),
        Err(Error::Crypto(_))
    ));
    let mut tampered = welcome.clone();
    tampered.encrypted_group_info[0] ^= 1;
    assert!(matches!(
        open_welcome(ops, &tampered, suite, b"kp-a", &keys[0].0, no_psks(ops)),
        Err(Error::Crypto(_))
    ));
}

/// The registry of every join test: RFC 9420 alone.
static RFC9420: Registry = Registry::new();

/// The environment of every join test.
fn env() -> Env<'static> {
    Env {
        crypto: &RustCryptoProvider,
        registry: &RFC9420,
        now: 0,
    }
}

/// Alice, alone in a group, commits an Add of Bob with a path; returns
/// Alice after the commit, Bob's KeyPackage and the Welcome, whose
/// GroupInfo carries the ratchet tree and whose group secrets carry a
/// path secret.
fn invitation(rng: &mut TestRng) -> (Member, NewKeyPackage, Welcome) {
    let env = env();
    let mut alice = create(&env, rng, b"invite", "alice", Extensions::default());
    let (bob, _) = key_package(&env, rng, "bob");
    let (_, welcome) = commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(bob.key_package.clone()))],
            force_path: true,
            ratchet_tree_in_welcome: true,
            ..CommitOptions::default()
        },
    );
    let MlsMessageBody::Welcome(welcome) = welcome.expect("an Add produces a Welcome").body else {
        panic!("expected a Welcome")
    };
    (alice, bob, welcome)
}

/// Joins `welcome` as `kp`, with the ratchet tree `tree` supplied out of
/// band if given and PSKs from `psks`.
fn join(
    welcome: &Welcome,
    kp: &NewKeyPackage,
    tree: Option<&RatchetTree>,
    psks: &dyn PskStore,
) -> Result<Joined> {
    Group::join(
        &env(),
        welcome,
        JoinInput {
            key_package: &kp.key_package,
            private: &kp.private,
            ratchet_tree: tree,
            policy: Policy::default(),
        },
        psks,
    )
}

/// Returns the error of joining `welcome` as `kp` with no PSKs.
///
/// # Panics
///
/// Panics if the join succeeds.
#[track_caller]
fn join_error(welcome: &Welcome, kp: &NewKeyPackage) -> Error {
    join(welcome, kp, None, &NoPsks).expect_err("the join is refused")
}

/// Asserts that `joined` is in Alice's epoch: same epoch and epoch
/// authenticator.
#[track_caller]
fn joins_alice(joined: &Joined, alice: &Member) {
    assert_eq!(joined.group.state().epoch(), alice.group.state().epoch());
    assert_eq!(
        joined.group.epoch_authenticator(),
        alice.group.epoch_authenticator()
    );
}

/// RFC 9420 §12.4.3.1 and §12.4.3.3: a ratchet tree that does not match
/// the GroupInfo's `tree_hash` is refused with [`Check::TreeHash`]. A
/// joiner refuses a valid tree of a later epoch supplied out of band,
/// which neither the GroupInfo signature nor the confirmation tag
/// covers, and verifies no signature before refusing it; a hub refuses a
/// correctly signed GroupInfo whose `tree_hash` does not match its tree.
#[test]
fn a_tree_not_matching_the_tree_hash_is_refused() {
    let rng = &mut TestRng::new(10);
    let env = env();
    let mut alice = create(&env, rng, b"invite", "alice", Extensions::default());
    let (bob, _) = key_package(&env, rng, "bob");
    // No path, so Bob's only private key is his leaf's, which a later
    // tree still holds.
    let (_, welcome) = commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(bob.key_package.clone()))],
            force_path: false,
            ..CommitOptions::default()
        },
    );
    let MlsMessageBody::Welcome(welcome) = welcome.expect("an Add produces a Welcome").body else {
        panic!("expected a Welcome")
    };
    let no_tree = rewrap(
        &welcome,
        &bob,
        &bob.key_package,
        &NoPsks,
        Some(&alice.sig),
        |_, info| {
            info.extensions
                .0
                .retain(|e| e.extension_type != ExtensionType::RATCHET_TREE);
        },
    );
    let tree = alice.group.state().tree().to_message();
    joins_alice(
        &join(&no_tree, &bob, Some(&tree), &NoPsks).expect("joins with the tree"),
        &alice,
    );
    let _ = commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            force_path: true,
            ..CommitOptions::default()
        },
    );
    let later = alice.group.state().tree().to_message();
    assert_ne!(later, tree);
    // The tree hash is checked first: no leaf's signature, nor the
    // GroupInfo's, is verified for a tree that is not the group's.
    let crypto = common::counting::counting();
    let counted = Env {
        crypto: &crypto,
        ..env
    };
    let input = JoinInput {
        key_package: &bob.key_package,
        private: &bob.private,
        ratchet_tree: Some(&later),
        policy: Policy::default(),
    };
    assert_eq!(
        Group::join(&counted, &no_tree, input, &NoPsks).unwrap_err(),
        Error::Check(Check::TreeHash)
    );
    assert_eq!(crypto.take_verified(), 0);

    let mut info = group_info(&env, &alice, true);
    info.group_context.tree_hash[0] ^= 1;
    info.signature = common::ops()
        .sign(&alice.sig, &group_info_signature_content(&info).unwrap())
        .unwrap();
    assert_eq!(
        HubGroup::from_group_info(&env, &info, None, Policy::default()).unwrap_err(),
        Error::Check(Check::TreeHash)
    );
}

/// RFC 9420 §12.4.3: a GroupInfo whose signature does not verify under
/// its signer's leaf key is refused with [`Check::GroupInfoSignature`] by
/// a joiner and by a hub; one naming a signer leaf the tree lacks is
/// refused with [`Check::SenderLeaf`].
#[test]
fn a_group_info_not_signed_by_its_signer_is_refused() {
    let rng = &mut TestRng::new(11);
    let (alice, bob, welcome) = invitation(rng);
    let forged = rewrap(
        &welcome,
        &bob,
        &bob.key_package,
        &NoPsks,
        None,
        |_, info| {
            info.signature[0] ^= 1;
        },
    );
    assert_eq!(
        join_error(&forged, &bob),
        Error::Check(Check::GroupInfoSignature)
    );
    let no_signer = rewrap(
        &welcome,
        &bob,
        &bob.key_package,
        &NoPsks,
        Some(&alice.sig),
        |_, info| info.signer = LeafIndex(5),
    );
    assert_eq!(
        join_error(&no_signer, &bob),
        Error::Check(Check::SenderLeaf)
    );

    let mut info = group_info(&env(), &alice, true);
    info.signature[0] ^= 1;
    assert_eq!(
        HubGroup::from_group_info(&env(), &info, None, Policy::default()).unwrap_err(),
        Error::Check(Check::GroupInfoSignature)
    );
}

/// RFC 9420 §12.4.3.1: a GroupInfo whose confirmation tag does not match
/// the confirmation key derived from the Welcome's secrets is refused
/// with [`Check::ConfirmationTag`], even when it is correctly signed.
#[test]
fn a_wrong_group_info_confirmation_tag_is_refused() {
    let rng = &mut TestRng::new(12);
    let (alice, bob, welcome) = invitation(rng);
    let wrong_tag = rewrap(
        &welcome,
        &bob,
        &bob.key_package,
        &NoPsks,
        Some(&alice.sig),
        |_, info| info.confirmation_tag[0] ^= 1,
    );
    assert_eq!(
        join_error(&wrong_tag, &bob),
        Error::Check(Check::ConfirmationTag)
    );
}

/// RFC 9420 §12.4.3.1: a GroupInfo whose cipher suite differs from the
/// joiner's KeyPackage is refused with [`Check::WelcomeSuite`], even when
/// the Welcome's own suite matches the KeyPackage.
#[test]
fn a_group_info_in_another_suite_is_refused() {
    let rng = &mut TestRng::new(13);
    let (alice, bob, welcome) = invitation(rng);
    let mut other_suite = rewrap(
        &welcome,
        &bob,
        &bob.key_package,
        &NoPsks,
        Some(&alice.sig),
        |_, info| {
            info.group_context.cipher_suite =
                CipherSuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_ED25519;
        },
    );
    other_suite.cipher_suite = common::SUITE;
    assert_eq!(
        join_error(&other_suite, &bob),
        Error::Check(Check::WelcomeSuite)
    );
}

/// RFC 9420 §12.4.3.1: a path secret whose derived private keys do not
/// match the public keys on the joiner's path is refused with
/// [`Check::PathKeyMismatch`].
#[test]
fn a_path_secret_not_matching_the_tree_is_refused() {
    let rng = &mut TestRng::new(14);
    let (_, bob, welcome) = invitation(rng);
    let wrong_secret = rewrap(&welcome, &bob, &bob.key_package, &NoPsks, None, |s, _| {
        assert!(s.path_secret.is_some(), "the commit has a path");
        s.path_secret = Some(PathSecret {
            path_secret: vec![7; 32],
        });
    });
    assert_eq!(
        join_error(&wrong_secret, &bob),
        Error::Check(Check::PathKeyMismatch)
    );
}

/// RFC 9420 §12.4.3.1: a Welcome whose GroupInfo lacks the ratchet tree
/// is refused with [`Check::NoRatchetTree`] unless the joiner supplies
/// the tree, with which it joins.
#[test]
fn a_join_needs_the_ratchet_tree() {
    let rng = &mut TestRng::new(15);
    let (alice, bob, welcome) = invitation(rng);
    let no_tree = rewrap(
        &welcome,
        &bob,
        &bob.key_package,
        &NoPsks,
        Some(&alice.sig),
        |_, info| {
            info.extensions
                .0
                .retain(|e| e.extension_type != ExtensionType::RATCHET_TREE);
        },
    );
    assert_eq!(
        join_error(&no_tree, &bob),
        Error::Check(Check::NoRatchetTree)
    );
    let tree = alice.group.state().tree().to_message();
    let joined = join(&no_tree, &bob, Some(&tree), &NoPsks).expect("joins with the tree");
    joins_alice(&joined, &alice);
}

/// RFC 9420 §12.4.3 and §13.4: a GroupInfo extension of a type the
/// joiner does not know is ignored; the join succeeds into Alice's
/// epoch.
#[test]
fn unknown_group_info_extensions_are_ignored() {
    let rng = &mut TestRng::new(16);
    let (alice, bob, welcome) = invitation(rng);
    let with_unknown = rewrap(
        &welcome,
        &bob,
        &bob.key_package,
        &NoPsks,
        Some(&alice.sig),
        |_, info| {
            info.extensions.0.push(Extension {
                extension_type: ExtensionType(0xf00d),
                extension_data: vec![1, 2, 3],
            });
        },
    );
    joins_alice(
        &join(&with_unknown, &bob, None, &NoPsks).expect("joins"),
        &alice,
    );
}

/// Lets `edit` change the ratchet tree in `info`'s `ratchet_tree`
/// extension, then makes `info` consistent with the changed tree as a
/// dishonest committer could: the context's `tree_hash` is recomputed,
/// and so is the confirmation tag, from `joiner_secret` with no PSKs. The
/// caller re-signs it.
fn change_tree(info: &mut GroupInfo, joiner_secret: &[u8], edit: impl FnOnce(&mut PublicTree)) {
    let ops = common::ops();
    let message: RatchetTree = info
        .extensions
        .decode_ext(ExtensionType::RATCHET_TREE)
        .expect("the ratchet tree decodes")
        .expect("the GroupInfo carries the ratchet tree");
    let mut tree = PublicTree::from_message(&message).expect("the tree is well formed");
    edit(&mut tree);
    let extension = info
        .extensions
        .0
        .iter_mut()
        .find(|e| e.extension_type == ExtensionType::RATCHET_TREE)
        .expect("the GroupInfo carries the ratchet tree");
    extension.extension_data =
        emls_codec::Encode::to_bytes(&tree.to_message()).expect("trees encode");
    info.group_context.tree_hash = tree.tree_hash(ops).expect("the tree hashes");
    let secrets = schedule::from_joiner(
        ops,
        Secret::new(joiner_secret.to_vec()),
        &schedule::zero_secret(ops),
        &emls_codec::Encode::to_bytes(&info.group_context).expect("contexts encode"),
    )
    .expect("the epoch secrets derive");
    info.confirmation_tag = ops.mac(
        secrets.confirmation_key.as_bytes(),
        &info.group_context.confirmed_transcript_hash,
    );
}

/// RFC 9420 §12.4.3.1: a joiner verifies the integrity of the ratchet
/// tree, and a hub that starts from a GroupInfo does the same: a tree
/// whose leaf signature is broken is refused with
/// [`TreeError::LeafSignature`], even when the GroupInfo's tree hash,
/// confirmation tag and signature all match it. Only tree validation
/// stands between such a Welcome and a join.
#[test]
fn a_tree_that_does_not_validate_is_refused() {
    let rng = &mut TestRng::new(20);
    let (alice, bob, welcome) = invitation(rng);
    let break_leaf_signature = |tree: &mut PublicTree| {
        let mut leaf = tree.leaf(LeafIndex(0)).expect("Alice's leaf").clone();
        leaf.signature[0] ^= 1;
        tree.set_node(LeafIndex(0).node(), Some(Node::Leaf(Box::new(leaf))))
            .expect("a leaf fits at a leaf position");
    };
    let consistent = rewrap(
        &welcome,
        &bob,
        &bob.key_package,
        &NoPsks,
        Some(&alice.sig),
        |secrets, info| change_tree(info, &secrets.joiner_secret, |_| {}),
    );
    joins_alice(
        &join(&consistent, &bob, None, &NoPsks).expect("the re-sealed Welcome joins"),
        &alice,
    );
    let broken = rewrap(
        &welcome,
        &bob,
        &bob.key_package,
        &NoPsks,
        Some(&alice.sig),
        |secrets, info| change_tree(info, &secrets.joiner_secret, break_leaf_signature),
    );
    assert_eq!(
        join_error(&broken, &bob),
        Error::Tree(TreeError::LeafSignature(emls::tree::LeafIndex(0)))
    );

    let mut info = group_info(&env(), &alice, true);
    change_tree(&mut info, &[0; 32], break_leaf_signature);
    info.signature = common::ops()
        .sign(&alice.sig, &group_info_signature_content(&info).unwrap())
        .unwrap();
    assert_eq!(
        HubGroup::from_group_info(&env(), &info, None, Policy::default()).unwrap_err(),
        Error::Tree(TreeError::LeafSignature(emls::tree::LeafIndex(0)))
    );
}

/// RFC 9420 §12.4.3.1: a Welcome whose group secrets are sealed for a
/// KeyPackage whose leaf is not in the tree is refused with
/// [`Check::WelcomeNotForUs`].
#[test]
fn a_welcome_for_a_leaf_not_in_the_tree_is_refused() {
    let rng = &mut TestRng::new(17);
    let (_, bob, welcome) = invitation(rng);
    let (dave, _) = key_package(&env(), rng, "dave");
    let for_dave = rewrap(&welcome, &bob, &dave.key_package, &NoPsks, None, |_, _| {});
    assert_eq!(
        join_error(&for_dave, &dave),
        Error::Check(Check::WelcomeNotForUs)
    );
}

/// RFC 9420 §12.4.3.1: a Welcome whose `cipher_suite` is not the
/// joiner's KeyPackage's is refused with [`Check::WelcomeSuite`], even
/// though its secrets would decrypt.
#[test]
fn a_welcome_in_another_suite_is_refused() {
    let rng = &mut TestRng::new(19);
    let (alice, bob, welcome) = invitation(rng);
    joins_alice(
        &join(&welcome, &bob, None, &NoPsks).expect("the unchanged Welcome joins"),
        &alice,
    );
    let mut other_suite = welcome;
    other_suite.cipher_suite = CipherSuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_ED25519;
    assert_eq!(
        join_error(&other_suite, &bob),
        Error::Check(Check::WelcomeSuite)
    );
}

/// An external PSK ID named by one byte, with a fixed nonce.
fn external_psk(id: u8) -> PreSharedKeyId {
    PreSharedKeyId {
        psk: Psk::External { psk_id: vec![id] },
        psk_nonce: vec![id; 32],
    }
}

/// RFC 9420 §12.4.1 and §12.3: the Welcome of a commit with two
/// PreSharedKey proposals lists their PSKs in proposal order, not sorted;
/// the joiner derives the PSK secret in that order and joins, and the
/// same Welcome with the PSKs swapped is refused.
#[test]
fn welcome_psks_keep_the_proposal_order() {
    let rng = &mut TestRng::new(18);
    let env = env();
    let mut alice = create(&env, rng, b"psks", "alice", Extensions::default());
    let (bob, _) = key_package(&env, rng, "bob");
    let store: BTreeMap<Vec<u8>, Vec<u8>> = [(vec![b'z'], vec![1; 32]), (vec![b'a'], vec![2; 32])]
        .into_iter()
        .collect();
    let ids = [external_psk(b'z'), external_psk(b'a')];
    let step = alice
        .group
        .commit(
            &env,
            rng,
            CommitOptions {
                proposals: vec![
                    Proposal::Psk(ids[0].clone()),
                    Proposal::Add(Box::new(bob.key_package.clone())),
                    Proposal::Psk(ids[1].clone()),
                ],
                ratchet_tree_in_welcome: true,
                ..CommitOptions::default()
            },
            &store,
        )
        .expect("commit starts");
    let out = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: common::ops(),
            key: &alice.sig,
        },
    )
    .expect("commit completes");
    let _ = alice.group.merge(out.staged).expect("merges");
    let MlsMessageBody::Welcome(welcome) = out.welcome.expect("a Welcome").body else {
        panic!("expected a Welcome")
    };

    let kp_ref = key_package_ref(common::ops(), &bob.key_package).unwrap();
    let secrets = decrypt_group_secrets(
        common::ops(),
        &welcome,
        common::SUITE,
        &kp_ref,
        &bob.private.init_key,
    )
    .unwrap();
    assert_eq!(secrets.psks, ids);
    joins_alice(&join(&welcome, &bob, None, &store).expect("joins"), &alice);

    let swapped = rewrap(&welcome, &bob, &bob.key_package, &store, None, |s, _| {
        s.psks.reverse();
    });
    assert_eq!(
        join(&swapped, &bob, None, &store).unwrap_err(),
        Error::Check(Check::ConfirmationTag)
    );
}

/// HPKE private keys carry no suite tag (OpenMLS #1514): a group's keys
/// are stored with the group, whose suite never changes, and a
/// KeyPackage's are passed with the KeyPackage, which names its suite.
/// What a tag would catch is a key used with the wrong KeyPackage, such
/// as one of the same client's KeyPackages for another suite, as after a
/// ReInit. Bob has KeyPackages in suites 1 and 3, which share their KEM,
/// X25519, so either's keys parse as the other's. Joining from a
/// Welcome to his suite 1 KeyPackage with the private keys of his suite
/// 3 one is refused: the init key does not open the Welcome, and a leaf
/// key that does not match the tree's is refused as `PathKeyMismatch`.
#[test]
fn private_keys_of_another_keypackage_are_refused() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(9);
    let mut alice = create(&env, rng, b"suites", "alice", Extensions::default());
    let (bob, _) = key_package(&env, rng, "bob");
    let other_suite = CipherSuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_ED25519;
    let other_ops = RustCryptoProvider.suite(other_suite).expect("suite 3");
    let (other_sig, public) = other_ops.signature_key_pair(rng).expect("key generation");
    let step = create_key_package(
        &env,
        rng,
        KeyPackageParams {
            cipher_suite: other_suite,
            credential: common::credential("bob"),
            signature_key: public,
            capabilities: Capabilities::default(),
            lifetime: common::MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
        },
    )
    .expect("starts");
    let other = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: other_ops,
            key: &other_sig,
        },
    )
    .expect("creates");
    let (_, welcome) = commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(bob.key_package.clone()))],
            ..CommitOptions::default()
        },
    );
    let MlsMessageBody::Welcome(welcome) = welcome.expect("a Welcome").body else {
        panic!("a Welcome")
    };
    let join = |private: &KeyPackagePrivate| {
        Group::join(
            &env,
            &welcome,
            JoinInput {
                key_package: &bob.key_package,
                private,
                ratchet_tree: None,
                policy: Policy::default(),
            },
            &NoPsks,
        )
        .map(|_| ())
    };
    assert!(
        matches!(join(&other.private), Err(Error::Crypto(_))),
        "the other init key"
    );
    let mixed = KeyPackagePrivate {
        init_key: bob.private.init_key.clone(),
        encryption_key: other.private.encryption_key.clone(),
    };
    assert_eq!(
        join(&mixed),
        Err(Error::Check(Check::PathKeyMismatch)),
        "the other leaf key"
    );
    join(&bob.private).expect("Bob's own keys join");
}

/// With `welcome_per_joiner`, a commit adding two members makes a Welcome
/// for each, naming only that member's KeyPackage and holding only its
/// secrets, with one encryption of the GroupInfo shared between them and
/// no combined Welcome. Each joiner joins from its own, at the leaf the
/// Welcome is listed for, into the committer's epoch, and neither joins
/// from the other's.
#[test]
fn a_commit_makes_one_welcome_per_joiner() {
    let rng = &mut TestRng::new(113);
    let env = env();
    let mut alice = create(&env, rng, b"per joiner", "alice", Extensions::default());
    let (bob, _) = key_package(&env, rng, "bob");
    let (carol, _) = key_package(&env, rng, "carol");
    let step = alice
        .group
        .commit(
            &env,
            rng,
            CommitOptions {
                proposals: vec![
                    Proposal::Add(Box::new(bob.key_package.clone())),
                    Proposal::Add(Box::new(carol.key_package.clone())),
                ],
                welcome_per_joiner: true,
                ..CommitOptions::default()
            },
            &NoPsks,
        )
        .expect("commit starts");
    let out = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: common::ops(),
            key: &alice.sig,
        },
    )
    .expect("commit completes");
    let (_, changes) = alice.group.merge(out.staged).expect("merges");
    alice.persist(&changes, env.registry);
    assert!(out.welcome.is_none(), "no combined Welcome");

    let ops = common::ops();
    let joiners = [&bob, &carol];
    assert_eq!(out.joiner_welcomes.len(), joiners.len());
    let welcomes: Vec<Welcome> = out
        .joiner_welcomes
        .iter()
        .map(|w| match &w.welcome.body {
            MlsMessageBody::Welcome(welcome) => welcome.clone(),
            other => panic!("expected a Welcome, got {other:?}"),
        })
        .collect();
    for ((entry, welcome), (expected_leaf, kp)) in out
        .joiner_welcomes
        .iter()
        .zip(&welcomes)
        .zip([(LeafIndex(1), &bob), (LeafIndex(2), &carol)])
    {
        let kp_ref = key_package_ref(ops, &kp.key_package).expect("hashes");
        assert_eq!(entry.leaf, expected_leaf);
        assert_eq!(entry.key_package_ref, kp_ref);
        let named: Vec<&[u8]> = welcome.secrets.iter().map(|s| &s.new_member[..]).collect();
        assert_eq!(named, [&kp_ref[..]], "only the joiner's own secrets");
        assert_eq!(
            welcome.encrypted_group_info, welcomes[0].encrypted_group_info,
            "the GroupInfo is encrypted once"
        );
        let joined = join(welcome, kp, None, &NoPsks).expect("joins from its own Welcome");
        joins_alice(&joined, &alice);
        assert_eq!(joined.group.own_leaf(), expected_leaf);
    }
    assert!(matches!(
        join_error(&welcomes[0], &carol),
        Error::Check(Check::WelcomeNotForUs)
    ));
    assert!(matches!(
        join_error(&welcomes[1], &bob),
        Error::Check(Check::WelcomeNotForUs)
    ));
}
