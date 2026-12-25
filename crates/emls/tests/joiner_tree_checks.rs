//! A client joining a group validates the ratchet tree it is given
//! (RFC 9420 §7.3, §7.9.2, §12.4.3.1) whichever way it joins: by Welcome,
//! by external commit, or as a hub observing from a GroupInfo. Each test
//! hands the joiner a GroupInfo that a member signed again over a
//! tampered tree, with the tree hash, and for a Welcome the confirmation
//! tag, made to match, so that only the tree check can refuse it.

extern crate alloc;

mod common;

use alloc::boxed::Box;
use common::{
    MAX_LIFETIME, SUITE, commit, credential, group_info, key_package, ops, rewrap, three,
};
use emls::group::{CommitOptions, CreateParams, ExternalJoinParams, Group, JoinInput, NoPsks};
use emls::hub::HubGroup;
use emls::messages::{
    Capabilities, CredentialType, Extension, ExtensionType, Extensions, GroupInfo, MlsMessageBody,
    Node, Proposal, ProposalType, RatchetTree, RequiredCapabilities,
};
use emls::registry::Registry;
use emls::schedule;
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls::tree::{LeafIndex, NodeIndex, PublicTree, TreeError};
use emls::welcome::group_info_signature_content;
use emls::{Env, Error};
use emls_codec::Encode;
use emls_crypto::{Secret, SignaturePrivateKey, labeled};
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

/// Replaces the ratchet tree in `info`'s `ratchet_tree` extension with
/// the tree `tamper` makes of it, and sets the group context's tree hash
/// to the new tree's. The GroupInfo's signature and confirmation tag are
/// left for the caller to redo.
///
/// # Panics
///
/// Panics if `info` carries no ratchet tree.
fn tamper_tree(info: &mut GroupInfo, tamper: impl FnOnce(&mut PublicTree)) {
    let message: RatchetTree = info
        .extensions
        .decode_ext(ExtensionType::RATCHET_TREE)
        .expect("the ratchet tree decodes")
        .expect("the GroupInfo carries the tree");
    let mut tree = PublicTree::from_message(&message).expect("the group's tree is well formed");
    tamper(&mut tree);
    info.group_context.tree_hash = tree.tree_hash(ops()).expect("the tree hashes");
    let ext = info
        .extensions
        .0
        .iter_mut()
        .find(|e| e.extension_type == ExtensionType::RATCHET_TREE)
        .expect("the GroupInfo carries the tree");
    *ext = Extension {
        extension_type: ExtensionType::RATCHET_TREE,
        extension_data: tree.to_message().to_bytes().expect("the tree encodes"),
    };
}

/// Signs `info` again with `key`, its signer's key.
fn resign(info: &mut GroupInfo, key: &SignaturePrivateKey) {
    let content = group_info_signature_content(info).expect("GroupInfos encode");
    info.signature = ops().sign(key, &content).expect("signs");
}

/// Flips a bit of the `parent_hash` field of the parent at `node`. Its
/// own key is unchanged, so a joiner's path secret still matches it, but
/// neither it nor the parent above it chains to a descendant any more.
fn break_parent_hash(node: u32) -> impl FnOnce(&mut PublicTree) {
    move |tree| {
        let mut parent = tree
            .parent(NodeIndex(node))
            .expect("the committer's path left a parent there")
            .clone();
        parent.parent_hash[0] ^= 1;
        tree.set_node(NodeIndex(node), Some(Node::Parent(Box::new(parent))))
            .expect("a parent position takes a parent");
    }
}

/// RFC 9420 §7.9.2: "When joining a group, the new member MUST
/// authenticate that each non-blank parent node P is parent-hash valid."
/// A joiner by Welcome is refused a tree whose parent at node 1 no longer
/// chains to the leaf below it, with `TreeError::ParentHash`, although
/// the GroupInfo's signature, tree hash and confirmation tag all match
/// the tampered tree; the untampered Welcome joins.
#[test]
fn a_welcome_joiner_checks_parent_hashes() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(70);
    let [mut alice, _bob, _carol] = three(&env, rng);
    let (dave_kp, _) = key_package(&env, rng, "dave");
    let (_, welcome) = commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(dave_kp.key_package.clone()))],
            ..CommitOptions::default()
        },
    );
    let MlsMessageBody::Welcome(welcome) = welcome.expect("an Add produces a Welcome").body else {
        panic!("expected a Welcome")
    };
    let join = |welcome| {
        Group::join(
            &env,
            welcome,
            JoinInput {
                key_package: &dave_kp.key_package,
                private: &dave_kp.private,
                ratchet_tree: None,
                policy: Policy::default(),
            },
            &NoPsks,
        )
        .map(|_| ())
    };
    let tampered = rewrap(
        &welcome,
        &dave_kp,
        &dave_kp.key_package,
        &NoPsks,
        Some(&alice.sig),
        |secrets, info| {
            tamper_tree(info, break_parent_hash(1));
            let secrets = schedule::from_joiner(
                ops(),
                Secret::new(secrets.joiner_secret.clone()),
                &schedule::zero_secret(ops()),
                &info.group_context.to_bytes().expect("contexts encode"),
            )
            .expect("the epoch secrets derive");
            info.confirmation_tag = ops().mac(
                secrets.confirmation_key.as_bytes(),
                &info.group_context.confirmed_transcript_hash,
            );
        },
    );
    assert!(
        matches!(join(&tampered), Err(Error::Tree(TreeError::ParentHash(_)))),
        "{:?}",
        join(&tampered)
    );
    join(&welcome).expect("the untampered Welcome joins");
}

/// RFC 9420 §7.9.2, for the other ways in: an external joiner and a hub
/// observing the group are each refused a GroupInfo whose tree's parent
/// at node 1 no longer chains to the leaf below it, with
/// `TreeError::ParentHash`, although the GroupInfo is signed by a member
/// over the tampered tree and its hash; the untampered GroupInfo is
/// accepted by both.
#[test]
fn external_joiners_and_hubs_check_parent_hashes() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(71);
    let [alice, _bob, _carol] = three(&env, rng);
    let valid = group_info(&env, &alice, true);
    let mut tampered = valid.clone();
    tamper_tree(&mut tampered, break_parent_hash(1));
    resign(&mut tampered, &alice.sig);

    let (_, public) = ops().signature_key_pair(rng).expect("key generation");
    let mut external = |gi: &GroupInfo| {
        Group::join_external(
            &env,
            rng,
            gi,
            None,
            ExternalJoinParams {
                credential: credential("dave"),
                signature_key: public.clone(),
                capabilities: Capabilities::default(),
                leaf_extensions: Extensions::default(),
                resync: None,
                authenticated_data: Vec::new(),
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
        .map(|_| ())
    };
    assert_eq!(
        external(&tampered),
        Err(Error::Tree(TreeError::ParentHash(emls::tree::NodeIndex(1))))
    );
    external(&valid).expect("the untampered GroupInfo starts an external join");

    let hub =
        |gi: &GroupInfo| HubGroup::from_group_info(&env, gi, None, Policy::default()).map(|_| ());
    assert_eq!(
        hub(&tampered),
        Err(Error::Tree(TreeError::ParentHash(emls::tree::NodeIndex(1))))
    );
    hub(&valid).expect("the untampered GroupInfo starts a hub");
}

/// A proposal type the group requires, unknown to RFC 9420.
const REQUIRED_PROPOSAL: ProposalType = ProposalType(0xff31);
/// A credential type the group requires besides `basic`.
const REQUIRED_CREDENTIAL: CredentialType = CredentialType(0xff32);

/// RFC 9420 §7.3: "If the GroupContext has a required_capabilities
/// extension, then the required extensions, proposals, and credential
/// types MUST be listed in the LeafNode's capabilities field." Alice
/// creates a group requiring one proposal type and one credential type,
/// which her leaf lists. An external joiner and a hub are each refused,
/// with `TreeError::Capability`, a GroupInfo whose tree holds her leaf
/// with either type dropped from its capabilities, the leaf and the
/// GroupInfo signed again by her over the change; the untampered
/// GroupInfo is accepted.
#[test]
fn joiners_check_leaves_against_required_capabilities() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(72);
    let required = RequiredCapabilities {
        extension_types: Vec::new(),
        proposal_types: vec![REQUIRED_PROPOSAL],
        credential_types: vec![CredentialType::BASIC, REQUIRED_CREDENTIAL],
    };
    let capabilities = Capabilities {
        proposals: vec![REQUIRED_PROPOSAL],
        credentials: vec![CredentialType::BASIC, REQUIRED_CREDENTIAL],
        ..Capabilities::default()
    };
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let signer = KeySigner {
        ops: ops(),
        key: &sig,
    };
    let step = Group::create(
        &env,
        rng,
        CreateParams {
            group_id: b"required".to_vec(),
            cipher_suite: SUITE,
            credential: credential("alice"),
            signature_key: public,
            capabilities: capabilities.clone(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: Extensions(vec![Extension {
                extension_type: ExtensionType::REQUIRED_CAPABILITIES,
                extension_data: required.to_bytes().expect("encodes"),
            }]),
            policy: Policy::default(),
        },
    )
    .expect("creation starts");
    let alice = drive(step, &env, rng, &signer)
        .expect("creation completes")
        .group;
    let valid = drive(
        alice
            .frame_group_info(&env, emls::group::RatchetTreeExtension::Included)
            .expect("the GroupInfo frames"),
        &env,
        rng,
        &signer,
    )
    .expect("the GroupInfo completes");

    let (_, joiner) = ops().signature_key_pair(rng).expect("key generation");
    let mut external = |gi: &GroupInfo| {
        Group::join_external(
            &env,
            rng,
            gi,
            None,
            ExternalJoinParams {
                credential: credential("dave"),
                signature_key: joiner.clone(),
                capabilities: capabilities.clone(),
                leaf_extensions: Extensions::default(),
                resync: None,
                authenticated_data: Vec::new(),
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
        .map(|_| ())
    };
    let hub =
        |gi: &GroupInfo| HubGroup::from_group_info(&env, gi, None, Policy::default()).map(|_| ());
    external(&valid).expect("the untampered GroupInfo starts an external join");
    hub(&valid).expect("the untampered GroupInfo starts a hub");

    let drops: [fn(&mut Capabilities); 2] = [
        |caps| caps.proposals.retain(|t| *t != REQUIRED_PROPOSAL),
        |caps| caps.credentials.retain(|t| *t != REQUIRED_CREDENTIAL),
    ];
    for drop_type in drops {
        let mut tampered = valid.clone();
        let group_id = tampered.group_context.group_id.clone();
        tamper_tree(&mut tampered, |tree| {
            let mut leaf = tree.leaf(LeafIndex(0)).expect("Alice is at leaf 0").clone();
            drop_type(&mut leaf.capabilities);
            let tbs = leaf.tbs(&group_id, LeafIndex(0)).expect("the leaf encodes");
            leaf.signature = ops()
                .sign(
                    &sig,
                    &labeled::sign_content(b"LeafNodeTBS", &tbs).expect("the content encodes"),
                )
                .expect("signs");
            tree.set_node(NodeIndex(0), Some(Node::Leaf(Box::new(leaf))))
                .expect("node 0 is a leaf position");
        });
        resign(&mut tampered, &sig);
        assert_eq!(
            external(&tampered),
            Err(Error::Tree(TreeError::Capability(emls::tree::LeafIndex(0))))
        );
        assert_eq!(
            hub(&tampered),
            Err(Error::Tree(TreeError::Capability(emls::tree::LeafIndex(0))))
        );
    }
}

/// RFC 9420 §7.9.2: a node D is parent-hash valid for its parent P only
/// if "the intersection of P's unmerged_leaves with the subtree under C
/// is equal to the resolution of C with D removed". Alice commits with a
/// path while leaf 1 is blank, so the root's chain runs from her leaf
/// through blank node 1; she then adds Dave at leaf 1 without a path, and
/// the root lists him as unmerged. A GroupInfo whose root no longer lists
/// him, signed by Alice over that tree and its hash, keeps every parent
/// hash value intact but breaks this condition, and an external joiner
/// refuses it with `TreeError::ParentHash` naming the root; the untampered
/// GroupInfo is accepted.
#[test]
fn a_chain_through_a_blank_node_needs_its_unmerged_leaves() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(73);
    let [mut alice, _bob, _carol] = three(&env, rng);
    commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Remove(LeafIndex(1))],
            ..CommitOptions::default()
        },
    );
    let (dave, _) = key_package(&env, rng, "dave");
    commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(dave.key_package))],
            force_path: false,
            ..CommitOptions::default()
        },
    );
    let tree = alice.group.state().tree();
    assert!(tree.parent(NodeIndex(1)).is_none(), "node 1 is blank");
    assert_eq!(
        tree.parent(NodeIndex(3))
            .expect("Alice's path set the root")
            .unmerged_leaves,
        [LeafIndex(1)],
        "Dave is unmerged at the root"
    );
    let valid = group_info(&env, &alice, true);
    let mut tampered = valid.clone();
    tamper_tree(&mut tampered, |tree| {
        let mut root = tree
            .parent(NodeIndex(3))
            .expect("the root is non-blank")
            .clone();
        root.unmerged_leaves.clear();
        tree.set_node(NodeIndex(3), Some(Node::Parent(Box::new(root))))
            .expect("node 3 is a parent position");
    });
    resign(&mut tampered, &alice.sig);

    let (_, public) = ops().signature_key_pair(rng).expect("key generation");
    let mut external = |gi: &GroupInfo| {
        Group::join_external(
            &env,
            rng,
            gi,
            None,
            ExternalJoinParams {
                credential: credential("erin"),
                signature_key: public.clone(),
                capabilities: Capabilities::default(),
                leaf_extensions: Extensions::default(),
                resync: None,
                authenticated_data: Vec::new(),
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
        .map(|_| ())
    };
    assert_eq!(
        external(&tampered),
        Err(Error::Tree(TreeError::ParentHash(emls::tree::NodeIndex(3))))
    );
    external(&valid).expect("the untampered GroupInfo starts an external join");
}
