//! Every signature the caller's signer returns is verified, with the key
//! receivers will check it with, before anything it signed takes effect: a
//! signer holding the wrong key is refused with `Error::Signer` at each
//! signature an operation asks for, and the group is left unchanged.
//!
//! The exception is application data whose signer reports its public key:
//! the key is compared with the member's instead, so a wrong key is still
//! refused, while a bad signature under the right key is left to the
//! receivers.

extern crate alloc;

mod common;

use core::cell::Cell;

use common::{
    MAX_LIFETIME, Member, SUITE, create, credential, group_info, key_package, ops, three,
};
use emls::group::{CommitOptions, CreateParams, ExternalJoinParams, Group, LeafChange, NoPsks};
use emls::hub::HubGroup;
use emls::key_package::{KeyPackageParams, create_key_package};
use emls::messages::{
    Capabilities, Extension, ExtensionType, Extensions, ExternalSender, Proposal, WireFormat,
};
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::{Resume, SignResponse, Signer, Step, drive};
use emls::tree::LeafIndex;
use emls::{Env, Error};
use emls_codec::Encode;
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

/// Signs every request with the right key except request number `wrong_at`
/// (counting from 0), which it signs with another key.
struct WrongAt<'a> {
    /// The key receivers expect.
    right: &'a SignaturePrivateKey,
    /// A key nobody expects.
    wrong: SignaturePrivateKey,
    /// The request to sign with `wrong`.
    wrong_at: usize,
    /// The requests signed so far.
    signed: Cell<usize>,
}

impl<'a> WrongAt<'a> {
    /// A signer for `right` that goes wrong at request `wrong_at`.
    fn new(rng: &mut TestRng, right: &'a SignaturePrivateKey, wrong_at: usize) -> Self {
        let (wrong, _) = ops().signature_key_pair(rng).expect("key generation");
        Self {
            right,
            wrong,
            wrong_at,
            signed: Cell::new(0),
        }
    }
}

impl Signer for WrongAt<'_> {
    fn sign(&self, content: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let n = self.signed.get();
        self.signed.set(n + 1);
        let key = if n == self.wrong_at {
            &self.wrong
        } else {
            self.right
        };
        ops().sign(key, content)
    }
}

/// Counts the signature requests of `step` when every one is answered by
/// `right`, so that each can then be answered wrongly in turn.
fn requests<P: Resume>(
    mut step: Step<P, P::Output>,
    env: &Env<'_>,
    rng: &mut TestRng,
    right: &SignaturePrivateKey,
) -> usize {
    let mut n = 0;
    loop {
        match step {
            Step::Done(_) => return n,
            Step::NeedSignature(request, pending) => {
                n += 1;
                let signature = ops().sign(right, &request.content).expect("signs");
                step = pending
                    .resume(env, rng, signature)
                    .expect("the right signer completes the operation");
            }
        }
    }
}

/// Starts the operation with `start` once to count its signatures, then
/// once per signature with a signer that gets that one wrong, and asserts
/// that each wrong signature is refused as the signer's.
#[track_caller]
fn refuses_each_wrong_signature<P: Resume>(
    env: &Env<'_>,
    rng: &mut TestRng,
    right: &SignaturePrivateKey,
    expected: usize,
    mut start: impl FnMut(&mut TestRng) -> Step<P, P::Output>,
) {
    let first = start(rng);
    assert_eq!(requests(first, env, rng, right), expected);
    for wrong_at in 0..expected {
        let signer = WrongAt::new(rng, right, wrong_at);
        let step = start(rng);
        let result = drive(step, env, rng, &signer);
        assert!(
            matches!(result, Err(Error::Signer)),
            "wrong signature {wrong_at} of {expected} was not refused as the signer's"
        );
    }
}

/// Both signatures of a KeyPackage, the leaf's and the package's.
#[test]
fn key_package_signatures_are_verified() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(1);
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    refuses_each_wrong_signature(&env, rng, &sig, 2, |rng| {
        create_key_package(
            &env,
            rng,
            KeyPackageParams {
                cipher_suite: SUITE,
                credential: credential("alice"),
                signature_key: public.clone(),
                capabilities: Capabilities::default(),
                lifetime: MAX_LIFETIME,
                leaf_extensions: Extensions::default(),
                extensions: Extensions::default(),
            },
        )
        .expect("KeyPackage starts")
    });
}

/// The creator's leaf signature.
#[test]
fn creator_leaf_signature_is_verified() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(2);
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    refuses_each_wrong_signature(&env, rng, &sig, 1, |rng| {
        Group::create(
            &env,
            rng,
            CreateParams {
                group_id: b"created".to_vec(),
                cipher_suite: SUITE,
                credential: credential("alice"),
                signature_key: public.clone(),
                capabilities: Capabilities::default(),
                lifetime: MAX_LIFETIME,
                leaf_extensions: Extensions::default(),
                extensions: Extensions::default(),
                policy: Policy::default(),
            },
        )
        .expect("creation starts")
    });
}

/// A commit with a path and an Add asks for three signatures: the new
/// leaf's, the commit's and the Welcome's GroupInfo's.
#[test]
fn commit_signatures_are_verified() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(3);
    let alice = create(&env, rng, b"commit", "alice", Extensions::default());
    let (bob, _) = key_package(&env, rng, "bob");
    refuses_each_wrong_signature(&env, rng, &alice.sig, 3, |rng| {
        alice
            .group
            .commit(
                &env,
                rng,
                CommitOptions {
                    proposals: vec![Proposal::Add(Box::new(bob.key_package.clone()))],
                    ..CommitOptions::default()
                },
                &NoPsks,
            )
            .expect("commit starts")
    });
}

/// OpenMLS #1981: a commit without a path asks for the commit's signature
/// and the GroupInfo's only, which were the ones left unverified.
#[test]
fn commit_signed_by_the_wrong_key_is_refused() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(9003);
    let alice = create(&env, rng, b"signer", "alice", Extensions::default());
    let (bob, _) = key_package(&env, rng, "bob");
    refuses_each_wrong_signature(&env, rng, &alice.sig, 2, |rng| {
        alice
            .group
            .commit(
                &env,
                rng,
                CommitOptions {
                    proposals: vec![Proposal::Add(Box::new(bob.key_package.clone()))],
                    force_path: false,
                    ..CommitOptions::default()
                },
                &NoPsks,
            )
            .expect("commit starts")
    });
}

/// An Update proposal's new leaf signature.
#[test]
fn update_leaf_signature_is_verified() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(4);
    let [_, bob, _] = three(&env, rng);
    refuses_each_wrong_signature(&env, rng, &bob.sig, 1, |rng| {
        bob.group
            .frame_update(
                &env,
                rng,
                LeafChange::default(),
                WireFormat::PUBLIC_MESSAGE,
                Vec::new(),
            )
            .expect("the update starts")
    });
}

/// An external joiner's new leaf signature and its commit's.
#[test]
fn external_join_signatures_are_verified() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(5);
    let alice = create(&env, rng, b"external", "alice", Extensions::default());
    let gi = group_info(&env, &alice, true);
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    refuses_each_wrong_signature(&env, rng, &sig, 2, |rng| {
        Group::join_external(
            &env,
            rng,
            &gi,
            None,
            ExternalJoinParams {
                credential: credential("bob"),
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
        .expect("the join starts")
    });
}

/// A published GroupInfo's signature, checked with the signer's leaf key:
/// Bob's, at leaf 1, so that a check with another member's key fails.
#[test]
fn published_group_info_signature_is_verified() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(8);
    let [_, bob, _] = three(&env, rng);
    refuses_each_wrong_signature(&env, rng, &bob.sig, 1, |_| {
        bob.group
            .frame_group_info(&env, emls::group::RatchetTreeExtension::Included)
            .expect("the GroupInfo frames")
    });
}

/// Sends `unsigned` content framed by `member` with a signature by a key
/// other than the member's, and asserts that it is refused as the
/// signer's and leaves the group unchanged.
#[track_caller]
fn refuses_wrong_send(
    env: &Env<'_>,
    rng: &mut TestRng,
    member: &mut Member,
    unsigned: emls::group::Unsigned,
) {
    let (wrong, _) = ops().signature_key_pair(rng).expect("key generation");
    let signature = ops()
        .sign(&wrong, &unsigned.request().content)
        .expect("signs");
    let before = common::copy(env, &member.group);
    let result = member.group.prepare_send(env, rng, unsigned, signature, 0);
    assert!(
        matches!(result, Err(Error::Signer)),
        "a message signed by the wrong key was not refused as the signer's"
    );
    assert_eq!(member.group, before, "a refused send changed the group");
}

/// Application data, a proposal and an Update proposal framed by a member
/// and signed with the wrong key are not sent, and do not advance the
/// member's ratchet, cache the proposal or keep the Update's leaf key.
#[test]
fn sent_message_signatures_are_verified() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(6);
    let [_, mut bob, _] = three(&env, rng);
    let application = bob
        .group
        .frame_application(&env, b"hello".to_vec(), Vec::new())
        .expect("frames");
    refuses_wrong_send(&env, rng, &mut bob, application);
    for wire_format in [WireFormat::PUBLIC_MESSAGE, WireFormat::PRIVATE_MESSAGE] {
        let remove = bob
            .group
            .frame_proposal(
                &env,
                Proposal::Remove(LeafIndex(2)),
                wire_format,
                Vec::new(),
            )
            .expect("frames");
        refuses_wrong_send(&env, rng, &mut bob, remove);
    }
    let step = bob
        .group
        .frame_update(
            &env,
            rng,
            LeafChange::default(),
            WireFormat::PRIVATE_MESSAGE,
            Vec::new(),
        )
        .expect("the update starts");
    let update = drive(
        step,
        &env,
        rng,
        &emls::step::KeySigner {
            ops: ops(),
            key: &bob.sig,
        },
    )
    .expect("the leaf is signed");
    refuses_wrong_send(&env, rng, &mut bob, update);
}

/// Content framed by one group is not sent in another at the same epoch,
/// even with a valid signature by the sending member's key over what it
/// was asked to sign: that covers the group it was framed in, which
/// receivers in the other would refuse.
#[test]
fn content_framed_by_another_group_is_refused() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(10);
    let framer = create(&env, rng, b"framed", "alice", Extensions::default());
    let mut other = create(&env, rng, b"sent", "alice", Extensions::default());
    assert_eq!(framer.group.state().epoch(), other.group.state().epoch());
    let unsigned = framer
        .group
        .frame_application(&env, b"hello".to_vec(), Vec::new())
        .expect("frames");
    let signature = ops()
        .sign(&other.sig, &unsigned.request().content)
        .expect("signs");
    let before = common::copy(&env, &other.group);
    let result = other.group.prepare_send(&env, rng, unsigned, signature, 0);
    assert!(
        matches!(result, Err(Error::Check(emls::Check::GroupId))),
        "content framed by another group was not refused"
    );
    assert_eq!(other.group, before, "a refused send changed the group");
}

/// A hub's proposal as an external sender, signed by a key other than the
/// one `external_senders` lists for it.
#[test]
fn hub_proposal_signature_is_verified() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(7);
    let (hub_sig, hub_pub) = ops().signature_key_pair(rng).expect("key generation");
    let senders = vec![ExternalSender {
        signature_key: hub_pub,
        credential: credential("hub"),
    }];
    let extensions = Extensions(vec![Extension {
        extension_type: ExtensionType::EXTERNAL_SENDERS,
        extension_data: senders.to_bytes().expect("encodes"),
    }]);
    let alice = create(&env, rng, b"hubbed", "alice", extensions);
    let gi = group_info(&env, &alice, true);
    let (hub, _) = HubGroup::from_group_info(&env, &gi, None, Policy::default()).expect("follows");
    let (bob, _) = key_package(&env, rng, "bob");
    let (framed, request) = hub
        .frame_proposal(
            &env,
            0,
            Proposal::Add(Box::new(bob.key_package)),
            Vec::new(),
        )
        .expect("the hub is external sender 0");
    let signature = ops().sign(&hub_sig, &request.content).expect("signs");
    hub.finish_proposal(&env, framed.clone(), signature)
        .expect("the listed key's signature is accepted");
    let signature = ops().sign(&alice.sig, &request.content).expect("signs");
    assert_eq!(
        hub.finish_proposal(&env, framed, signature),
        Err(Error::Signer)
    );
}

/// The signature key of `member`'s leaf.
fn own_key(member: &Member) -> Vec<u8> {
    member
        .group
        .state()
        .tree()
        .leaf(member.group.own_leaf())
        .expect("the member's leaf")
        .signature_key
        .clone()
}

/// Sends `unsigned` from `member` with `signature` and the reported key
/// `public_key`, and asserts that it is refused as the signer's and
/// leaves the group unchanged.
#[track_caller]
fn refuses_reported_send(
    env: &Env<'_>,
    rng: &mut TestRng,
    member: &mut Member,
    unsigned: emls::group::Unsigned,
    signature: Vec<u8>,
    public_key: &[u8],
) {
    let before = common::copy(env, &member.group);
    let response = SignResponse {
        signature,
        public_key: Some(public_key),
    };
    let result = member.group.prepare_send(env, rng, unsigned, response, 0);
    assert!(
        matches!(result, Err(Error::Signer)),
        "a send was not refused as the signer's"
    );
    assert_eq!(member.group, before, "a refused send changed the group");
}

/// Application data whose signer reports a key other than the member's is
/// refused as the signer's, whether its signature is by that other key
/// or, so that only the reported key can be at fault, by the member's.
#[test]
fn application_with_another_reported_key_is_refused() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(11);
    let [_, mut bob, _] = three(&env, rng);
    let (wrong, wrong_public) = ops().signature_key_pair(rng).expect("key generation");
    let right = bob.sig.clone();
    for key in [&wrong, &right] {
        let unsigned = bob
            .group
            .frame_application(&env, b"hello".to_vec(), Vec::new())
            .expect("frames");
        let signature = ops().sign(key, &unsigned.request().content).expect("signs");
        refuses_reported_send(&env, rng, &mut bob, unsigned, signature, &wrong_public);
    }
}

/// Application data whose signer reports the member's key is sent
/// without its signature being verified: a signature that does not
/// verify is not caught by the sender, which is the documented
/// trade-off, and every receiver refuses the message.
#[test]
fn application_with_the_reported_key_is_not_verified_by_the_sender() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(12);
    let [mut alice, mut bob, _] = three(&env, rng);
    let public = own_key(&bob);
    let unsigned = bob
        .group
        .frame_application(&env, b"hello".to_vec(), Vec::new())
        .expect("frames");
    let garbage = vec![0x5a; 64];
    let sent = bob
        .group
        .send(
            &env,
            rng,
            unsigned,
            SignResponse {
                signature: garbage,
                public_key: Some(&public),
            },
            0,
        )
        .expect("the sender does not verify the signature");
    let before = common::copy(&env, &alice.group);
    assert_eq!(
        alice.group.process(&env, &sent.message, &NoPsks),
        Err(Error::Check(emls::Check::Signature))
    );
    assert_eq!(alice.group, before, "a refused message changed the group");
}

/// Proposals are verified in full even when the signer reports the
/// member's key: one signed by another key is refused as the signer's.
#[test]
fn proposals_with_the_reported_key_are_still_verified() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(13);
    let [_, mut bob, _] = three(&env, rng);
    let public = own_key(&bob);
    let (wrong, _) = ops().signature_key_pair(rng).expect("key generation");
    for wire_format in [WireFormat::PUBLIC_MESSAGE, WireFormat::PRIVATE_MESSAGE] {
        let unsigned = bob
            .group
            .frame_proposal(
                &env,
                Proposal::Remove(LeafIndex(2)),
                wire_format,
                Vec::new(),
            )
            .expect("frames");
        let signature = ops()
            .sign(&wrong, &unsigned.request().content)
            .expect("signs");
        refuses_reported_send(&env, rng, &mut bob, unsigned, signature, &public);
    }
}
