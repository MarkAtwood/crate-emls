//! What re-encoding a signature does to a group.
//!
//! ECDSA is unforgeable but not strongly unforgeable: `(r, s)` and
//! `(r, n - s)` both satisfy the verification equation, and emls accepts
//! either, as the implementations it interoperates with do
//! (`interop/README.md`). RFC 9420 §8.2 covers the signature in
//! `ConfirmedTranscriptHashInput`, so members must agree not only that a
//! signature is valid but on its bytes.
//!
//! These tests follow a re-encoded commit into a group and record where
//! it is caught and what the members are left holding.

use emls::group::{
    CommitOptions, CreateParams, ExternalJoinParams, Group, JoinInput, NoPsks,
    RatchetTreeExtension, Received,
};
use emls::key_package::{KeyPackageParams, create_key_package};
use emls::messages::{
    Capabilities, CipherSuite, Content, Credential, Extension, ExtensionType, Extensions,
    ExternalSender, FramedContent, FramedContentAuthData, Lifetime, MlsMessage, MlsMessageBody,
    Proposal, ProtocolVersion, PublicMessage, Sender, WireFormat,
};
use emls::protect::signature_content;
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::{KeySigner, Signer as _, drive};
use emls::{Check, Env, Error};
use emls_codec::Encode;
use emls_crypto::{CryptoProvider, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// An ECDSA suite, so that signatures are re-encodable at all: the
/// EdDSA suites are not malleable this way.
const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256;

/// The longest lifetime the default policy admits.
const MAX_LIFETIME: Lifetime = Lifetime {
    not_before: 0,
    not_after: emls::state::DEFAULT_MAX_LEAF_LIFETIME,
};

/// A member's group and signature key.
struct Member {
    /// The group.
    group: Group,
    /// Its signature key.
    sig: SignaturePrivateKey,
}

/// A basic credential for `name`.
fn credential(name: &str) -> Credential {
    Credential::Basic {
        identity: name.as_bytes().to_vec(),
    }
}

/// The suite's operations.
fn ops() -> &'static dyn SuiteOps {
    RustCryptoProvider
        .suite(SUITE)
        .expect("the backend implements P-256")
}

/// Returns `signature` with `s` replaced by `n - s`: what a relay can do
/// to a signed message without holding any key.
fn reencode(signature: &[u8]) -> Vec<u8> {
    let parsed = p256::ecdsa::Signature::from_der(signature).expect("emls signs valid DER");
    let (r, s) = parsed.split_scalars();
    p256::ecdsa::Signature::from_scalars(r, -s)
        .expect("n - s is a valid scalar")
        .to_der()
        .as_bytes()
        .to_vec()
}

/// Returns `message` with its PublicMessage signature re-encoded, and
/// its membership tag left as it was.
fn reencode_message(message: &MlsMessage) -> MlsMessage {
    let mut message = message.clone();
    let MlsMessageBody::PublicMessage(public) = &mut message.body else {
        panic!("expected a PublicMessage")
    };
    public.auth.signature = reencode(public.auth.signature.as_ref());
    message
}

/// Creates a group of Alice, Bob and Carol, whose context carries
/// `extensions`.
fn three(env: &Env<'_>, rng: &mut TestRng, extensions: Extensions) -> (Member, Member, Member) {
    let ops = ops();
    let (sig, public) = ops.signature_key_pair(rng).expect("key generation");
    let step = Group::create(
        env,
        rng,
        CreateParams {
            group_id: b"reencoding".to_vec(),
            cipher_suite: SUITE,
            credential: credential("alice"),
            signature_key: public,
            capabilities: Capabilities::default(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions,
            policy: Policy::default(),
        },
    )
    .expect("creation starts");
    let group = drive(step, env, rng, &KeySigner { ops, key: &sig })
        .expect("creates")
        .group;
    let mut alice = Member { group, sig };

    let mut joiners = Vec::new();
    for name in ["bob", "carol"] {
        let (sig, public) = ops.signature_key_pair(rng).expect("key generation");
        let step = create_key_package(
            env,
            rng,
            KeyPackageParams {
                cipher_suite: SUITE,
                credential: credential(name),
                signature_key: public,
                capabilities: Capabilities::default(),
                lifetime: MAX_LIFETIME,
                leaf_extensions: Extensions::default(),
                extensions: Extensions::default(),
            },
        )
        .expect("KeyPackage starts");
        let kp =
            drive(step, env, rng, &KeySigner { ops, key: &sig }).expect("KeyPackage completes");
        joiners.push((kp, sig));
    }
    let step = alice
        .group
        .commit(
            env,
            rng,
            CommitOptions {
                proposals: joiners
                    .iter()
                    .map(|(kp, _)| Proposal::Add(Box::new(kp.key_package.clone())))
                    .collect(),
                ..CommitOptions::default()
            },
            &NoPsks,
        )
        .expect("commit starts");
    let out = drive(
        step,
        env,
        rng,
        &KeySigner {
            ops,
            key: &alice.sig,
        },
    )
    .expect("commit completes");
    let _ = alice.group.merge(out.staged).expect("merges");
    let MlsMessageBody::Welcome(welcome) = out.welcome.expect("a Welcome").body else {
        panic!("expected a Welcome")
    };
    let mut joined = joiners.into_iter().map(|(kp, sig)| {
        let group = Group::join(
            env,
            &welcome,
            JoinInput {
                key_package: &kp.key_package,
                private: &kp.private,
                ratchet_tree: None,
                policy: Policy::default(),
            },
            &NoPsks,
        )
        .expect("joins")
        .group;
        Member { group, sig }
    });
    let bob = joined.next().expect("Bob joined");
    let carol = joined.next().expect("Carol joined");
    (alice, bob, carol)
}

/// A member's PublicMessage commit carries a membership tag over the
/// signature, so re-encoding it is caught there, before the signature is
/// even checked: emls answers `Check::MembershipTag` and the member
/// stays where it was.
#[test]
fn a_reencoded_member_commit_fails_its_membership_tag() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(0x5171);
    let (alice, mut bob, mut carol) = three(&env, rng, Extensions::default());

    let step = alice
        .group
        .commit(
            &env,
            rng,
            CommitOptions {
                force_path: true,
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
            ops: ops(),
            key: &alice.sig,
        },
    )
    .expect("commit completes");

    let epoch = bob.group.state().epoch();
    assert_eq!(
        bob.group
            .process(&env, &reencode_message(&out.message), &NoPsks)
            .map(|_| ()),
        Err(Error::Check(Check::MembershipTag)),
        "the membership tag covers the signature"
    );
    assert_eq!(bob.group.state().epoch(), epoch, "Bob is unchanged");

    // The original still processes, so the group is not broken by the
    // attempt: only the re-encoded copy is refused.
    for m in [&mut bob, &mut carol] {
        assert!(matches!(
            m.group
                .process(&env, &out.message, &NoPsks)
                .expect("the original processes"),
            (Received::Commit { .. }, _)
        ));
    }
}

/// An external commit has no membership tag (RFC 9420 §6.1: it is
/// present only for a sender that is a member), so a re-encoded one
/// reaches the signature check and passes it. What stops it is the
/// confirmation tag: the receiver's confirmed transcript hash is over
/// the signature it was given, so it derives a different epoch and the
/// committer's tag does not match.
///
/// The group still partitions. A relay holding no key material gives
/// one member the original and another the re-encoded copy, and the
/// second cannot process a commit the rest of the group has applied: it
/// is left behind at its old epoch, with no way to tell a mangled
/// signature from a bad commit, and has to resync. The signature's own
/// check does not catch it.
#[test]
fn a_reencoded_external_commit_passes_its_signature_and_fails_its_confirmation_tag() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(0x5172);
    let (alice, mut bob, mut carol) = three(&env, rng, Extensions::default());

    let step = alice
        .group
        .frame_group_info(&env, RatchetTreeExtension::Included)
        .expect("GroupInfo frames");
    let group_info = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &alice.sig,
        },
    )
    .expect("GroupInfo completes");

    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = Group::join_external(
        &env,
        rng,
        &group_info,
        None,
        ExternalJoinParams {
            credential: credential("dave"),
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
    .expect("the join starts");
    let joined = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &sig,
        },
    )
    .expect("the join completes");

    let MlsMessageBody::PublicMessage(original) = &joined.message.body else {
        panic!("an external commit is a PublicMessage")
    };
    assert!(
        original.membership_tag.is_none(),
        "an external commit carries no membership tag"
    );
    let reencoded = reencode_message(&joined.message);
    assert_ne!(
        joined.message.to_bytes().expect("encodes"),
        reencoded.to_bytes().expect("encodes"),
        "the two encodings differ on the wire"
    );

    // Carol gets the re-encoded copy. The signature verifies; the
    // confirmation tag does not.
    let before = carol.group.state().epoch();
    assert_eq!(
        carol.group.process(&env, &reencoded, &NoPsks).map(|_| ()),
        Err(Error::Check(Check::ConfirmationTag)),
        "not Check::Signature: the re-encoded signature is valid"
    );
    assert_eq!(
        carol.group.state().epoch(),
        before,
        "Carol is left at her old epoch"
    );

    // Bob gets the original and moves on, so the group is partitioned:
    // Bob and Dave share an epoch Carol cannot reach from the copy she
    // was given.
    assert!(matches!(
        bob.group
            .process(&env, &joined.message, &NoPsks)
            .expect("the original processes"),
        (Received::Commit { .. }, _)
    ));
    assert_ne!(
        bob.group.state().epoch(),
        carol.group.state().epoch(),
        "Bob advanced and Carol did not"
    );
    assert_eq!(
        bob.group.epoch_authenticator(),
        joined.group.epoch_authenticator(),
        "Bob and the joiner agree"
    );

    // And Carol can still catch up from the original, so what she was
    // denied was this delivery, not the epoch.
    assert!(matches!(
        carol
            .group
            .process(&env, &joined.message, &NoPsks)
            .expect("the original processes for Carol too"),
        (Received::Commit { .. }, _)
    ));
    assert_eq!(
        carol.group.epoch_authenticator(),
        bob.group.epoch_authenticator(),
        "Carol catches up once she is given what was signed"
    );
}

/// A PublicMessage for `member`'s current epoch carrying `content` from
/// `sender`, signed with `key`. A sender that is not a member has no
/// membership tag, and a proposal has no confirmation tag, so nothing
/// here covers the signature but the signature itself.
fn signed_public(
    member: &Member,
    sender: Sender,
    content: Content,
    key: &SignaturePrivateKey,
) -> MlsMessage {
    let context = member.group.state().context();
    let content = FramedContent {
        group_id: context.group_id.clone(),
        epoch: context.epoch,
        sender,
        authenticated_data: Vec::new(),
        content,
    };
    let tbs = signature_content(WireFormat::PUBLIC_MESSAGE, &content, context).expect("encodes");
    let signature = KeySigner { ops: ops(), key }.sign(&tbs).expect("signs");
    MlsMessage {
        version: ProtocolVersion::MLS10,
        body: MlsMessageBody::PublicMessage(PublicMessage {
            content,
            auth: FramedContentAuthData {
                signature,
                confirmation_tag: None,
            },
            membership_tag: None,
        }),
    }
}

/// The references `member` holds for its cached proposals.
fn cached_refs(member: &Member) -> Vec<Vec<u8>> {
    member
        .group
        .state()
        .proposals_in_arrival_order()
        .map(|(reference, _)| reference.0.clone())
        .collect()
}

/// A new member's own Add proposal has neither tag: its sender is not a
/// member, so there is no membership tag, and it is not a commit, so
/// there is no confirmation tag. Nothing covers its signature, and
/// `ProposalRef` is a hash over the signed content (§5.2), so two
/// members given the two encodings cache the same proposal under
/// different references.
///
/// This is the case neither tag catches, and it is stickier than a
/// re-encoded commit. A member that cached the other encoding cannot
/// resolve the reference the committer named, so it refuses the commit,
/// and re-delivering that commit does not help: it has to be given the
/// proposal as the committer saw it, and only then the commit. A relay
/// that re-encodes one proposal on its way to one member keeps that
/// member out of every commit naming it, holding no key material and
/// repeating the trick as often as it likes.
///
/// emls's `new_member_proposals` policy is off by default, so the case
/// tested here needs a group to have turned it on. The companion test
/// `a_reencoded_external_sender_proposal_splits_the_cache_with_no_policy_set`
/// reaches the same split with no policy changed at all.
///
/// The group still does not fork. The refusing member applies nothing,
/// and once given the committer's bytes it catches up exactly. emls is
/// doing the right thing throughout: refusing a reference it cannot
/// resolve is what RFC 9420 §12.4.2 requires, and is the check bcmls is
/// missing (see `interop/README.md`).
///
/// Both proposal tests here were run against an `engine::resolve_proposals`
/// patched to drop an unresolvable reference, which is bcmls's bug, to
/// confirm they pin that check and not merely the divergence of the two
/// references. They fail, and how they fail is worth recording: the
/// refusal becomes `Check::ParentHash` rather than acceptance, because
/// the commit's path binds a tree built with the proposal applied. So
/// §12.4.2 is not the only thing standing between this and a fork — but
/// it is the one that names the problem, and without it a receiver is
/// told its tree is wrong rather than that it is missing a proposal.
#[test]
fn a_reencoded_proposal_is_cached_under_a_different_reference() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(0x5173);
    let (mut alice, mut bob, mut carol) = three(&env, rng, Extensions::default());
    for m in [&mut alice, &mut bob, &mut carol] {
        let _ = m
            .group
            .set_policy(Policy {
                new_member_proposals: true,
                ..Policy::default()
            })
            .expect("sets the policy");
    }

    // Mallory asks to join with her own Add, signed only by the key in
    // her KeyPackage.
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = create_key_package(
        &env,
        rng,
        KeyPackageParams {
            cipher_suite: SUITE,
            credential: credential("mallory"),
            signature_key: public,
            capabilities: Capabilities::default(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
        },
    )
    .expect("KeyPackage starts");
    let kp = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &sig,
        },
    )
    .expect("KeyPackage completes");
    let proposal = signed_public(
        &alice,
        Sender::NewMemberProposal,
        Content::Proposal(Proposal::Add(Box::new(kp.key_package))),
        &sig,
    );
    let MlsMessageBody::PublicMessage(public_message) = &proposal.body else {
        panic!("a PublicMessage")
    };
    assert!(
        public_message.membership_tag.is_none() && public_message.auth.confirmation_tag.is_none(),
        "neither tag covers this signature"
    );
    let reencoded = reencode_message(&proposal);

    // Alice gets what was signed, Bob the re-encoded copy. Both accept,
    // since both signatures verify.
    assert!(matches!(
        alice
            .group
            .process(&env, &proposal, &NoPsks)
            .expect("Alice accepts the proposal"),
        (Received::Proposal { .. }, _)
    ));
    assert!(matches!(
        bob.group
            .process(&env, &reencoded, &NoPsks)
            .expect("Bob accepts the re-encoded copy"),
        (Received::Proposal { .. }, _)
    ));
    assert!(matches!(
        carol
            .group
            .process(&env, &proposal, &NoPsks)
            .expect("Carol accepts the proposal"),
        (Received::Proposal { .. }, _)
    ));

    // The references differ, which no tag would have caught.
    assert_eq!(cached_refs(&alice), cached_refs(&carol), "Alice and Carol");
    assert_ne!(
        cached_refs(&alice),
        cached_refs(&bob),
        "Bob cached the same proposal under a different reference"
    );

    // Alice commits it by reference. Carol follows; Bob cannot resolve
    // what Alice named.
    let step = alice
        .group
        .commit(&env, rng, CommitOptions::default(), &NoPsks)
        .expect("commit starts");
    let out = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &alice.sig,
        },
    )
    .expect("commit completes");
    let _ = alice.group.merge(out.staged).expect("merges");
    assert!(matches!(
        carol
            .group
            .process(&env, &out.message, &NoPsks)
            .expect("Carol follows"),
        (Received::Commit { .. }, _)
    ));

    let epoch = bob.group.state().epoch();
    assert_eq!(
        bob.group.process(&env, &out.message, &NoPsks).map(|_| ()),
        Err(Error::Check(Check::UnknownProposal)),
        "Bob holds the proposal, but not under the reference Alice named"
    );
    assert_eq!(bob.group.state().epoch(), epoch, "Bob is unchanged");

    // Re-delivering the commit does not help: Bob's cache is the
    // problem, not the delivery.
    assert_eq!(
        bob.group.process(&env, &out.message, &NoPsks).map(|_| ()),
        Err(Error::Check(Check::UnknownProposal)),
        "the same refusal however often the commit arrives"
    );

    // Giving Bob the proposal as Alice saw it, and then the commit, puts
    // him back with the others: nothing forked, he was only kept out.
    assert!(matches!(
        bob.group
            .process(&env, &proposal, &NoPsks)
            .expect("Bob accepts the original too"),
        (Received::Proposal { .. }, _)
    ));
    assert!(matches!(
        bob.group
            .process(&env, &out.message, &NoPsks)
            .expect("now the commit resolves"),
        (Received::Commit { .. }, _)
    ));
    assert_eq!(
        bob.group.epoch_authenticator(),
        alice.group.epoch_authenticator(),
        "Bob ends where Alice and Carol are"
    );
}

/// The same split as the new-member case, but reached without any
/// member opting into anything.
///
/// A `Sender::External` proposal has no membership tag either — its
/// sender is not a member — and is not a commit, so no confirmation tag
/// covers it. A group is exposed the moment it registers an external
/// sender, which is a group-context extension rather than a local
/// policy: `new_member_proposals` is off by default and gates the other
/// case, but nothing gates this one.
///
/// Registering an external sender is also the ordinary deployment: a
/// delivery service that adds and removes members on an application's
/// behalf is exactly what RFC 9420 §12.1.8 is for. So this, not the
/// new-member case, is the shape most groups would meet.
#[test]
fn a_reencoded_external_sender_proposal_splits_the_cache_with_no_policy_set() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(0x5174);

    // The group registers one external sender: a hub that may propose.
    let (server, server_public) = ops().signature_key_pair(rng).expect("key generation");
    let senders = vec![ExternalSender {
        signature_key: server_public,
        credential: credential("server"),
    }];
    let extensions = Extensions(vec![Extension {
        extension_type: ExtensionType::EXTERNAL_SENDERS,
        extension_data: senders.to_bytes().expect("external senders encode"),
    }]);
    let (mut alice, mut bob, mut carol) = three(&env, rng, extensions);
    assert!(
        !alice.group.state().policy().new_member_proposals,
        "no policy was changed: this case does not need one"
    );

    // The hub proposes adding Mallory, signed with its registered key.
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = create_key_package(
        &env,
        rng,
        KeyPackageParams {
            cipher_suite: SUITE,
            credential: credential("mallory"),
            signature_key: public,
            capabilities: Capabilities::default(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
        },
    )
    .expect("KeyPackage starts");
    let kp = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &sig,
        },
    )
    .expect("KeyPackage completes");
    let proposal = signed_public(
        &alice,
        Sender::External(0),
        Content::Proposal(Proposal::Add(Box::new(kp.key_package))),
        &server,
    );
    let MlsMessageBody::PublicMessage(public_message) = &proposal.body else {
        panic!("a PublicMessage")
    };
    assert!(
        public_message.membership_tag.is_none() && public_message.auth.confirmation_tag.is_none(),
        "an external sender's proposal carries neither tag"
    );
    let reencoded = reencode_message(&proposal);
    assert_ne!(proposal, reencoded, "the relay changed the bytes");

    // Alice and Carol get what the hub signed, Bob the re-encoded copy.
    for (member, message, who) in [
        (&mut alice, &proposal, "Alice"),
        (&mut bob, &reencoded, "Bob"),
        (&mut carol, &proposal, "Carol"),
    ] {
        assert!(
            matches!(
                member
                    .group
                    .process(&env, message, &NoPsks)
                    .unwrap_or_else(|e| panic!("{who} accepts what arrived: {e}")),
                (Received::Proposal { .. }, _)
            ),
            "{who} accepts: both signatures verify"
        );
    }
    assert_eq!(cached_refs(&alice), cached_refs(&carol), "Alice and Carol");
    assert_ne!(
        cached_refs(&alice),
        cached_refs(&bob),
        "Bob cached the hub's proposal under a different reference"
    );

    // Alice commits it by reference. Carol follows; Bob cannot resolve
    // the reference, and stays at his epoch.
    let step = alice
        .group
        .commit(&env, rng, CommitOptions::default(), &NoPsks)
        .expect("commit starts");
    let out = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &alice.sig,
        },
    )
    .expect("commit completes");
    let _ = alice.group.merge(out.staged).expect("merges");
    assert!(matches!(
        carol
            .group
            .process(&env, &out.message, &NoPsks)
            .expect("Carol follows"),
        (Received::Commit { .. }, _)
    ));
    let epoch = bob.group.state().epoch();
    assert_eq!(
        bob.group.process(&env, &out.message, &NoPsks).map(|_| ()),
        Err(Error::Check(Check::UnknownProposal)),
        "Bob holds the proposal, but not under the reference Alice named"
    );
    assert_eq!(bob.group.state().epoch(), epoch, "Bob is unchanged");

    // And he recovers the same way: the proposal as Alice saw it, then
    // the commit. Nothing forked.
    assert!(matches!(
        bob.group
            .process(&env, &proposal, &NoPsks)
            .expect("Bob accepts the original too"),
        (Received::Proposal { .. }, _)
    ));
    assert!(matches!(
        bob.group
            .process(&env, &out.message, &NoPsks)
            .expect("now the commit resolves"),
        (Received::Commit { .. }, _)
    ));
    assert_eq!(
        bob.group.epoch_authenticator(),
        alice.group.epoch_authenticator(),
        "Bob ends where Alice and Carol are"
    );
}
