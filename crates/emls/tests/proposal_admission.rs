//! What a member lets into its proposal cache. A would-be member's own Add
//! proposal (`new_member_proposal` sender) is signed only by the key in
//! its KeyPackage, so anyone who knows the group ID and epoch can send
//! one (RFC 9420 §12.1.8): it is refused unless the group's policy accepts
//! them. The cache holds at most the policy's number of proposals an
//! epoch, a duplicate excepted. A refused proposal changes nothing.

extern crate alloc;

mod common;

use common::{Member, commit, create, credential, deliver, key_package, ops, propose, three};
use emls::group::{CommitOptions, NoPsks, Received};
use emls::messages::{
    Commit, Content, Extension, ExtensionType, Extensions, ExternalSender, FramedContent,
    FramedContentAuthData, MlsMessage, MlsMessageBody, Proposal, ProtocolVersion, PublicMessage,
    Sender, WireFormat,
};
use emls::messages::{GroupContext, ProposalType};
use emls::protect::signature_content;
use emls::registry::{ProposalHandler, Registry};
use emls::state::Policy;
use emls::step::{KeySigner, Signer as _};
use emls::tree::{LeafIndex, PublicTree};
use emls::{Check, Env, Error};
use emls_codec::{Decode as _, Encode as _};
use emls_crypto::SignaturePrivateKey;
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

/// A PublicMessage for `member`'s current epoch carrying `content` from
/// `sender`, signed with `key`, without the membership tag only a member
/// sender has. A commit carries a placeholder confirmation tag.
fn signed_public(
    member: &Member,
    sender: Sender,
    content: Content,
    key: &SignaturePrivateKey,
) -> MlsMessage {
    let context = member.group.state().context();
    let is_commit = matches!(content, Content::Commit(_));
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
                confirmation_tag: is_commit.then(|| vec![0; ops().hash_len()]),
            },
            membership_tag: None,
        }),
    }
}

/// A new member's own Add proposal for `member`'s group, from a fresh
/// KeyPackage for `name`.
fn new_member_add(env: &Env<'_>, rng: &mut TestRng, member: &Member, name: &str) -> MlsMessage {
    let (kp, sig) = key_package(env, rng, name);
    signed_public(
        member,
        Sender::NewMemberProposal,
        Content::Proposal(Proposal::Add(Box::new(kp.key_package))),
        &sig,
    )
}

/// Asserts that `member` refuses `message` with `check` and is unchanged.
#[track_caller]
fn refused(env: &Env<'_>, member: &mut Member, message: &MlsMessage, check: Check) {
    let before = common::copy(env, &member.group);
    assert_eq!(
        member
            .group
            .process(env, message, &NoPsks)
            .expect_err("refused"),
        Error::Check(check)
    );
    assert_eq!(member.group, before);
}

/// By default a new member's own Add is refused; with the policy accepting
/// them it is cached, and a default commit adds the new member.
#[test]
fn new_member_proposals_need_the_policy() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(71);
    let [mut alice, mut bob, _] = three(&env, rng);
    let add = new_member_add(&env, rng, &alice, "mallory");
    refused(&env, &mut alice, &add, Check::NewMemberProposalRefused);

    for member in [&mut alice, &mut bob] {
        let changes = member
            .group
            .set_policy(Policy {
                new_member_proposals: true,
                ..Policy::default()
            })
            .expect("sets");
        member.persist(&changes, env.registry);
    }
    assert!(matches!(
        deliver(&env, &mut alice, &add),
        Received::Proposal { .. }
    ));
    deliver(&env, &mut bob, &add);
    let (message, welcome) = commit(&env, rng, &mut alice, CommitOptions::default());
    assert!(welcome.is_some());
    assert!(matches!(
        deliver(&env, &mut bob, &message),
        Received::Commit { added, .. } if added == [LeafIndex(3)]
    ));
}

/// With room for one proposal, a second distinct proposal is refused while
/// a duplicate of the first is still accepted; the next epoch empties the
/// cache.
#[test]
fn the_cache_is_bounded() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(72);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let changes = alice
        .group
        .set_policy(Policy {
            max_cached_proposals: 1,
            ..Policy::default()
        })
        .expect("sets");
    alice.persist(&changes, env.registry);
    let first = propose(&env, rng, &mut bob, Proposal::Remove(LeafIndex(2)));
    let second = propose(&env, rng, &mut carol, Proposal::Remove(LeafIndex(1)));
    deliver(&env, &mut alice, &first);
    deliver(&env, &mut alice, &first);
    refused(&env, &mut alice, &second, Check::ProposalCacheFull);

    let (message, _) = commit(&env, rng, &mut alice, CommitOptions::default());
    deliver(&env, &mut bob, &message);
    let again = propose(&env, rng, &mut bob, Proposal::Remove(LeafIndex(0)));
    assert!(matches!(
        deliver(&env, &mut alice, &again),
        Received::Proposal { .. }
    ));
}

/// A member's own proposals take places in its cache as received ones
/// do: with room for one, held by Bob's proposal, Alice cannot frame
/// another, and a proposal she framed while there was room is refused
/// when she sends it, leaving her group unchanged. Cached past the cap,
/// it would be refused by peers at the same cap, and her next commit
/// would name a proposal they lack.
#[test]
fn own_proposals_count_against_the_cache() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(73);
    let [mut alice, mut bob, _carol] = three(&env, rng);
    let changes = alice
        .group
        .set_policy(Policy {
            max_cached_proposals: 1,
            ..Policy::default()
        })
        .expect("sets");
    alice.persist(&changes, env.registry);
    let framed = alice
        .group
        .frame_proposal(
            &env,
            Proposal::Remove(LeafIndex(2)),
            WireFormat::PUBLIC_MESSAGE,
            vec![],
        )
        .expect("room for one");
    let from_bob = propose(&env, rng, &mut bob, Proposal::Remove(LeafIndex(2)));
    deliver(&env, &mut alice, &from_bob);

    assert_eq!(
        alice
            .group
            .frame_proposal(
                &env,
                Proposal::Remove(LeafIndex(1)),
                WireFormat::PUBLIC_MESSAGE,
                vec![],
            )
            .err(),
        Some(Error::Check(Check::ProposalCacheFull))
    );
    let before = alice.group.state().clone();
    let signature = ops()
        .sign(&alice.sig, &framed.request().content)
        .expect("signs");
    assert_eq!(
        alice.group.send(&env, rng, framed, signature, 0).err(),
        Some(Error::Check(Check::ProposalCacheFull))
    );
    assert_eq!(*alice.group.state(), before);
}

/// A group of Alice (leaf 0) and Bob (leaf 1), seen by Alice, whose
/// context lists one external sender; returned with that sender's
/// signature key.
fn with_external_sender(env: &Env<'_>, rng: &mut TestRng) -> (Member, SignaturePrivateKey) {
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let senders = vec![ExternalSender {
        signature_key: public,
        credential: credential("server"),
    }];
    let extensions = Extensions(vec![Extension {
        extension_type: ExtensionType::EXTERNAL_SENDERS,
        extension_data: senders.to_bytes().expect("encodes"),
    }]);
    let mut alice = create(env, rng, b"external", "alice", extensions);
    let (bob, _) = key_package(env, rng, "bob");
    commit(
        env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(bob.key_package))],
            ..CommitOptions::default()
        },
    );
    (alice, sig)
}

/// RFC 9420 §6.1 and §12.1.8: an external sender may send only the
/// proposal types allowed to it. Its Update and ExternalInit proposals
/// are refused with `ProposalSender`, its commit with `SenderLeaf`, and
/// its Remove signed with any other key with `Signature`, each leaving the
/// member unchanged; its correctly signed Remove is cached.
#[test]
fn external_senders_send_only_external_proposals() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(73);
    let (mut alice, server) = with_external_sender(&env, rng);
    let external = Sender::External(0);
    let bob_leaf = alice
        .group
        .state()
        .tree()
        .leaf(LeafIndex(1))
        .expect("Bob is at leaf 1")
        .clone();

    let update = signed_public(
        &alice,
        external,
        Content::Proposal(Proposal::Update(Box::new(bob_leaf))),
        &server,
    );
    refused(&env, &mut alice, &update, Check::ProposalSender);
    let external_init = signed_public(
        &alice,
        external,
        Content::Proposal(Proposal::ExternalInit(vec![0; 32])),
        &server,
    );
    refused(&env, &mut alice, &external_init, Check::ProposalSender);
    let commit = signed_public(
        &alice,
        external,
        Content::Commit(Commit {
            proposals: Vec::new(),
            path: None,
        }),
        &server,
    );
    refused(&env, &mut alice, &commit, Check::SenderLeaf);

    let remove = Content::Proposal(Proposal::Remove(LeafIndex(1)));
    let forged = signed_public(&alice, external, remove.clone(), &alice.sig.clone());
    refused(&env, &mut alice, &forged, Check::Signature);
    let genuine = signed_public(&alice, external, remove, &server);
    assert!(matches!(
        deliver(&env, &mut alice, &genuine),
        Received::Proposal { sender, .. } if sender == external
    ));
}

/// An external sender's key is found when the `external_senders` list
/// also holds a credential of an add-on type the registry parses: the list
/// is decoded with the registry, so the basic sender's Remove is cached.
#[test]
fn external_senders_with_an_add_on_credential_are_decoded() {
    const BADGE: emls::messages::CredentialType = emls::messages::CredentialType(0xf0b1);
    let mut registry = Registry::new();
    registry.register_credential(BADGE, |r| Vec::<u8>::decode(r).map(|_| ()));
    let env = env(&registry);
    let rng = &mut TestRng::new(76);
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let senders = vec![
        ExternalSender {
            signature_key: public,
            credential: credential("server"),
        },
        ExternalSender {
            signature_key: vec![7; 32],
            credential: emls::messages::Credential::Other {
                credential_type: BADGE,
                body: b"badge".to_vec().to_bytes().expect("encodes"),
            },
        },
    ];
    let extensions = Extensions(vec![Extension {
        extension_type: ExtensionType::EXTERNAL_SENDERS,
        extension_data: senders.to_bytes().expect("encodes"),
    }]);
    let mut alice = create(&env, rng, b"external", "alice", extensions);
    let (bob, _) = key_package(&env, rng, "bob");
    commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(bob.key_package))],
            ..CommitOptions::default()
        },
    );
    let external = Sender::External(0);
    let remove = signed_public(
        &alice,
        external,
        Content::Proposal(Proposal::Remove(LeafIndex(1))),
        &sig,
    );
    assert!(matches!(
        deliver(&env, &mut alice, &remove),
        Received::Proposal { sender, .. } if sender == external
    ));
}

/// RFC 9420 §6.1: a `new_member_proposal` sender may send only an Add, and
/// a `new_member_commit` sender only a commit. Even with the policy
/// accepting new members' proposals, a Remove from the one and a
/// proposal from the other are refused with `ProposalSender`, leaving the
/// member unchanged.
#[test]
fn new_member_senders_send_only_their_content_type() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(74);
    let [mut alice, _, _] = three(&env, rng);
    let changes = alice
        .group
        .set_policy(Policy {
            new_member_proposals: true,
            ..Policy::default()
        })
        .expect("sets");
    alice.persist(&changes, env.registry);
    let (kp, sig) = key_package(&env, rng, "mallory");

    let remove = signed_public(
        &alice,
        Sender::NewMemberProposal,
        Content::Proposal(Proposal::Remove(LeafIndex(1))),
        &sig,
    );
    refused(&env, &mut alice, &remove, Check::ProposalSender);
    let proposal = signed_public(
        &alice,
        Sender::NewMemberCommit,
        Content::Proposal(Proposal::Add(Box::new(kp.key_package))),
        &sig,
    );
    refused(&env, &mut alice, &proposal, Check::ProposalSender);
}

/// An add-on proposal type's handler, which admits external senders when
/// `.0` is `true` and otherwise keeps the trait's default; it accepts
/// every body and changes nothing.
#[derive(Debug)]
struct AddOn(bool);

impl ProposalHandler for AddOn {
    fn external_sender_allowed(&self) -> bool {
        self.0
    }

    fn validate(&self, _: Sender, _: &[u8], _: &GroupContext, _: &PublicTree) -> emls::Result<()> {
        Ok(())
    }

    fn apply(
        &self,
        _: Sender,
        _: &[u8],
        _: &mut PublicTree,
        _: &mut Extensions,
    ) -> emls::Result<()> {
        Ok(())
    }
}

/// The add-on type whose handler admits external senders.
const OPEN: ProposalType = ProposalType(0xff21);
/// The add-on type whose handler does not.
const CLOSED: ProposalType = ProposalType(0xff22);

/// RFC 9420 §6.1: an external sender's "proposal_type MUST be a value
/// that is allowed for external senders"; for an add-on type, its
/// handler says whether it is. An external sender's proposal of a type
/// whose handler does not allow it is refused with `ProposalSender`,
/// leaving the member unchanged, and one of a type whose handler allows
/// it is cached.
#[test]
fn external_senders_send_only_add_on_types_allowed_to_them() {
    let mut registry = Registry::new();
    for (ty, handler) in [(OPEN, AddOn(true)), (CLOSED, AddOn(false))] {
        // The body is four bytes, which the parser reads to find its end.
        registry.register_proposal(ty, |r| r.u32().map(|_| ()));
        registry.register_proposal_handler(ty, alloc::sync::Arc::new(handler));
    }
    let env = env(&registry);
    let rng = &mut TestRng::new(75);
    let (mut alice, server) = with_external_sender(&env, rng);
    let external = Sender::External(0);
    let add_on = |proposal_type| {
        Content::Proposal(Proposal::Other {
            proposal_type,
            body: b"body".to_vec(),
        })
    };

    let closed = signed_public(&alice, external, add_on(CLOSED), &server);
    refused(&env, &mut alice, &closed, Check::ProposalSender);
    let open = signed_public(&alice, external, add_on(OPEN), &server);
    assert!(matches!(
        deliver(&env, &mut alice, &open),
        Received::Proposal { sender, .. } if sender == external
    ));
}
