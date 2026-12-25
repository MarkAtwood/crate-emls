//! SelfRemove (draft-ietf-mls-extensions-11 §6.3): a member removes
//! itself by a proposal that another member, or an external joiner,
//! commits by reference.

extern crate alloc;

use emls::error::Check;
use emls::group::{
    CommitOptions, CreateParams, ExternalJoinParams, ExternalJoined, Group, JoinInput, NoPsks,
    Received,
};
use emls::hub::{HubGroup, Verdict};
use emls::key_package::{KeyPackageParams, create_key_package};
use emls::messages::{
    Capabilities, CipherSuite, Content, Credential, Extension, ExtensionType, Extensions,
    ExternalSender, FramedContent, FramedContentAuthData, GroupContext, GroupInfo, Lifetime,
    MlsMessage, MlsMessageBody, Proposal, Sender, WireFormat,
};
use emls::protect;
use emls::registry::Committer;
use emls::registry::{CommitCheck, CommitPolicy, ProposalHandler, Registry};
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls::tree::{LeafIndex, PublicTree};
use emls::{Env, Error};
use emls_codec::Encode;
use emls_crypto::{CryptoProvider, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_extensions::{SELF_REMOVE, self_remove};
use emls_test_vectors::TestRng;

/// The suite used.
const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// The longest lifetime the default policy admits, from the Unix
/// epoch on.
const MAX_LIFETIME: Lifetime = Lifetime {
    not_before: 0,
    not_after: emls::state::DEFAULT_MAX_LEAF_LIFETIME,
};

/// A registry with the extension.
fn registry() -> Registry {
    let mut registry = Registry::new();
    emls_extensions::register(&mut registry, []);
    registry
}

/// The suite's operations.
fn ops() -> &'static dyn SuiteOps {
    RustCryptoProvider
        .suite(SUITE)
        .expect("suite 1 is implemented")
}

/// Capabilities listing SelfRemove when `self_remove` is set.
fn capabilities(self_remove: bool) -> Capabilities {
    Capabilities {
        proposals: if self_remove {
            vec![SELF_REMOVE]
        } else {
            vec![]
        },
        ..Capabilities::default()
    }
}

/// A basic credential for `name`.
fn credential(name: &str) -> Credential {
    Credential::Basic {
        identity: name.as_bytes().to_vec(),
    }
}

/// A member.
#[derive(Debug)]
struct Member {
    /// The group.
    group: Group,
    /// Its signature key.
    sig: SignaturePrivateKey,
}

impl Member {
    /// Signs and sends `proposal` as `wire_format`.
    fn propose(
        &mut self,
        env: &Env<'_>,
        rng: &mut TestRng,
        proposal: Proposal,
        wire_format: WireFormat,
    ) -> emls::Result<MlsMessage> {
        let unsigned = self
            .group
            .frame_proposal(env, proposal, wire_format, vec![])?;
        let signature = ops().sign(&self.sig, &unsigned.request().content)?;
        Ok(self.group.send(env, rng, unsigned, signature, 0)?.message)
    }

    /// Commits `proposals` by value, with the cached proposals if
    /// `include_cached`, and merges.
    fn commit(
        &mut self,
        env: &Env<'_>,
        rng: &mut TestRng,
        proposals: Vec<Proposal>,
        include_cached: bool,
    ) -> emls::Result<emls::group::CommitOutput> {
        let options = CommitOptions {
            proposals,
            include_cached,
            ..CommitOptions::default()
        };
        let step = self.group.commit(env, rng, options, &NoPsks)?;
        let out = drive(
            step,
            env,
            rng,
            &KeySigner {
                ops: ops(),
                key: &self.sig,
            },
        )?;
        let _ = self.group.merge(out.staged.clone())?;
        Ok(out)
    }
}

/// Alice creates a group and adds one member per name, each supporting
/// SelfRemove unless named in `without`.
fn group(env: &Env<'_>, rng: &mut TestRng, names: &[&str], without: &[&str]) -> Vec<Member> {
    group_with(env, rng, Extensions::default(), names, without)
}

/// [`group`] with group context `extensions`.
fn group_with(
    env: &Env<'_>,
    rng: &mut TestRng,
    extensions: Extensions,
    names: &[&str],
    without: &[&str],
) -> Vec<Member> {
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = Group::create(
        env,
        rng,
        CreateParams {
            group_id: b"self-remove".to_vec(),
            cipher_suite: SUITE,
            credential: credential("alice"),
            signature_key: public,
            capabilities: capabilities(true),
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions,
            policy: Policy::default(),
        },
    )
    .expect("starts");
    let group = drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &sig,
        },
    )
    .expect("creates")
    .group;
    let mut alice = Member { group, sig };
    let mut joiners = Vec::new();
    let mut adds = Vec::new();
    for name in names {
        let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
        let step = create_key_package(
            env,
            rng,
            KeyPackageParams {
                cipher_suite: SUITE,
                credential: credential(name),
                signature_key: public,
                capabilities: capabilities(!without.contains(name)),
                lifetime: MAX_LIFETIME,
                leaf_extensions: Extensions::default(),
                extensions: Extensions::default(),
            },
        )
        .expect("starts");
        let kp = drive(
            step,
            env,
            rng,
            &KeySigner {
                ops: ops(),
                key: &sig,
            },
        )
        .expect("creates");
        adds.push(Proposal::Add(Box::new(kp.key_package.clone())));
        joiners.push((kp, sig));
    }
    let out = alice.commit(env, rng, adds, false).expect("adds");
    let MlsMessageBody::Welcome(welcome) = out.welcome.expect("a Welcome").body else {
        panic!("a Welcome message")
    };
    let mut members = vec![alice];
    for (kp, sig) in joiners {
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
        members.push(Member { group, sig });
    }
    members
}

/// Delivers `message` to each of `members`, expecting it to be accepted.
fn deliver(env: &Env<'_>, members: &mut [&mut Member], message: &MlsMessage) -> Vec<Received> {
    members
        .iter_mut()
        .map(|m| {
            m.group
                .process(env, message, &NoPsks)
                .expect("the message is accepted")
                .0
        })
        .collect()
}

/// Asserts that every member is in the same epoch with the same secrets.
#[track_caller]
fn agree(members: &[&Member]) {
    for m in &members[1..] {
        assert_eq!(m.group.state().epoch(), members[0].group.state().epoch());
        assert_eq!(
            m.group.epoch_authenticator(),
            members[0].group.epoch_authenticator()
        );
    }
}

/// Bob's SelfRemove, committed by reference by Alice, removes Bob's leaf
/// with an UpdatePath; Carol reports Bob's leaf as removed, Bob learns
/// that he was removed, and Alice and Carol agree on the new epoch.
#[test]
fn a_committed_self_remove_removes_its_sender() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(1);
    let [mut alice, mut bob, mut carol]: [Member; 3] = group(&env, rng, &["bob", "carol"], &[])
        .try_into()
        .expect("three members");
    let proposal = bob
        .propose(&env, rng, self_remove(), WireFormat::PUBLIC_MESSAGE)
        .expect("Bob proposes");
    deliver(&env, &mut [&mut alice, &mut carol], &proposal);
    let out = alice
        .commit(&env, rng, vec![], true)
        .expect("Alice commits");
    let MlsMessageBody::PublicMessage(pm) = &out.message.body else {
        panic!("a PublicMessage commit")
    };
    let emls::messages::Content::Commit(commit) = &pm.content.content else {
        panic!("a commit")
    };
    assert!(commit.path.is_some(), "SelfRemove requires a path");
    assert!(matches!(
        commit.proposals[..],
        [emls::messages::ProposalOrRef::Reference(_)]
    ));
    let received = deliver(&env, &mut [&mut bob, &mut carol], &out.message);
    assert!(matches!(received[0], Received::Removed { .. }));
    let Received::Commit { removed, .. } = &received[1] else {
        panic!("Carol receives a commit")
    };
    assert_eq!(removed, &vec![LeafIndex(1)]);
    assert!(alice.group.state().tree().leaf(LeafIndex(1)).is_none());
    agree(&[&alice, &carol]);
}

/// A SelfRemove cannot be sent as a PrivateMessage, nor committed by
/// value; the leaving member's own commit leaves its SelfRemove out; and
/// a Remove of the same leaf in the same commit is invalid.
#[test]
fn self_remove_rules() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(2);
    let [mut alice, mut bob, mut carol]: [Member; 3] = group(&env, rng, &["bob", "carol"], &[])
        .try_into()
        .expect("three members");
    assert_eq!(
        bob.propose(&env, rng, self_remove(), WireFormat::PRIVATE_MESSAGE)
            .unwrap_err(),
        Error::Check(Check::ProposalWireFormat)
    );
    assert_eq!(
        alice
            .commit(&env, rng, vec![self_remove()], false)
            .unwrap_err(),
        Error::Check(Check::ProposalByValue)
    );

    let proposal = bob
        .propose(&env, rng, self_remove(), WireFormat::PUBLIC_MESSAGE)
        .expect("Bob proposes");
    deliver(&env, &mut [&mut alice, &mut carol], &proposal);
    assert_eq!(
        alice
            .commit(&env, rng, vec![Proposal::Remove(LeafIndex(1))], true)
            .unwrap_err(),
        Error::Check(Check::DuplicateLeafChange)
    );
    let out = bob.commit(&env, rng, vec![], true).expect("Bob commits");
    let received = deliver(&env, &mut [&mut alice, &mut carol], &out.message);
    let Received::Commit { removed, .. } = &received[0] else {
        panic!("a commit")
    };
    assert!(removed.is_empty(), "Bob's own commit keeps Bob");
    agree(&[&alice, &bob, &carol]);
}

/// Draft §6.3.1: "If there is a pending SelfRemove proposal for a
/// specific leaf node and a pending Remove proposal for the same leaf
/// node, the Remove proposal is invalid." Bob proposes removing himself
/// and Carol proposes removing Bob; in either delivery order Alice's
/// default commit keeps the SelfRemove and leaves the Remove out.
#[test]
fn a_pending_self_remove_makes_a_remove_of_its_leaf_invalid() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(3);
    let [alice, mut bob, mut carol]: [Member; 3] = group(&env, rng, &["bob", "carol"], &[])
        .try_into()
        .expect("three members");
    let leaving = bob
        .propose(&env, rng, self_remove(), WireFormat::PUBLIC_MESSAGE)
        .expect("Bob proposes");
    let removing = carol
        .propose(
            &env,
            rng,
            Proposal::Remove(LeafIndex(1)),
            WireFormat::PUBLIC_MESSAGE,
        )
        .expect("Carol proposes");
    for (order, remove_at) in [([&leaving, &removing], 1), ([&removing, &leaving], 0)] {
        let mut copy = Member {
            group: copy(&env, &alice.group),
            sig: alice.sig.clone(),
        };
        let references: Vec<_> = deliver(&env, &mut [&mut copy], order[0])
            .into_iter()
            .chain(deliver(&env, &mut [&mut copy], order[1]))
            .map(|r| match r {
                Received::Proposal { reference, .. } => reference,
                other => panic!("a proposal, not {other:?}"),
            })
            .collect();
        let out = copy.commit(&env, rng, vec![], true).expect("commits");
        assert_eq!(out.skipped, [references[remove_at].clone()], "the Remove");
    }
}

/// A SelfRemove commits only in a group where every remaining member
/// supports it: otherwise a default commit leaves it out and reports it.
#[test]
fn self_remove_needs_every_remaining_member_to_support_it() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(3);
    let [mut alice, mut bob, mut carol]: [Member; 3] =
        group(&env, rng, &["bob", "carol"], &["carol"])
            .try_into()
            .expect("three members");
    let proposal = bob
        .propose(&env, rng, self_remove(), WireFormat::PUBLIC_MESSAGE)
        .expect("Bob proposes");
    deliver(&env, &mut [&mut alice, &mut carol], &proposal);
    let out = alice.commit(&env, rng, vec![], true).expect("commits");
    assert_eq!(out.skipped.len(), 1);
    let received = deliver(&env, &mut [&mut bob, &mut carol], &out.message);
    assert!(matches!(&received[0], Received::Commit { removed, .. } if removed.is_empty()));
}

/// An external joiner includes Bob's pending SelfRemove by reference:
/// Bob's leaf is blanked before the joiner is added, so the joiner takes
/// it; the members accept the external commit, and an external commit
/// naming any other cached proposal by reference is refused.
#[test]
fn an_external_joiner_commits_pending_self_removes() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(4);
    let [mut alice, mut bob, mut carol]: [Member; 3] = group(&env, rng, &["bob", "carol"], &[])
        .try_into()
        .expect("three members");
    let proposal = bob
        .propose(&env, rng, self_remove(), WireFormat::PUBLIC_MESSAGE)
        .expect("Bob proposes");
    let removal = carol
        .propose(
            &env,
            rng,
            Proposal::Remove(LeafIndex(0)),
            WireFormat::PUBLIC_MESSAGE,
        )
        .expect("Carol proposes");
    deliver(&env, &mut [&mut alice, &mut carol], &proposal);
    deliver(&env, &mut [&mut alice, &mut bob], &removal);
    let group_info = group_info(&env, rng, &alice);
    assert_eq!(
        join_external(&env, rng, &group_info, vec![removal])
            .map(|j| j.message)
            .unwrap_err(),
        Error::Check(Check::ExternalCommitProposals)
    );
    let dave = join_external(&env, rng, &group_info, vec![proposal]).expect("Dave joins");
    assert_eq!(dave.group.own_leaf(), LeafIndex(1), "Dave takes Bob's leaf");
    let received = deliver(&env, &mut [&mut alice, &mut bob, &mut carol], &dave.message);
    assert!(matches!(received[1], Received::Removed { .. }));
    let Received::Commit { removed, .. } = &received[0] else {
        panic!("a commit")
    };
    assert_eq!(removed, &vec![LeafIndex(1)]);
    assert_eq!(
        alice
            .group
            .state()
            .tree()
            .leaf(LeafIndex(1))
            .map(|l| l.credential.clone()),
        Some(credential("dave"))
    );
    agree(&[&alice, &carol]);
    assert_eq!(
        dave.group.epoch_authenticator(),
        alice.group.epoch_authenticator()
    );
}

/// A commit policy that wants every proposal the committer did not send
/// to carry the reference it was committed by, as a policy that matches
/// votes to proposals by reference does.
#[derive(Debug)]
struct ReferencesKnown;

impl CommitPolicy for ReferencesKnown {
    fn check_commit(&self, c: &CommitCheck<'_>) -> core::result::Result<(), emls::error::Refusal> {
        let by_committer = match c.committer {
            Committer::Member(leaf) => Sender::Member(leaf),
            Committer::External => Sender::NewMemberCommit,
        };
        if c.proposals
            .iter()
            .any(|p| p.sender != by_committer && p.reference.is_none())
        {
            return Err("a proposal by reference without its reference".into());
        }
        Ok(())
    }
}

/// An external joiner's commit policy, and the members', see the
/// reference of each pending proposal the joiner commits: the reference
/// the members cached it under.
#[test]
fn an_external_joiners_policy_sees_pending_references() {
    let mut registry = registry();
    registry.set_commit_policy(alloc::sync::Arc::new(ReferencesKnown));
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(5);
    let [mut alice, mut bob, mut carol]: [Member; 3] = group(&env, rng, &["bob", "carol"], &[])
        .try_into()
        .expect("three members");
    let proposal = bob
        .propose(&env, rng, self_remove(), WireFormat::PUBLIC_MESSAGE)
        .expect("Bob proposes");
    deliver(&env, &mut [&mut alice, &mut carol], &proposal);
    let reference = alice
        .group
        .state()
        .proposals()
        .next()
        .expect("Bob's proposal is cached")
        .0
        .clone();
    let group_info = group_info(&env, rng, &alice);
    let dave = join_external(&env, rng, &group_info, vec![proposal]).expect("Dave joins");
    let received = deliver(&env, &mut [&mut alice, &mut bob], &dave.message);
    let Received::Commit { proposals, .. } = &received[0] else {
        panic!("a commit")
    };
    let references: Vec<_> = proposals.iter().map(|p| p.reference.as_ref()).collect();
    assert_eq!(references, [None, Some(&reference)]);
}

/// A SelfRemove handler without the rules of §6.3.1: it needs no
/// UpdatePath. A committer using it stands for one that breaks the rule,
/// for receivers with the real handler to refuse.
#[derive(Debug)]
struct Lax;

impl ProposalHandler for Lax {
    fn requires_path(&self) -> bool {
        false
    }

    fn external_commit_allowed(&self) -> bool {
        true
    }

    fn removes_sender(&self) -> bool {
        true
    }

    fn by_reference_only(&self) -> bool {
        true
    }

    fn public_message_only(&self) -> bool {
        true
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

/// A registry whose SelfRemove handler is [`Lax`].
fn lax_registry() -> Registry {
    let mut registry = Registry::new();
    registry.register_proposal(SELF_REMOVE, |_| Ok(()));
    registry.register_proposal_handler(SELF_REMOVE, alloc::sync::Arc::new(Lax));
    registry
}

/// `member`'s GroupInfo for its current epoch, with the ratchet tree.
fn group_info(env: &Env<'_>, rng: &mut TestRng, member: &Member) -> GroupInfo {
    drive(
        member
            .group
            .frame_group_info(env, emls::group::RatchetTreeExtension::Included)
            .expect("frames a GroupInfo"),
        env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &member.sig,
        },
    )
    .expect("signs the GroupInfo")
}

/// Dave joins by external commit from `group_info`, including the
/// proposals in `pending` by reference.
fn join_external(
    env: &Env<'_>,
    rng: &mut TestRng,
    group_info: &GroupInfo,
    pending: Vec<MlsMessage>,
) -> emls::Result<ExternalJoined> {
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = Group::join_external(
        env,
        rng,
        group_info,
        None,
        ExternalJoinParams {
            credential: credential("dave"),
            signature_key: public,
            capabilities: capabilities(true),
            leaf_extensions: Extensions::default(),
            resync: None,
            authenticated_data: vec![],
            policy: Policy::default(),
            pending,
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

/// A SelfRemove in `group`'s current epoch from `sender`, signed with
/// `sig`, as a PublicMessage. A member sender's membership tag is made
/// with a key that is not the group's: only an external joiner, which
/// cannot check it, would accept such a message.
fn forged_self_remove(group: &Group, sender: Sender, sig: &SignaturePrivateKey) -> MlsMessage {
    let context = group.state().context();
    let framed = FramedContent {
        group_id: context.group_id.clone(),
        epoch: context.epoch,
        sender,
        authenticated_data: vec![],
        content: Content::Proposal(self_remove()),
    };
    let tbs =
        protect::signature_content(WireFormat::PUBLIC_MESSAGE, &framed, context).expect("encodes");
    let auth = FramedContentAuthData {
        signature: ops().sign(sig, &tbs).expect("signs"),
        confirmation_tag: None,
    };
    let pm = protect::protect_public(ops(), framed, auth, context, &[0; 32]).expect("protects");
    MlsMessage {
        version: context.version,
        body: MlsMessageBody::PublicMessage(pm),
    }
}

/// draft-ietf-mls-extensions-11 §6.3.1: an external joiner validates the
/// SelfRemoves it includes, all but the membership tag. It refuses one
/// whose signature does not verify (`Check::Signature`), one from an
/// earlier epoch (`Check::PastEpoch`), one from an external sender
/// (`Check::ProposalSender`) and one naming a member leaf that is blank
/// (`Check::SenderLeaf`); Bob's untouched SelfRemove is accepted.
#[test]
fn an_external_joiner_refuses_invalid_self_removes() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(5);
    let (hub_sig, hub_public) = ops().signature_key_pair(rng).expect("key generation");
    let senders = vec![ExternalSender {
        signature_key: hub_public,
        credential: credential("hub"),
    }];
    let extensions = Extensions(vec![Extension {
        extension_type: ExtensionType::EXTERNAL_SENDERS,
        extension_data: senders.to_bytes().expect("encodes"),
    }]);
    let [mut alice, mut bob, _carol]: [Member; 3] =
        group_with(&env, rng, extensions, &["bob", "carol"], &[])
            .try_into()
            .expect("three members");

    let stale = bob
        .propose(&env, rng, self_remove(), WireFormat::PUBLIC_MESSAGE)
        .expect("Bob proposes");
    let out = alice
        .commit(&env, rng, vec![], false)
        .expect("Alice commits");
    let _ = bob
        .group
        .process(&env, &out.message, &NoPsks)
        .expect("Bob follows");
    let info = group_info(&env, rng, &alice);

    let proposal = bob
        .propose(&env, rng, self_remove(), WireFormat::PUBLIC_MESSAGE)
        .expect("Bob proposes");
    let mut tampered = proposal.clone();
    let MlsMessageBody::PublicMessage(pm) = &mut tampered.body else {
        panic!("a PublicMessage")
    };
    pm.auth.signature[0] ^= 1;
    let external = forged_self_remove(&alice.group, Sender::External(0), &hub_sig);
    let blank = forged_self_remove(&alice.group, Sender::Member(LeafIndex(9)), &bob.sig);

    for (message, check) in [
        (tampered, Check::Signature),
        (stale, Check::PastEpoch),
        (external, Check::ProposalSender),
        (blank, Check::SenderLeaf),
    ] {
        assert_eq!(
            join_external(&env, rng, &info, vec![message])
                .map(|j| j.message)
                .unwrap_err(),
            Error::Check(check)
        );
    }
    join_external(&env, rng, &info, vec![proposal]).expect("Bob's SelfRemove is valid");
}

/// draft-ietf-mls-extensions-11 §6.3.1: a SelfRemove cannot be sent by
/// an external sender. A member refuses one signed by a listed external
/// sender with `Check::ProposalSender` and keeps its group as it was.
#[test]
fn a_self_remove_from_an_external_sender_is_refused() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(6);
    let (hub_sig, hub_public) = ops().signature_key_pair(rng).expect("key generation");
    let senders = vec![ExternalSender {
        signature_key: hub_public,
        credential: credential("hub"),
    }];
    let extensions = Extensions(vec![Extension {
        extension_type: ExtensionType::EXTERNAL_SENDERS,
        extension_data: senders.to_bytes().expect("encodes"),
    }]);
    let [mut alice, _bob]: [Member; 2] = group_with(&env, rng, extensions, &["bob"], &[])
        .try_into()
        .expect("two members");
    let external = forged_self_remove(&alice.group, Sender::External(0), &hub_sig);
    let before = alice.group.state().clone();
    assert_eq!(
        alice.group.process(&env, &external, &NoPsks).unwrap_err(),
        Error::Check(Check::ProposalSender)
    );
    assert_eq!(alice.group.state(), &before);
}

/// draft-ietf-mls-extensions-11 §6.3.1: a commit that includes a
/// SelfRemove needs an UpdatePath. Carol refuses a path-less commit of
/// Bob's SelfRemove, made by a committer without the rule, with
/// `Check::PathRequired`, and keeps her group as it was.
#[test]
fn a_self_remove_commit_without_a_path_is_refused() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let lax = lax_registry();
    let lax_env = Env {
        crypto: &RustCryptoProvider,
        registry: &lax,
        now: 0,
    };
    let rng = &mut TestRng::new(7);
    let [mut alice, mut bob, mut carol]: [Member; 3] = group(&env, rng, &["bob", "carol"], &[])
        .try_into()
        .expect("three members");
    let proposal = bob
        .propose(&env, rng, self_remove(), WireFormat::PUBLIC_MESSAGE)
        .expect("Bob proposes");
    deliver(&env, &mut [&mut alice, &mut carol], &proposal);
    let step = alice
        .group
        .commit(
            &lax_env,
            rng,
            CommitOptions {
                force_path: false,
                ..CommitOptions::default()
            },
            &NoPsks,
        )
        .expect("starts");
    let out = drive(
        step,
        &lax_env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &alice.sig,
        },
    )
    .expect("a committer without the rule commits");
    let MlsMessageBody::PublicMessage(pm) = &out.message.body else {
        panic!("a PublicMessage commit")
    };
    let Content::Commit(commit) = &pm.content.content else {
        panic!("a commit")
    };
    assert!(commit.path.is_none());
    let before = carol.group.state().clone();
    assert_eq!(
        carol
            .group
            .process(&env, &out.message, &NoPsks)
            .unwrap_err(),
        Error::Check(Check::PathRequired)
    );
    assert_eq!(carol.group.state(), &before);
}

/// draft-ietf-mls-extensions-11 §6.3.1: a SelfRemove is applied with the
/// Removes, before the Adds. Bob's SelfRemove and an Add of Dave in one
/// commit put Dave in Bob's old leaf, for the committer and the
/// receivers alike.
#[test]
fn a_self_remove_is_applied_before_adds() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(8);
    let [mut alice, mut bob, mut carol]: [Member; 3] = group(&env, rng, &["bob", "carol"], &[])
        .try_into()
        .expect("three members");
    let proposal = bob
        .propose(&env, rng, self_remove(), WireFormat::PUBLIC_MESSAGE)
        .expect("Bob proposes");
    deliver(&env, &mut [&mut alice, &mut carol], &proposal);
    let (dave_sig, dave_public) = ops().signature_key_pair(rng).expect("key generation");
    let step = create_key_package(
        &env,
        rng,
        KeyPackageParams {
            cipher_suite: SUITE,
            credential: credential("dave"),
            signature_key: dave_public,
            capabilities: capabilities(true),
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
        },
    )
    .expect("starts");
    let dave = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &dave_sig,
        },
    )
    .expect("creates");
    let out = alice
        .commit(
            &env,
            rng,
            vec![Proposal::Add(Box::new(dave.key_package))],
            true,
        )
        .expect("Alice commits");
    deliver(&env, &mut [&mut carol], &out.message);
    for m in [&alice, &carol] {
        assert_eq!(
            m.group
                .state()
                .tree()
                .leaf(LeafIndex(1))
                .map(|l| l.credential.clone()),
            Some(credential("dave"))
        );
    }
    agree(&[&alice, &carol]);
}

/// draft-ietf-mls-extensions-11 §6.3.1: a Delivery Service validates a
/// SelfRemove as a member would, except for the membership tag, which it
/// cannot check. A hub accepts Bob's SelfRemove and refuses one whose
/// signature does not verify with `Check::Signature`.
#[test]
fn a_hub_validates_self_removes() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(9);
    let [alice, mut bob]: [Member; 2] = group(&env, rng, &["bob"], &[])
        .try_into()
        .expect("two members");
    let info = group_info(&env, rng, &alice);
    let (hub, _) =
        HubGroup::from_group_info(&env, &info, None, Policy::default()).expect("follows");
    let proposal = bob
        .propose(&env, rng, self_remove(), WireFormat::PUBLIC_MESSAGE)
        .expect("Bob proposes");
    let mut tampered = proposal.clone();
    let MlsMessageBody::PublicMessage(pm) = &mut tampered.body else {
        panic!("a PublicMessage")
    };
    pm.auth.signature[0] ^= 1;
    assert_eq!(
        hub.validate(&env, &tampered, None).map(|_| ()).unwrap_err(),
        Error::Check(Check::Signature)
    );
    let staged = hub
        .validate(&env, &proposal, None)
        .expect("the hub accepts the SelfRemove");
    assert!(matches!(
        staged.verdict,
        Verdict::Proposal {
            sender: Sender::Member(LeafIndex(1)),
            ..
        }
    ));
}

/// draft-ietf-mls-extensions-11 §6.3.1: a SelfRemove's body is the empty
/// struct. Bob cannot frame a SelfRemove with a one-byte body, and when
/// he sends one without the rule, Alice and Carol refuse it as they
/// receive it with the handler's `Check::AddOnRule`, keeping their groups
/// as they were. Cached without the rule, it is left out of Alice's
/// default commit and reported; when a committer without the rule
/// commits it, Carol refuses the commit with the same check and keeps her
/// group as it was. The messages here
/// are passed as values: on the wire the registered parser reads no body,
/// so the extra byte could not arrive as part of one.
#[test]
fn a_self_remove_with_a_body_is_refused() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let lax = lax_registry();
    let lax_env = Env {
        crypto: &RustCryptoProvider,
        registry: &lax,
        now: 0,
    };
    let rng = &mut TestRng::new(10);
    let [mut alice, mut bob, mut carol]: [Member; 3] = group(&env, rng, &["bob", "carol"], &[])
        .try_into()
        .expect("three members");
    let with_body = Proposal::Other {
        proposal_type: SELF_REMOVE,
        body: vec![0],
    };
    let refused = Error::Check(Check::AddOnRule("a SelfRemove with a body".into()));
    assert_eq!(
        bob.propose(&env, rng, with_body.clone(), WireFormat::PUBLIC_MESSAGE)
            .unwrap_err(),
        refused
    );
    let proposal = bob
        .propose(&lax_env, rng, with_body, WireFormat::PUBLIC_MESSAGE)
        .expect("Bob proposes without the rule");
    for member in [&mut alice, &mut carol] {
        let before = member.group.state().clone();
        assert_eq!(
            member.group.process(&env, &proposal, &NoPsks).unwrap_err(),
            refused
        );
        assert_eq!(member.group.state(), &before);
    }
    deliver(&lax_env, &mut [&mut alice, &mut carol], &proposal);
    let step = alice
        .group
        .commit(&env, rng, CommitOptions::default(), &NoPsks)
        .expect("starts");
    let out = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &alice.sig,
        },
    )
    .expect("commits without it");
    assert_eq!(out.skipped.len(), 1);

    let step = alice
        .group
        .commit(&lax_env, rng, CommitOptions::default(), &NoPsks)
        .expect("starts");
    let out = drive(
        step,
        &lax_env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &alice.sig,
        },
    )
    .expect("a committer without the rule commits");
    assert!(out.skipped.is_empty());
    let before = carol.group.state().clone();
    assert_eq!(
        carol
            .group
            .process(&env, &out.message, &NoPsks)
            .unwrap_err(),
        refused
    );
    assert_eq!(carol.group.state(), &before);
}

/// A member issues at most one SelfRemove per epoch (§6.3). Alice's does
/// not count against Bob, nor do his other proposals, which he may send
/// before and after his SelfRemove. Bob's second is refused when framed,
/// and when sent if it was framed before his first was sent; sending his
/// first again is not a second. Once the epoch ends without it, he may propose
/// one again.
#[test]
fn one_self_remove_per_epoch() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(5);
    let [mut alice, mut bob]: [Member; 2] = group(&env, rng, &["bob"], &[])
        .try_into()
        .expect("two members");
    let alices = alice
        .propose(&env, rng, self_remove(), WireFormat::PUBLIC_MESSAGE)
        .expect("Alice proposes");
    deliver(&env, &mut [&mut bob], &alices);
    let other = || Proposal::GroupContextExtensions(Extensions::default());
    bob.propose(&env, rng, other(), WireFormat::PUBLIC_MESSAGE)
        .expect("Bob proposes something else");
    // Distinct authenticated data makes distinct proposals of the same
    // content.
    let frame = |bob: &Member, authenticated_data: &[u8]| {
        bob.group.frame_proposal(
            &env,
            self_remove(),
            WireFormat::PUBLIC_MESSAGE,
            authenticated_data.to_vec(),
        )
    };
    let first = frame(&bob, b"").expect("Bob frames his first");
    let second = frame(&bob, b"again").expect("Bob frames another before sending either");
    let sign = |bob: &Member, unsigned: &emls::group::Unsigned| {
        ops()
            .sign(&bob.sig, &unsigned.request().content)
            .expect("signs")
    };
    let (first_signature, second_signature) = (sign(&bob, &first), sign(&bob, &second));
    bob.group
        .send(&env, rng, first.clone(), first_signature.clone(), 0)
        .expect("Bob sends his first");
    bob.group
        .send(&env, rng, first, first_signature, 0)
        .expect("Bob sends his first again");
    bob.propose(&env, rng, other(), WireFormat::PUBLIC_MESSAGE)
        .expect("Bob proposes something else again");
    assert_eq!(
        bob.group
            .send(&env, rng, second, second_signature, 0)
            .map(|_| ()),
        Err(Error::Check(Check::DuplicateSelfRemove))
    );
    assert_eq!(
        frame(&bob, b"").map(|_| ()),
        Err(Error::Check(Check::DuplicateSelfRemove))
    );

    bob.commit(&env, rng, vec![], true)
        .expect("Bob's commit leaves his SelfRemove out");
    frame(&bob, b"").expect("a new epoch allows a new SelfRemove");
}

/// A SelfRemove handler without the sending rules of §6.3.1: it lets a
/// SelfRemove go as a PrivateMessage and by value, and does not remove
/// its sender, so that a committer using it can commit one by value
/// without removing itself. A sender using it stands for one that breaks
/// the rules, for receivers with the real handler to refuse.
#[derive(Debug)]
struct Loose;

impl ProposalHandler for Loose {
    fn external_commit_allowed(&self) -> bool {
        true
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

/// A registry whose SelfRemove handler is [`Loose`].
fn loose_registry() -> Registry {
    let mut registry = Registry::new();
    registry.register_proposal(SELF_REMOVE, |_| Ok(()));
    registry.register_proposal_handler(SELF_REMOVE, alloc::sync::Arc::new(Loose));
    registry
}

/// Draft §6.3.1: SelfRemove proposals "MUST be sent in an MLS
/// PublicMessage" and "are only allowed in a Commit by reference".
/// Receivers hold senders to both: Alice refuses Bob's SelfRemove sent as
/// a PrivateMessage with `Check::ProposalWireFormat`, and Bob and Carol
/// refuse Alice's commit carrying a SelfRemove by value with
/// `Check::ProposalByValue`, each keeping its group as it was.
#[test]
fn receivers_refuse_a_private_or_by_value_self_remove() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let loose = loose_registry();
    let loose_env = Env {
        crypto: &RustCryptoProvider,
        registry: &loose,
        now: 0,
    };
    let rng = &mut TestRng::new(13);
    let [mut alice, mut bob, mut carol]: [Member; 3] = group(&env, rng, &["bob", "carol"], &[])
        .try_into()
        .expect("three members");

    let private = bob
        .propose(&loose_env, rng, self_remove(), WireFormat::PRIVATE_MESSAGE)
        .expect("Bob proposes without the rule");
    let before = alice.group.state().clone();
    assert_eq!(
        alice.group.process(&env, &private, &NoPsks).unwrap_err(),
        Error::Check(Check::ProposalWireFormat)
    );
    assert_eq!(alice.group.state(), &before);

    let out = alice
        .commit(&loose_env, rng, vec![self_remove()], false)
        .expect("Alice commits by value without the rule");
    for member in [&mut bob, &mut carol] {
        let before = member.group.state().clone();
        assert_eq!(
            member
                .group
                .process(&env, &out.message, &NoPsks)
                .unwrap_err(),
            Error::Check(Check::ProposalByValue)
        );
        assert_eq!(member.group.state(), &before);
    }
}

/// A second copy of `group`, rebuilt from its own parts as a restart
/// would rebuild it; `Group` is not `Clone`.
fn copy(env: &Env<'_>, group: &Group) -> Group {
    let parts = group.state().to_parts().expect("a group's state encodes");
    Group::from_parts(
        parts.put.iter().map(|(k, v)| (k, v.as_slice())),
        env.registry,
    )
    .expect("a group's own parts rebuild it")
}

/// A policy that refuses every SelfRemove proposal.
#[derive(Debug)]
struct NoSelfRemoves;

impl CommitPolicy for NoSelfRemoves {
    fn check_proposal(
        &self,
        p: &emls::registry::ProposalCheck<'_>,
    ) -> Result<(), emls::error::Refusal> {
        match p.proposal {
            Proposal::Other { proposal_type, .. } if *proposal_type == SELF_REMOVE => {
                Err("no SelfRemoves".into())
            }
            _ => Ok(()),
        }
    }
}

/// An external joiner checks a pending proposal it is to include by
/// reference as members do, the application's policy included: a
/// SelfRemove the policy refuses, which members never cache, is refused
/// before the joiner commits to it.
#[test]
fn a_pending_proposal_the_policy_refuses_is_refused_by_the_joiner() {
    let mut registry = registry();
    let open = Env {
        crypto: &RustCryptoProvider,
        registry: &registry.clone(),
        now: 0,
    };
    let rng = &mut TestRng::new(13);
    let [alice, mut bob, _carol]: [Member; 3] = group(&open, rng, &["bob", "carol"], &[])
        .try_into()
        .expect("three members");
    let proposal = bob
        .propose(&open, rng, self_remove(), WireFormat::PUBLIC_MESSAGE)
        .expect("Bob proposes");
    let group_info = group_info(&open, rng, &alice);
    registry.set_commit_policy(alloc::sync::Arc::new(NoSelfRemoves));
    let strict = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    assert_eq!(
        join_external(&strict, rng, &group_info, vec![proposal])
            .expect_err("the policy refuses the pending SelfRemove"),
        Error::Check(Check::CommitPolicy("no SelfRemoves".into()))
    );
}
