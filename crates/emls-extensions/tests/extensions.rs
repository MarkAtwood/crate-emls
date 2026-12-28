//! Groups using mls-extensions-11 through the core's add-on hooks: the
//! rules about `app_data_dictionary`, AppDataUpdate and AppEphemeral,
//! required components, Safe AAD and last-resort KeyPackages.

extern crate alloc;

use alloc::sync::Arc;
use core::cell::RefCell;
use emls::error::Check;
use emls::grease::is_grease;
use emls::group::{
    CachedProposalMode, CommitOptions, CreateParams, ExternalJoinParams, Group, JoinInput, NoPsks,
    Received,
};
use emls::hub::HubGroup;
use emls::key_package::{KeyPackageParams, NewKeyPackage, create_key_package};
use emls::messages::{
    Capabilities, CipherSuite, Commit, Content, Credential, Extension, ExtensionType, Extensions,
    FramedContent, FramedContentAuthData, Lifetime, MlsMessage, MlsMessageBody, Proposal,
    ProposalOrRef, ProposalRef, Sender, WireFormat,
};
use emls::protect;
use emls::registry::{EpochCheck, Registry};
use emls::state::{CachedProposal, PART_FORMAT, PartKey, Policy};
use emls::step::{KeySigner, drive};
use emls::tree::LeafIndex;
use emls::{Env, Error};
use emls_codec::{DecodeError, DecodeErrorKind, Encode, Reader, Writer, decode_exact};
use emls_crypto::{CryptoProvider, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_extensions::content::{
    APP_ACK, AppAck, AppAckComponent, MediaType, MediaTypeList, frame, members_lacking, unframe,
};
use emls_extensions::{
    APP_COMPONENTS, APP_DATA_DICTIONARY, APP_DATA_UPDATE, APP_EPHEMERAL, AppDataDictionary,
    AppDataOperation, AppDataUpdate, AppEphemeral, Before, CONTENT_MEDIA_TYPES, Component,
    ComponentId, ComponentsList, SAFE_AAD, SafeAad, grease_entry, grease_leaf_support,
    is_last_resort, leaf_support, mark_last_resort, self_remove,
};
use emls_test_vectors::TestRng;

/// The suite used.
const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// The longest lifetime the default policy admits, from the Unix
/// epoch on.
const MAX_LIFETIME: Lifetime = Lifetime {
    not_before: 0,
    not_after: emls::state::DEFAULT_MAX_LEAF_LIFETIME,
};

/// The application component the tests use.
const LOG: ComponentId = ComponentId(0x8000);

/// A component whose state is every update ever made, concatenated in
/// commit order; it accepts ephemeral data `b"ok"` only, and refuses an
/// update of `b"bad"`. Each time it is given updates it appends
/// [`LOG_UPDATED`] to [`RECORDED_DATA`]. Its epoch check refuses a log
/// longer than [`LOG_MAX`], which its updates do not check.
#[derive(Debug)]
struct Log;

impl Component for Log {
    fn update(
        &self,
        current: Option<&[u8]>,
        updates: &[(Sender, &[u8])],
    ) -> core::result::Result<Vec<u8>, emls::error::Refusal> {
        RECORDED_DATA.with_borrow_mut(|d| d.push(LOG_UPDATED.to_vec()));
        let mut out = current.unwrap_or_default().to_vec();
        for (_, u) in updates {
            if *u == b"bad" {
                return Err("a bad update".into());
            }
            out.extend_from_slice(u);
        }
        Ok(out)
    }

    fn ephemeral(
        &self,
        _sender: Sender,
        data: &[u8],
    ) -> core::result::Result<(), emls::error::Refusal> {
        if data == b"ok" {
            Ok(())
        } else {
            Err("not ok".into())
        }
    }

    fn validate_epoch(
        &self,
        state: Option<&[u8]>,
        _epoch: &EpochCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        if state.is_some_and(|s| s.len() > LOG_MAX) {
            return Err(LOG_TOO_LONG.into());
        }
        Ok(())
    }
}

/// The longest log [`Log`]'s epoch check accepts.
const LOG_MAX: usize = 16;

/// Why [`Log`]'s epoch check refuses a log longer than [`LOG_MAX`].
const LOG_TOO_LONG: &str = "a log over 16 bytes";

/// A second application component, [`Recorder`].
const RECORDED: ComponentId = ComponentId(0x8001);

/// What [`Log`] records in [`RECORDED_DATA`] when it is given updates.
const LOG_UPDATED: &[u8] = b"log updated";

thread_local! {
    /// The ephemeral data [`Recorder`] has been given on this thread, and
    /// [`LOG_UPDATED`] each time [`Log`] was given updates, in order.
    /// Group operations run on the caller's thread, so each test sees only
    /// its own.
    static RECORDED_DATA: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

/// A component that accepts any ephemeral data and appends it to
/// [`RECORDED_DATA`].
#[derive(Debug)]
struct Recorder;

impl Component for Recorder {
    fn ephemeral(
        &self,
        _sender: Sender,
        data: &[u8],
    ) -> core::result::Result<(), emls::error::Refusal> {
        RECORDED_DATA.with_borrow_mut(|d| d.push(data.to_vec()));
        Ok(())
    }
}

/// A component that sees the group before the commit, [`Stamp`].
const STAMP: ComponentId = ComponentId(0x8002);

/// A component whose state is the epoch and member count of the group
/// before the commit that last updated it, as two big-endian `u64`s.
#[derive(Debug)]
struct Stamp;

impl Component for Stamp {
    fn update_in(
        &self,
        _: Option<&[u8]>,
        _: &[(Sender, &[u8])],
        before: &Before<'_>,
    ) -> core::result::Result<Vec<u8>, emls::error::Refusal> {
        let members = before.tree.leaves().count() as u64;
        Ok([before.context.epoch.to_be_bytes(), members.to_be_bytes()].concat())
    }
}

/// A registry with the extension and the component.
fn registry() -> Registry {
    let mut registry = Registry::new();
    emls_extensions::register(
        &mut registry,
        [
            (LOG, Arc::new(Log) as Arc<dyn Component>),
            (RECORDED, Arc::new(Recorder)),
            (APP_ACK, Arc::new(AppAckComponent)),
            (STAMP, Arc::new(Stamp)),
        ],
    );
    registry
}

/// The suite's operations.
fn ops() -> &'static dyn SuiteOps {
    RustCryptoProvider
        .suite(SUITE)
        .expect("suite 1 is implemented")
}

/// Capabilities for the extension's extension and proposal types.
fn capabilities() -> Capabilities {
    Capabilities {
        extensions: vec![APP_DATA_DICTIONARY, ExtensionType(0xff00)],
        proposals: vec![APP_DATA_UPDATE, APP_EPHEMERAL],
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
    /// Commits `proposals` by value.
    fn commit(
        &mut self,
        env: &Env<'_>,
        rng: &mut TestRng,
        proposals: Vec<Proposal>,
    ) -> emls::Result<emls::group::CommitOutput> {
        let options = CommitOptions::default()
            .with_proposals(proposals)
            .with_force_path(false);
        let step = self.group.commit(env, rng, options, &NoPsks)?;
        drive(
            step,
            env,
            rng,
            &KeySigner {
                ops: ops(),
                key: &self.sig,
            },
        )
    }
}

/// A KeyPackage whose leaf supports `components`.
fn key_package(
    env: &Env<'_>,
    rng: &mut TestRng,
    name: &str,
    components: &[ComponentId],
) -> (NewKeyPackage, SignaturePrivateKey) {
    let leaf = Extensions(vec![leaf_support(components, &[]).expect("encodes")]);
    key_package_with(env, rng, name, leaf)
}

/// A KeyPackage whose leaf has `leaf_extensions`.
fn key_package_with(
    env: &Env<'_>,
    rng: &mut TestRng,
    name: &str,
    leaf_extensions: Extensions,
) -> (NewKeyPackage, SignaturePrivateKey) {
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = create_key_package(
        env,
        rng,
        KeyPackageParams::new(SUITE, credential(name), public, MAX_LIFETIME)
            .with_capabilities(capabilities())
            .with_leaf_extensions(leaf_extensions)
            .with_extensions(Extensions::default()),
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
    (kp, sig)
}

/// A group context dictionary requiring `required` and holding `state`
/// for the log component.
fn dictionary(required: &[ComponentId], state: Option<&[u8]>) -> Extension {
    let mut d = AppDataDictionary::default();
    d.0.insert(
        APP_COMPONENTS,
        ComponentsList(required.to_vec())
            .to_bytes()
            .expect("encodes"),
    );
    if let Some(s) = state {
        d.0.insert(LOG, s.to_vec());
    }
    d.to_extension().expect("encodes")
}

/// Alice creates a group with context `extensions` and adds Bob; both
/// leaves support the log component.
fn alice_and_bob(env: &Env<'_>, rng: &mut TestRng, extensions: Extensions) -> (Member, Member) {
    let alice = create(env, rng, extensions).expect("creates");
    add_bob(env, rng, alice)
}

/// Alice's group with context `extensions`; her leaf supports the log
/// component.
fn create(env: &Env<'_>, rng: &mut TestRng, extensions: Extensions) -> emls::Result<Member> {
    let leaf = Extensions(vec![leaf_support(&[LOG, STAMP], &[]).expect("encodes")]);
    create_with(env, rng, extensions, leaf)
}

/// Alice's group with context `extensions` and her leaf's
/// `leaf_extensions`.
fn create_with(
    env: &Env<'_>,
    rng: &mut TestRng,
    extensions: Extensions,
    leaf_extensions: Extensions,
) -> emls::Result<Member> {
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = Group::create(
        env,
        rng,
        CreateParams::new(
            b"ext".to_vec(),
            SUITE,
            credential("alice"),
            public,
            MAX_LIFETIME,
        )
        .with_capabilities(capabilities())
        .with_leaf_extensions(leaf_extensions)
        .with_extensions(extensions)
        .with_policy(Policy::default()),
    )?;
    let group = drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &sig,
        },
    )?
    .group;
    Ok(Member { group, sig })
}

/// Adds Bob to Alice's group; his leaf supports the log component.
fn add_bob(env: &Env<'_>, rng: &mut TestRng, alice: Member) -> (Member, Member) {
    let leaf = Extensions(vec![leaf_support(&[LOG, STAMP], &[]).expect("encodes")]);
    add_bob_with(env, rng, alice, leaf)
}

/// Adds Bob, whose leaf has `leaf_extensions`, to Alice's group.
fn add_bob_with(
    env: &Env<'_>,
    rng: &mut TestRng,
    mut alice: Member,
    leaf_extensions: Extensions,
) -> (Member, Member) {
    let (kp, sig) = key_package_with(env, rng, "bob", leaf_extensions);
    let out = alice
        .commit(
            env,
            rng,
            vec![Proposal::Add(Box::new(kp.key_package.clone()))],
        )
        .expect("commits");
    let _ = alice.group.merge(out.staged).expect("merges");
    let welcome = out.welcome.expect("a Welcome");
    let MlsMessageBody::Welcome(welcome) = welcome.body else {
        panic!("a Welcome message")
    };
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
    (alice, Member { group, sig })
}

/// An AppDataUpdate proposal.
fn update(component_id: ComponentId, op: AppDataOperation) -> Proposal {
    Proposal::Other {
        proposal_type: APP_DATA_UPDATE,
        body: AppDataUpdate { component_id, op }
            .to_bytes()
            .expect("encodes"),
    }
}

/// Sends `proposal` from `member`, returning the message and the
/// reference it is cached under.
fn send_with_ref(
    env: &Env<'_>,
    rng: &mut TestRng,
    member: &mut Member,
    proposal: Proposal,
) -> (MlsMessage, ProposalRef) {
    let unsigned = member
        .group
        .frame_proposal(env, proposal, WireFormat::PUBLIC_MESSAGE, Vec::new())
        .expect("frames");
    let signature = ops()
        .sign(&member.sig, &unsigned.request().content)
        .expect("signs");
    let sent = member
        .group
        .send(env, rng, unsigned, signature, 0)
        .expect("sends");
    (
        sent.message,
        sent.proposal_ref.expect("a proposal's reference"),
    )
}

/// A body parser for a test that needs a one-byte malformed add-on
/// proposal in a cache: it accepts one byte, leaving its meaning to the
/// handler.
fn one_byte_body(r: &mut Reader<'_>) -> core::result::Result<(), DecodeError> {
    let _ = r.u8()?;
    Ok(())
}

/// Returns a copy of `group` with `cached` at `reference`, bypassing the
/// checks that would refuse it on receipt. It stands for a proposal that
/// was valid when cached but is malformed or invalid at commit time.
fn with_cached(
    env: &Env<'_>,
    group: &Group,
    reference: ProposalRef,
    cached: CachedProposal,
) -> Group {
    let mut store = alloc::collections::BTreeMap::new();
    group
        .state()
        .to_parts()
        .expect("encodes the state")
        .apply_to(&mut store);
    let mut bytes = alloc::vec![PART_FORMAT];
    bytes.extend_from_slice(&cached.to_bytes().expect("encodes the cached proposal"));
    store.insert(PartKey::Proposal(reference), bytes);
    Group::from_parts(
        store.iter().map(|(key, value)| (key, value.as_slice())),
        env.registry,
    )
    .expect("the injected state decodes")
}

/// An AppEphemeral proposal carrying `data` for `component_id`.
fn ephemeral(component_id: ComponentId, data: &[u8]) -> Proposal {
    Proposal::Other {
        proposal_type: APP_EPHEMERAL,
        body: AppEphemeral {
            component_id,
            data: data.to_vec(),
        }
        .to_bytes()
        .expect("encodes"),
    }
}

/// The log component's state in a group.
fn log_state(group: &Group) -> Option<Vec<u8>> {
    AppDataDictionary::from_extensions(&group.state().context().extensions)
        .expect("decodes")
        .and_then(|d| d.0.get(&LOG).cloned())
}

/// The commit inside a public commit message.
fn commit_of(message: &MlsMessage) -> Commit {
    let MlsMessageBody::PublicMessage(pm) = &message.body else {
        panic!("commits are public by default")
    };
    let Content::Commit(c) = &pm.content.content else {
        panic!("a commit")
    };
    c.clone()
}

/// Several updates to one component reach its logic in commit order and
/// need no UpdatePath, and Bob ends with the same state as Alice.
#[test]
fn updates_apply_in_order_without_a_path() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(1);
    let (mut alice, mut bob) = alice_and_bob(&env, rng, Extensions(vec![dictionary(&[LOG], None)]));
    let out = alice
        .commit(
            &env,
            rng,
            vec![
                update(LOG, AppDataOperation::Update(b"one,".to_vec())),
                update(LOG, AppDataOperation::Update(b"two".to_vec())),
            ],
        )
        .expect("commits");
    assert!(commit_of(&out.message).path.is_none());
    let _ = bob
        .group
        .process(&env, &out.message, &NoPsks)
        .expect("Bob follows");
    let _ = alice.group.merge(out.staged).expect("merges");
    assert_eq!(log_state(&alice.group).as_deref(), Some(&b"one,two"[..]));
    assert_eq!(log_state(&bob.group), log_state(&alice.group));

    let out = alice
        .commit(&env, rng, vec![update(LOG, AppDataOperation::Remove)])
        .expect("commits");
    let _ = bob
        .group
        .process(&env, &out.message, &NoPsks)
        .expect("Bob follows");
    assert_eq!(log_state(&bob.group), None);
}

/// Cached AppDataUpdates for one component are committed in arrival order
/// in all-or-error mode, so the component sees them in that order, not in
/// ProposalRef order. The proposal with the larger reference is delivered
/// first.
#[test]
fn cached_app_data_updates_commit_in_arrival_order() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(35);
    let (mut alice, mut bob) = alice_and_bob(&env, rng, Extensions(vec![dictionary(&[LOG], None)]));
    let (a_message, a_ref) = send_with_ref(
        &env,
        rng,
        &mut bob,
        update(LOG, AppDataOperation::Update(b"first,".to_vec())),
    );
    let (b_message, b_ref) = send_with_ref(
        &env,
        rng,
        &mut bob,
        update(LOG, AppDataOperation::Update(b"second".to_vec())),
    );
    let (first_message, first_ref, first, second_message, second_ref, second) = if a_ref > b_ref {
        (a_message, a_ref, b"first,", b_message, b_ref, b"second")
    } else {
        (b_message, b_ref, b"second", a_message, a_ref, b"first,")
    };
    for message in [&first_message, &second_message] {
        assert!(matches!(
            alice.group.process(&env, message, &NoPsks),
            Ok((Received::Proposal { .. }, _))
        ));
    }
    let arrived: Vec<_> = alice
        .group
        .state()
        .proposals_in_arrival_order()
        .map(|(reference, _)| reference.clone())
        .collect();
    assert_eq!(arrived, [first_ref.clone(), second_ref.clone()]);

    let step = alice
        .group
        .commit(
            &env,
            rng,
            CommitOptions::default().with_cached_proposal_mode(CachedProposalMode::AllOrError),
            &NoPsks,
        )
        .expect("the whole cached list is valid");
    let out = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &alice.sig,
        },
    )
    .expect("commits");
    assert!(out.skipped.is_empty());
    let references: Vec<_> = commit_of(&out.message)
        .proposals
        .into_iter()
        .map(|proposal| match proposal {
            ProposalOrRef::Reference(reference) => reference,
            ProposalOrRef::Proposal(_) => panic!("cached proposals go by reference"),
        })
        .collect();
    assert_eq!(references, [first_ref, second_ref]);

    let expected = [first.as_slice(), second.as_slice()].concat();
    let _ = bob
        .group
        .process(&env, &out.message, &NoPsks)
        .expect("Bob follows");
    let _ = alice.group.merge(out.staged).expect("merges");
    assert_eq!(
        log_state(&alice.group).as_deref(),
        Some(expected.as_slice())
    );
    assert_eq!(log_state(&bob.group), log_state(&alice.group));
}

/// A component's `update_in` sees the group before the commit: a commit
/// in epoch 1 of a two-member group stamps epoch 1 and two members, for
/// the committer and the receiver alike.
#[test]
fn a_component_sees_the_group_before_the_commit() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(1);
    let (mut alice, mut bob) =
        alice_and_bob(&env, rng, Extensions(vec![dictionary(&[STAMP], None)]));
    let epoch = alice.group.state().context().epoch;
    let out = alice
        .commit(
            &env,
            rng,
            vec![update(STAMP, AppDataOperation::Update(Vec::new()))],
        )
        .expect("commits");
    let _ = bob
        .group
        .process(&env, &out.message, &NoPsks)
        .expect("Bob follows");
    let _ = alice.group.merge(out.staged).expect("merges");
    let stamp = |g: &Group| {
        AppDataDictionary::from_extensions(&g.state().context().extensions)
            .expect("decodes")
            .and_then(|d| d.0.get(&STAMP).cloned())
    };
    let want = [epoch.to_be_bytes(), 2u64.to_be_bytes()].concat();
    assert_eq!(stamp(&alice.group), Some(want));
    assert_eq!(stamp(&bob.group), stamp(&alice.group));
}

/// A component's epoch check sees its state in every settled epoch: a
/// group whose dictionary holds a log too long for it cannot be created,
/// and a commit whose updates the component accepts one by one but that
/// leave the log too long is refused, while a shorter one commits.
#[test]
fn a_component_checks_each_epochs_state() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(9);
    let long = [b'x'; LOG_MAX + 1];
    assert_eq!(
        create(&env, rng, Extensions(vec![dictionary(&[LOG], Some(&long))]))
            .expect_err("too long a log"),
        Error::Check(Check::AddOnRule(LOG_TOO_LONG.into()))
    );
    let (mut alice, mut bob) = alice_and_bob(&env, rng, Extensions(vec![dictionary(&[LOG], None)]));
    let err = alice
        .commit(
            &env,
            rng,
            vec![
                update(LOG, AppDataOperation::Update(b"0123456789".to_vec())),
                update(LOG, AppDataOperation::Update(b"0123456789".to_vec())),
            ],
        )
        .expect_err("too long a log");
    assert_eq!(err, Error::Check(Check::AddOnRule(LOG_TOO_LONG.into())));
    let out = alice
        .commit(
            &env,
            rng,
            vec![update(
                LOG,
                AppDataOperation::Update(b"0123456789".to_vec()),
            )],
        )
        .expect("commits");
    let _ = bob
        .group
        .process(&env, &out.message, &NoPsks)
        .expect("Bob follows");
    assert_eq!(log_state(&bob.group).as_deref(), Some(&b"0123456789"[..]));
}

/// A list that updates and removes one component, removes it twice,
/// removes absent state, names an unknown component or makes an update
/// the component refuses is invalid.
#[test]
fn invalid_update_lists_are_refused() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(2);
    let (mut alice, _) = alice_and_bob(&env, rng, Extensions(vec![dictionary(&[LOG], Some(b"x"))]));
    let cases = [
        vec![
            update(LOG, AppDataOperation::Update(b"a".to_vec())),
            update(LOG, AppDataOperation::Remove),
        ],
        vec![
            update(LOG, AppDataOperation::Remove),
            update(LOG, AppDataOperation::Remove),
        ],
        vec![update(LOG, AppDataOperation::Update(b"bad".to_vec()))],
        vec![update(
            ComponentId(0x9999),
            AppDataOperation::Update(b"a".to_vec()),
        )],
    ];
    for proposals in cases {
        let err = alice
            .commit(&env, rng, proposals)
            .expect_err("invalid list");
        assert!(matches!(err, Error::Check(Check::AddOnRule(_))), "{err:?}");
    }
    let out = alice
        .commit(&env, rng, vec![update(LOG, AppDataOperation::Remove)])
        .expect("commits");
    let _ = alice.group.merge(out.staged).expect("merges");
    let err = alice
        .commit(&env, rng, vec![update(LOG, AppDataOperation::Remove)])
        .expect_err("no state to remove");
    assert!(matches!(err, Error::Check(Check::AddOnRule(_))), "{err:?}");
}

/// A GroupContextExtensions proposal that changes the dictionary is
/// refused by a committer with the extension, and by a receiver with it
/// when the committer lacks the rule; one that keeps the dictionary may
/// change other extensions in the same commit as an AppDataUpdate, which
/// applies after it.
#[test]
fn group_context_extensions_cannot_change_the_dictionary() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(3);
    let original = dictionary(&[LOG], Some(b"x"));
    let (mut alice, mut bob) = alice_and_bob(&env, rng, Extensions(vec![original.clone()]));
    let changed =
        Proposal::GroupContextExtensions(Extensions(vec![dictionary(&[LOG], Some(b"y"))]));
    let err = alice
        .commit(&env, rng, vec![changed.clone()])
        .expect_err("refused");
    assert!(matches!(err, Error::Check(Check::AddOnRule(_))), "{err:?}");
    let dropped = Proposal::GroupContextExtensions(Extensions::default());
    let err = alice.commit(&env, rng, vec![dropped]).expect_err("refused");
    assert!(matches!(err, Error::Check(Check::AddOnRule(_))), "{err:?}");

    // A committer without the extension's rules: the receiver refuses.
    let mut plain = Registry::new();
    for ty in [APP_DATA_UPDATE, APP_EPHEMERAL] {
        plain.register_proposal(ty, |r| {
            r.u16()?;
            r.vector().map(|_| ())
        });
    }
    let plain_env = Env {
        crypto: &RustCryptoProvider,
        registry: &plain,
        now: 1,
    };
    let out = alice
        .commit(&plain_env, rng, vec![changed])
        .expect("no rule to refuse it");
    let before = bob.group.state().clone();
    let err = bob
        .group
        .process(&env, &out.message, &NoPsks)
        .expect_err("Bob refuses");
    assert!(matches!(err, Error::Check(Check::AddOnRule(_))), "{err:?}");
    assert_eq!(bob.group.state(), &before);

    let other = Extension {
        extension_type: ExtensionType(0xff00),
        extension_data: b"other".to_vec(),
    };
    let out = alice
        .commit(
            &env,
            rng,
            vec![
                update(LOG, AppDataOperation::Update(b"z".to_vec())),
                Proposal::GroupContextExtensions(Extensions(vec![original, other.clone()])),
            ],
        )
        .expect("commits");
    let _ = bob
        .group
        .process(&env, &out.message, &NoPsks)
        .expect("Bob follows");
    assert_eq!(log_state(&bob.group).as_deref(), Some(&b"xz"[..]));
    assert!(bob.group.state().context().extensions.0.contains(&other));
}

/// A group whose dictionary holds state for a component its
/// `app_components` does not list cannot be created, and a member whose
/// leaf does not support a required component cannot be added.
#[test]
fn components_must_be_listed_and_supported() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(4);
    let err =
        create(&env, rng, Extensions(vec![dictionary(&[], Some(b"x"))])).expect_err("refused");
    assert!(matches!(err, Error::Check(Check::AddOnRule(_))), "{err:?}");

    let mut alice = create(&env, rng, Extensions(vec![dictionary(&[LOG], None)])).expect("creates");
    let (carol, _) = key_package(&env, rng, "carol", &[]);
    let err = alice
        .commit(&env, rng, vec![Proposal::Add(Box::new(carol.key_package))])
        .expect_err("Carol lacks the component");
    assert!(format!("{err:?}").contains("requires"), "{err:?}");
}

/// Draft §5: "A Commit is invalid if the GroupContext of the resulting
/// epoch requires a component that a member of the resulting epoch does
/// not list." Bob's leaf supports no component, so Alice's commit of an
/// AppDataUpdate that makes the log component required is refused with
/// `Check::AddOnRule`, while one that requires no component commits.
#[test]
fn a_commit_cannot_require_a_component_a_member_lacks() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(32);
    let alice = create(&env, rng, Extensions(vec![dictionary(&[], None)])).expect("creates");
    let without = Extensions(vec![leaf_support(&[], &[]).expect("encodes")]);
    let (mut alice, _bob) = add_bob_with(&env, rng, alice, without);
    let require = |components: Vec<ComponentId>| {
        update(
            APP_COMPONENTS,
            AppDataOperation::Update(ComponentsList(components).to_bytes().expect("encodes")),
        )
    };
    assert_eq!(
        alice
            .commit(&env, rng, vec![require(vec![LOG])])
            .map(|_| ())
            .expect_err("Bob lacks the component"),
        Error::Check(Check::AddOnRule(
            "a leaf lacks a component the group requires".into()
        ))
    );
    alice
        .commit(&env, rng, vec![require(vec![])])
        .expect("nothing required");
}

/// AppEphemeral data the component accepts commits without changing the
/// context; data it refuses, or data for an unknown component, rejects
/// the commit.
#[test]
fn ephemeral_data_is_validated() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(5);
    let (mut alice, mut bob) = alice_and_bob(&env, rng, Extensions(vec![dictionary(&[LOG], None)]));
    let before = alice.group.state().context().extensions.clone();
    let out = alice
        .commit(&env, rng, vec![ephemeral(LOG, b"ok")])
        .expect("commits");
    let _ = bob
        .group
        .process(&env, &out.message, &NoPsks)
        .expect("Bob follows");
    assert_eq!(bob.group.state().context().extensions, before);
    let _ = alice.group.merge(out.staged).expect("merges");
    for proposal in [ephemeral(LOG, b"no"), ephemeral(ComponentId(0x9999), b"ok")] {
        let err = alice
            .commit(&env, rng, vec![proposal])
            .expect_err("refused");
        assert!(matches!(err, Error::Check(Check::AddOnRule(_))), "{err:?}");
    }
    assert!(matches!(
        commit_of(&out.message).proposals.as_slice(),
        [ProposalOrRef::Proposal(_)]
    ));
}

/// A group whose dictionary has `safe_aad` reads authenticated data as a
/// SafeAAD whose items are for listed components; others read none.
#[test]
fn safe_aad_follows_the_group() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(6);
    let mut d = AppDataDictionary::default();
    d.0.insert(
        APP_COMPONENTS,
        ComponentsList(vec![LOG]).to_bytes().expect("encodes"),
    );
    d.0.insert(
        SAFE_AAD,
        ComponentsList(vec![LOG]).to_bytes().expect("encodes"),
    );
    let plain = create(&env, rng, Extensions::default()).expect("creates");
    assert_eq!(
        SafeAad::for_group(plain.group.state().context(), b"anything").expect("reads"),
        None
    );

    let mut items = SafeAad::default();
    items.0.insert(LOG, b"item".to_vec());
    let context = emls::messages::GroupContext {
        extensions: Extensions(vec![d.to_extension().expect("encodes")]),
        ..plain.group.state().context().clone()
    };
    let aad = items
        .to_authenticated_data(&context.extensions)
        .expect("encodes");
    assert_eq!(
        SafeAad::for_group(&context, &aad).expect("reads"),
        Some(items)
    );
    let mut stray = SafeAad::default();
    stray.0.insert(ComponentId(0x9999), Vec::new());
    assert_eq!(
        SafeAad::for_group(
            &context,
            &stray.to_authenticated_data_unchecked().expect("encodes")
        ),
        Err(emls::Error::Check(emls::error::Check::AddOnRule(
            "a SafeAAD item for a component safe_aad does not list".into()
        )))
    );
    assert!(matches!(
        SafeAad::for_group(&context, b"\x01"),
        Err(emls::Error::Decode(_))
    ));
}

/// A KeyPackage marked last-resort is recognised as one after encoding,
/// and an unmarked one is not.
#[test]
fn last_resort_key_packages_are_marked() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(7);
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let mut extensions = Extensions::default();
    mark_last_resort(&mut extensions).expect("marks");
    let step = create_key_package(
        &env,
        rng,
        KeyPackageParams::new(SUITE, credential("dora"), public, MAX_LIFETIME)
            .with_capabilities(capabilities())
            .with_leaf_extensions(Extensions(vec![leaf_support(&[], &[]).expect("encodes")]))
            .with_extensions(extensions),
    )
    .expect("starts");
    let kp = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &sig,
        },
    )
    .expect("creates");
    let decoded: emls::messages::KeyPackage =
        decode_exact(&kp.key_package.to_bytes().expect("encodes")).expect("decodes");
    assert!(is_last_resort(&decoded));
    let (plain, _) = key_package(&env, rng, "erin", &[]);
    assert!(!is_last_resort(&plain.key_package));

    // The core honours the same mark: joining with the marked KeyPackage
    // does not consume it.
    let mut alice = create(&env, rng, Extensions::default()).expect("creates");
    let out = alice
        .commit(
            &env,
            rng,
            vec![Proposal::Add(Box::new(kp.key_package.clone()))],
        )
        .expect("commits");
    let MlsMessageBody::Welcome(welcome) = out.welcome.expect("a Welcome").body else {
        panic!("a Welcome message")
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
    assert_eq!(
        joined.consumed, None,
        "a last-resort KeyPackage was consumed"
    );
}

/// An AppAck merges each sender's consecutive generations into one
/// range, in sender order, ignoring repeats, and covers exactly the
/// messages it was made from.
#[test]
fn app_acks_merge_consecutive_generations() {
    let received = [(1, 4), (0, 2), (1, 3), (0, 0), (0, 1), (1, 3), (1, 7)]
        .map(|(sender, generation)| (LeafIndex(sender), generation));
    let ack = AppAck::from_received(received);
    let ranges: Vec<_> = ack
        .received_ranges
        .iter()
        .map(|r| (r.sender.0, r.first_generation, r.last_generation))
        .collect();
    assert_eq!(ranges, [(0, 0, 2), (1, 3, 4), (1, 7, 7)]);
    for sender in (0..3).map(LeafIndex) {
        for generation in 0..9 {
            assert_eq!(
                ack.covers(sender, generation),
                received.contains(&(sender, generation)),
                "{sender:?} {generation}"
            );
        }
    }
    let bytes = ack.to_bytes().expect("encodes");
    assert_eq!(decode_exact::<AppAck>(&bytes).expect("decodes"), ack);
    // A sender encodes as the uint32 of §6.1.
    let range = AppAck::from_received([(LeafIndex(1), 3)]).received_ranges[0];
    assert_eq!(
        range.to_bytes().expect("encodes"),
        [0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0, 3]
    );
}

/// An AppAck travels in a commit's AppEphemeral proposal and leaves the
/// group context alone; one with a range running backwards rejects the
/// commit.
#[test]
fn app_acks_are_committed() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(9);
    let (mut alice, mut bob) = alice_and_bob(&env, rng, Extensions(vec![dictionary(&[LOG], None)]));
    let before = alice.group.state().context().extensions.clone();
    let ack = AppAck::from_received([(LeafIndex(1), 0), (LeafIndex(1), 1)]);
    let out = alice
        .commit(&env, rng, vec![ack.to_proposal().expect("encodes")])
        .expect("commits");
    let _ = bob
        .group
        .process(&env, &out.message, &NoPsks)
        .expect("Bob follows");
    assert_eq!(bob.group.state().context().extensions, before);
    let _ = alice.group.merge(out.staged).expect("merges");

    let mut backwards = ack;
    backwards.received_ranges[0].first_generation = 2;
    let err = alice
        .commit(&env, rng, vec![backwards.to_proposal().expect("encodes")])
        .expect_err("refused");
    assert!(
        matches!(
            &err,
            Error::Check(Check::AddOnRule(reason)) if *reason == "an AppAck range that runs backwards"
        ),
        "{err:?}"
    );
}

/// An app_data_dictionary with `content_media_types` listing `types`,
/// and the log component; supported or required as the leaf or group
/// uses it.
fn media(types: &[&str]) -> Extension {
    let mut d = AppDataDictionary::default();
    d.0.insert(
        APP_COMPONENTS,
        ComponentsList(vec![LOG, CONTENT_MEDIA_TYPES])
            .to_bytes()
            .expect("encodes"),
    );
    d.0.insert(
        CONTENT_MEDIA_TYPES,
        MediaTypeList::new(types.iter().map(|t| MediaType::new(t)).collect())
            .expect("types are given")
            .to_bytes()
            .expect("encodes"),
    );
    d.to_extension().expect("encodes")
}

/// In a group requiring media types, a member whose leaf names each of
/// them, regardless of case, is not reported, and one missing any is;
/// the core does not refuse adding it, as the draft only says SHOULD NOT.
#[test]
fn members_lacking_required_media_types_are_reported() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(10);
    let group = Extensions(vec![media(&["text/plain", "image/png"])]);
    let leaf = Extensions(vec![media(&[
        "image/png",
        "application/json",
        "text/plain",
    ])]);
    let mut alice = create_with(&env, rng, group, leaf).expect("creates");
    let context = alice.group.state().context().extensions.clone();
    assert_eq!(
        members_lacking(&context, alice.group.state().tree()).expect("decodes"),
        []
    );
    for (name, types, lacking) in [
        ("bob", &["TEXT/Plain", "image/png"][..], false),
        ("carol", &["text/plain"][..], true),
    ] {
        let (kp, _) = key_package_with(&env, rng, name, Extensions(vec![media(types)]));
        let out = alice
            .commit(&env, rng, vec![Proposal::Add(Box::new(kp.key_package))])
            .expect("commits");
        let _ = alice.group.merge(out.staged).expect("merges");
        let reported = members_lacking(&context, alice.group.state().tree()).expect("decodes");
        assert_eq!(!reported.is_empty(), lacking, "{name}: {reported:?}");
    }
    assert_eq!(
        members_lacking(&Extensions::default(), alice.group.state().tree()).expect("decodes"),
        [],
        "a group requiring no media types leaves no one out"
    );
}

/// A group with `content_media_types` frames application data with its
/// media type, an empty type standing for the group's first; a group
/// without sends the content bare and refuses a media type.
#[test]
fn application_data_is_framed_when_the_group_says_so() {
    let group = Extensions(vec![media(&["text/plain", "image/png"])]);
    let png = MediaType::new("image/png");
    for (media_type, expected) in [(None, "text/plain"), (Some(png), "image/png")] {
        let data = frame(&group, media_type, b"hello").expect("frames");
        let framing = unframe(&group, &data).expect("decodes").expect("framed");
        assert_eq!(framing.media_type, MediaType::new(expected));
        assert_eq!(framing.content, b"hello");
    }
    let plain = Extensions::default();
    assert_eq!(frame(&plain, None, b"hello").expect("bare"), b"hello");
    assert_eq!(unframe(&plain, b"hello").expect("not framed"), None);
    assert_eq!(
        frame(&plain, Some(MediaType::new("text/plain")), b"hello"),
        Err(emls::Error::Check(emls::error::Check::AddOnRule(
            "the group does not frame application data".into()
        )))
    );
}

/// A media type parameter value outside visible US-ASCII, space and tab
/// does not decode, nor does an empty media type list.
#[test]
fn malformed_media_type_lists_are_refused() {
    let list = |value: &[u8]| {
        MediaTypeList::new(vec![MediaType {
            media_type: b"text/plain".to_vec(),
            parameters: vec![emls_extensions::content::Parameter {
                name: b"charset".to_vec(),
                value: value.to_vec(),
            }],
        }])
        .expect("one type")
        .to_bytes()
        .expect("encodes")
    };
    assert!(decode_exact::<MediaTypeList>(&list(b"UTF-8 \t\"x\"")).is_ok());
    assert!(decode_exact::<MediaTypeList>(&list(b"UTF-8\n")).is_err());
    assert!(decode_exact::<MediaTypeList>(&list(&[0xc3, 0xa9])).is_err());
    assert!(decode_exact::<MediaTypeList>(&[0]).is_err());
}

/// Sends application data with `authenticated_data` from `member`.
fn send_app(
    env: &Env<'_>,
    rng: &mut TestRng,
    member: &mut Member,
    authenticated_data: &[u8],
) -> emls::Result<MlsMessage> {
    let unsigned =
        member
            .group
            .frame_application(env, b"data".to_vec(), authenticated_data.to_vec())?;
    let signature = ops().sign(&member.sig, &unsigned.request().content)?;
    Ok(member.group.send(env, rng, unsigned, signature, 0)?.message)
}

/// Once a group's dictionary has `safe_aad`, members frame and accept
/// only messages whose `authenticated_data` is a SafeAAD for listed
/// components, an empty one included, and a commit is no exception; a
/// message from a sender without the rules is refused by the receiver,
/// whose group is unchanged. Before, any data goes.
#[test]
fn safe_aad_is_enforced() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let plain = Registry::new();
    let plain_env = Env {
        crypto: &RustCryptoProvider,
        registry: &plain,
        now: 1,
    };
    let rng = &mut TestRng::new(11);
    let leaf = || Extensions(vec![leaf_support(&[LOG], &[LOG]).expect("encodes")]);
    let alice = create_with(
        &env,
        rng,
        Extensions(vec![dictionary(&[LOG], None)]),
        leaf(),
    )
    .expect("creates");
    let (mut alice, mut bob) = add_bob_with(&env, rng, alice, leaf());
    let message = send_app(&env, rng, &mut alice, b"anything").expect("no rule yet");
    let _ = bob
        .group
        .process(&env, &message, &NoPsks)
        .expect("Bob accepts");

    let require = Proposal::Other {
        proposal_type: APP_DATA_UPDATE,
        body: AppDataUpdate {
            component_id: SAFE_AAD,
            op: AppDataOperation::Update(ComponentsList(vec![LOG]).to_bytes().expect("encodes")),
        }
        .to_bytes()
        .expect("encodes"),
    };
    let out = alice.commit(&env, rng, vec![require]).expect("commits");
    let _ = bob
        .group
        .process(&env, &out.message, &NoPsks)
        .expect("Bob follows");
    let _ = alice.group.merge(out.staged).expect("merges");

    /// Asserts that an add-on rule refused the operation.
    fn refused<T: core::fmt::Debug>(result: emls::Result<T>) {
        assert!(
            matches!(result, Err(Error::Check(Check::AddOnRule(_)))),
            "{result:?}"
        );
    }
    refused(send_app(&env, rng, &mut alice, b"anything"));
    refused(alice.commit(&env, rng, Vec::new()));
    // An item for a component `safe_aad` does not list is a well-framed
    // SafeAAD, so the framing check passes it. Whether the group wants
    // it is `ValidationPolicy::allow_unlisted_safe_aad`, which is on by
    // default; `tests/validation_policy.rs` covers both readings.
    // `to_authenticated_data` refuses to make one, so this builds it
    // the unchecked way.
    let mut stray = SafeAad::default();
    stray.0.insert(ComponentId(0x9999), Vec::new());
    let _ = send_app(
        &env,
        rng,
        &mut alice,
        &stray.to_authenticated_data_unchecked().expect("encodes"),
    )
    .expect("a framed SafeAAD, whatever it lists");

    let mut items = SafeAad::default();
    items.0.insert(LOG, b"item".to_vec());
    for aad in [items, SafeAad::default()] {
        let aad = aad
            .to_authenticated_data(&alice.group.state().context().extensions)
            .expect("encodes");
        let message = send_app(&env, rng, &mut alice, &aad).expect("a SafeAAD");
        let (received, _) = bob
            .group
            .process(&env, &message, &NoPsks)
            .expect("Bob accepts");
        let emls::group::Received::Application {
            authenticated_data, ..
        } = received
        else {
            panic!("application data")
        };
        assert_eq!(authenticated_data, aad);
    }

    let message = send_app(&plain_env, rng, &mut alice, b"anything").expect("no rule to refuse it");
    let before = bob.group.state().clone();
    refused(bob.group.process(&env, &message, &NoPsks));
    assert_eq!(bob.group.state(), &before);
}

/// `authenticated_data` that is not a SafeAAD, refused in a group whose
/// dictionary has `safe_aad`.
const NOT_SAFE_AAD: &[u8] = b"anything";

/// Asserts that an add-on rule refused the operation.
#[track_caller]
fn refused_by_add_on<T: core::fmt::Debug>(result: emls::Result<T>, what: &str) {
    assert!(
        matches!(result, Err(Error::Check(Check::AddOnRule(_)))),
        "{what}: {result:?}"
    );
}

/// An external joiner carries an AppDataUpdate by value: the commit it
/// sends names the update as a proposal, not as a reference, and Bob,
/// who was already a member, applies the same update from the encoded
/// commit. This is the open-join path of MIMI, where the joiner adds
/// itself to the participant list in its own external commit.
#[test]
fn an_external_joiner_commits_app_data_updates_by_value() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(41);
    let (alice, mut bob) = alice_and_bob(
        &env,
        rng,
        Extensions(vec![dictionary(&[LOG], Some(b"alice;"))]),
    );
    let info = drive(
        alice
            .group
            .frame_group_info(&env, emls::group::RatchetTreeExtension::Included)
            .expect("frames a GroupInfo"),
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &alice.sig,
        },
    )
    .expect("signs the GroupInfo");

    let (dave_sig, dave_public) = ops().signature_key_pair(rng).expect("key generation");
    let update = update(LOG, AppDataOperation::Update(b"dave;".to_vec()));
    let step = Group::join_external(
        &env,
        rng,
        &info,
        None,
        ExternalJoinParams::new(credential("dave"), dave_public)
            .with_capabilities(capabilities())
            .with_leaf_extensions(Extensions(vec![
                leaf_support(&[LOG, STAMP], &[]).expect("encodes"),
            ]))
            .with_proposals(vec![update.clone()]),
        &NoPsks,
    )
    .expect("the external join accepts the by-value AppDataUpdate");
    let joined = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &dave_sig,
        },
    )
    .expect("Dave joins");

    let commit = commit_of(&joined.message);
    assert!(commit.proposals.iter().any(|p| matches!(
        p,
        ProposalOrRef::Proposal(p) if p == &update
    )));
    assert_eq!(
        log_state(&joined.group).as_deref(),
        Some(&b"alice;dave;"[..])
    );

    // The message that goes on the wire decodes strictly and Bob applies
    // the update from it, ending in the same context as the joiner.
    let wire = joined.message.to_bytes().expect("encodes");
    let decoded: MlsMessage = registry.decode(&wire).expect("the commit decodes");
    let (received, _) = bob
        .group
        .process(&env, &decoded, &NoPsks)
        .expect("Bob follows the external commit");
    let Received::Commit {
        external,
        proposals,
        ..
    } = &received
    else {
        panic!("an external commit")
    };
    assert!(external);
    assert!(proposals.iter().any(|p| p.sender == Sender::NewMemberCommit
        && p.reference.is_none()
        && p.proposal == update));
    assert_eq!(bob.group.state().context(), joined.group.state().context());
    assert_eq!(log_state(&bob.group).as_deref(), Some(&b"alice;dave;"[..]));
}

/// The by-value proposals of an external join are checked before anything
/// is signed: a malformed AppDataUpdate body, including one with trailing
/// bytes after a valid encoding, is refused as malformed input, and an
/// add-on proposal that may only be committed by reference is refused
/// rather than put in the commit.
#[test]
fn an_external_join_validates_its_by_value_proposals() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(42);
    let (alice, _) = alice_and_bob(
        &env,
        rng,
        Extensions(vec![dictionary(&[LOG], Some(b"alice;"))]),
    );
    let info = drive(
        alice
            .group
            .frame_group_info(&env, emls::group::RatchetTreeExtension::Included)
            .expect("frames a GroupInfo"),
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &alice.sig,
        },
    )
    .expect("signs the GroupInfo");

    let (_, dave_public) = ops().signature_key_pair(rng).expect("key generation");
    let mut join = |proposals: Vec<Proposal>| {
        Group::join_external(
            &env,
            rng,
            &info,
            None,
            ExternalJoinParams::new(credential("dave"), dave_public.clone())
                .with_capabilities(capabilities())
                .with_leaf_extensions(Extensions(vec![
                    leaf_support(&[LOG, STAMP], &[]).expect("encodes"),
                ]))
                .with_resync(None)
                .with_authenticated_data(Vec::new())
                .with_policy(Policy::default())
                .with_pending(Vec::new())
                .with_proposals(proposals)
                .with_psks(Vec::new())
                .with_encryption_key_seed(None)
                .with_first_path_secret(None)
                .with_external_init(None),
            &NoPsks,
        )
    };
    let valid = AppDataUpdate {
        component_id: LOG,
        op: AppDataOperation::Update(b"dave;".to_vec()),
    }
    .to_bytes()
    .expect("encodes");
    let mut trailing = valid;
    trailing.push(0);
    // An unknown operation, a non-minimal length varint and trailing
    // bytes are all refused by the codec, not passed to the component.
    let mut non_minimal = alloc::vec![0x80, 0x00, 1, 0x40, 0x05];
    non_minimal.extend_from_slice(b"dave;");
    for body in [
        vec![0],
        vec![0xff],
        alloc::vec![0x80, 0x00, 3],
        non_minimal,
        trailing,
    ] {
        let result = join(vec![Proposal::Other {
            proposal_type: APP_DATA_UPDATE,
            body,
        }]);
        assert!(matches!(result, Err(Error::Decode(_))), "{result:?}");
    }

    let result = join(vec![update(LOG, AppDataOperation::Update(b"bad".to_vec()))]);
    assert!(
        matches!(result, Err(Error::Check(Check::AddOnRule(_)))),
        "{result:?}"
    );

    let result = join(vec![Proposal::Other {
        proposal_type: emls_extensions::SELF_REMOVE,
        body: Vec::new(),
    }]);
    assert!(
        matches!(result, Err(Error::Check(Check::ProposalByValue))),
        "{result:?}"
    );
}

/// Draft §4.9: with `safe_aad` in the group context, "the entire
/// authenticated_data field is framed as a SafeAAD struct", on every
/// path a message's `authenticated_data` is sent or read. Data that is
/// not a SafeAAD is refused with `Check::AddOnRule`: in Alice's
/// application message from the ending epoch, which Bob reads late, his
/// group unchanged; in her proposal, which a hub validates; in a
/// proposal the hub frames; in Dave's external commit; and in Bob's
/// SelfRemove, which Dave would include by reference.
#[test]
fn safe_aad_is_checked_on_every_path() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let plain = Registry::new();
    let plain_env = Env {
        crypto: &RustCryptoProvider,
        registry: &plain,
        now: 1,
    };
    let rng = &mut TestRng::new(31);
    let (mut alice, mut bob) =
        alice_and_bob(&env, rng, Extensions(vec![dictionary(&[STAMP], None)]));
    let require = update(
        SAFE_AAD,
        AppDataOperation::Update(ComponentsList(vec![]).to_bytes().expect("encodes")),
    );
    let out = alice.commit(&env, rng, vec![require]).expect("commits");
    let _ = bob
        .group
        .process(&env, &out.message, &NoPsks)
        .expect("Bob follows");
    let _ = alice.group.merge(out.staged).expect("merges");
    let safe = SafeAad::default()
        .to_authenticated_data(&alice.group.state().context().extensions)
        .expect("encodes");

    // A late message, read with the epoch it was sent in.
    let late = send_app(&plain_env, rng, &mut alice, NOT_SAFE_AAD).expect("no rule to refuse it");
    let options = CommitOptions::default().with_authenticated_data(safe.clone());
    let step = alice
        .group
        .commit(&env, rng, options, &NoPsks)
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
    .expect("commits with a SafeAAD");
    let _ = bob
        .group
        .process(&env, &out.message, &NoPsks)
        .expect("Bob follows");
    let _ = alice.group.merge(out.staged).expect("merges");
    let before = bob.group.state().clone();
    refused_by_add_on(bob.group.process(&env, &late, &NoPsks), "late message");
    assert_eq!(bob.group.state(), &before);

    // A hub, reading and framing.
    let info = drive(
        alice
            .group
            .frame_group_info(&env, emls::group::RatchetTreeExtension::Included)
            .expect("frames a GroupInfo"),
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &alice.sig,
        },
    )
    .expect("signs the GroupInfo");
    let (hub, _) =
        HubGroup::from_group_info(&env, &info, None, Policy::default()).expect("follows");
    let unsigned = alice
        .group
        .frame_proposal(
            &plain_env,
            Proposal::Remove(LeafIndex(1)),
            WireFormat::PUBLIC_MESSAGE,
            NOT_SAFE_AAD.to_vec(),
        )
        .expect("no rule to refuse it");
    let signature = ops()
        .sign(&alice.sig, &unsigned.request().content)
        .expect("signs");
    let proposal = alice
        .group
        .send(&plain_env, rng, unsigned, signature, 0)
        .expect("sends")
        .message;
    refused_by_add_on(hub.validate(&env, &proposal, None), "hub reading");
    refused_by_add_on(
        hub.frame_proposal(
            &env,
            0,
            Proposal::Remove(LeafIndex(1)),
            NOT_SAFE_AAD.to_vec(),
        ),
        "hub framing",
    );

    // An external joiner, sending and including a pending proposal.
    let context = bob.group.state().context();
    let framed = FramedContent {
        group_id: context.group_id.clone(),
        epoch: context.epoch,
        sender: Sender::Member(LeafIndex(1)),
        authenticated_data: NOT_SAFE_AAD.to_vec(),
        content: Content::Proposal(self_remove()),
    };
    let tbs =
        protect::signature_content(WireFormat::PUBLIC_MESSAGE, &framed, context).expect("encodes");
    let auth = FramedContentAuthData {
        signature: ops().sign(&bob.sig, &tbs).expect("signs"),
        confirmation_tag: None,
    };
    let pending = MlsMessage {
        version: context.version,
        body: MlsMessageBody::PublicMessage(
            protect::protect_public(ops(), framed, auth, context, &[0; 32]).expect("protects"),
        ),
    };
    let (_, public) = ops().signature_key_pair(rng).expect("key generation");
    let dave = |authenticated_data: &[u8], pending: Vec<MlsMessage>| {
        ExternalJoinParams::new(credential("dave"), public.clone())
            .with_capabilities(capabilities())
            .with_leaf_extensions(Extensions(vec![
                leaf_support(&[LOG], &[]).expect("encodes"),
            ]))
            .with_resync(None)
            .with_authenticated_data(authenticated_data.to_vec())
            .with_policy(Policy::default())
            .with_pending(pending)
            .with_psks(Vec::new())
            .with_encryption_key_seed(None)
            .with_first_path_secret(None)
            .with_external_init(None)
            .with_proposals(Vec::new())
    };
    refused_by_add_on(
        Group::join_external(&env, rng, &info, None, dave(NOT_SAFE_AAD, vec![]), &NoPsks),
        "external commit",
    );
    refused_by_add_on(
        Group::join_external(&env, rng, &info, None, dave(&safe, vec![pending]), &NoPsks),
        "pending proposal",
    );
}

/// A leaf carrying GREASE components (§5.2): an app_data_dictionary entry
/// for one, listed in its app_components, and others in its
/// app_components and safe_aad lists. Receivers ignore them, so the
/// leaf's KeyPackage is added and its holder joins.
#[test]
fn grease_components_are_ignored() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(12);
    let mut d = AppDataDictionary::default();
    d.0.insert(
        APP_COMPONENTS,
        ComponentsList(vec![LOG, ComponentId(0x0a0a), ComponentId(0x3a3a)])
            .to_bytes()
            .expect("encodes"),
    );
    d.0.insert(
        SAFE_AAD,
        ComponentsList(vec![ComponentId(0x5a5a)])
            .to_bytes()
            .expect("encodes"),
    );
    d.0.insert(ComponentId(0x0a0a), b"grease".to_vec());
    let leaf = Extensions(vec![d.to_extension().expect("encodes")]);
    let alice = create(&env, rng, Extensions(vec![dictionary(&[LOG], None)])).expect("creates");
    let (alice, bob) = add_bob_with(&env, rng, alice, leaf);
    assert_eq!(bob.group.state().tree().leaves().count(), 2);
    assert_eq!(alice.group.state().context(), bob.group.state().context());
}

/// The GREASE helpers for components (§5.2) put GREASE IDs where the
/// draft names them: a leaf's `app_components` and `safe_aad`, and an
/// entry, listed in `app_components`, in a leaf's or a GroupInfo's
/// `app_data_dictionary`. Leaves carrying them are added and their holders
/// join, as does a member from a Welcome whose GroupInfo carries a GREASE
/// entry.
#[test]
fn the_grease_component_helpers_produce_acceptable_values() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(16);
    let listed = |d: &AppDataDictionary, id: ComponentId| {
        d.0.get(&id)
            .map(|l| {
                emls_codec::decode_exact::<ComponentsList>(l)
                    .expect("decodes")
                    .0
            })
            .unwrap_or_default()
    };
    let mut alice = create(&env, rng, Extensions(vec![dictionary(&[LOG], None)])).expect("creates");
    for safe_aad in [&[][..], &[LOG][..]] {
        let leaf = grease_leaf_support(rng, &[LOG], safe_aad).expect("draws");
        let d = AppDataDictionary::from_extensions(&Extensions(vec![leaf.clone()]))
            .expect("decodes")
            .expect("a dictionary");
        let entries: Vec<ComponentId> = d.0.keys().copied().filter(|c| is_grease(c.0)).collect();
        assert_eq!(entries.len(), 1, "one GREASE entry");
        let components = listed(&d, APP_COMPONENTS);
        assert!(components.contains(&LOG) && components.contains(&entries[0]));
        let aad = listed(&d, SAFE_AAD);
        assert_eq!(aad.iter().any(|c| is_grease(c.0)), !safe_aad.is_empty());
        assert!(safe_aad.iter().all(|c| aad.contains(c)));
        let (kp, _) = key_package_with(&env, rng, "bob", Extensions(vec![leaf]));
        let out = alice
            .commit(&env, rng, vec![Proposal::Add(Box::new(kp.key_package))])
            .expect("the GREASE leaf is added");
        let _ = alice.group.merge(out.staged).expect("merges");
    }

    let mut info = AppDataDictionary::default();
    let id = grease_entry(rng, &mut info).expect("draws");
    assert!(is_grease(id.0) && info.0.contains_key(&id));
    let (kp, _) = key_package(&env, rng, "carol", &[LOG]);
    let step = alice
        .group
        .commit(
            &env,
            rng,
            CommitOptions::default()
                .with_proposals(vec![Proposal::Add(Box::new(kp.key_package.clone()))])
                .with_group_info_extensions(Extensions(vec![
                    info.to_extension().expect("encodes"),
                ])),
            &NoPsks,
        )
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
    .expect("commits");
    let MlsMessageBody::Welcome(welcome) = out.welcome.expect("a Welcome").body else {
        panic!("a Welcome")
    };
    Group::join(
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
    .expect("Carol joins");
}

/// draft-ietf-mls-extensions-11 §6.2.3: a client "SHOULD NOT add an MLS
/// client" to a group requiring media types "unless all the members
/// (after taking into account any membership changes in the valid
/// pending Proposals) advertise support". A commit is made without
/// changing the group, so the committer checks the epoch it would
/// produce, its staged context and tree, and drops a commit that would
/// add a member lacking them by not staging it.
#[test]
fn a_commit_is_checked_for_members_lacking_media_types_before_staging() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(17);
    let group = Extensions(vec![media(&["text/plain"])]);
    let leaf = Extensions(vec![media(&["text/plain"])]);
    let mut alice = create_with(&env, rng, group, leaf).expect("creates");
    for (name, types, lacking) in [
        ("carol", &["image/png"][..], true),
        ("bob", &["text/plain"][..], false),
    ] {
        let epoch = alice.group.state().epoch();
        let (kp, _) = key_package_with(&env, rng, name, Extensions(vec![media(types)]));
        let out = alice
            .commit(&env, rng, vec![Proposal::Add(Box::new(kp.key_package))])
            .expect("commits");
        let reported =
            members_lacking(&out.staged.context().extensions, out.staged.tree()).expect("decodes");
        assert_eq!(reported.len(), usize::from(lacking), "{name}: {reported:?}");
        if lacking {
            assert!(out.staged.tree().leaf(reported[0]).is_some());
            assert!(alice.group.state().tree().leaf(reported[0]).is_none());
            assert_eq!(alice.group.state().epoch(), epoch, "{name} is not added");
        } else {
            let _ = alice.group.merge(out.staged).expect("merges");
            assert_eq!(alice.group.state().epoch(), epoch + 1);
        }
    }
}

/// draft-ietf-mls-extensions-11 §4.8: several AppEphemeral proposals for
/// one component are processed in the order they appear in the commit,
/// with another component's in between. The committer and the receiver
/// each hand the data to the component in that order.
#[test]
fn ephemeral_data_reaches_its_component_in_commit_order() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(13);
    let (mut alice, mut bob) = alice_and_bob(&env, rng, Extensions(vec![dictionary(&[LOG], None)]));
    let take = || RECORDED_DATA.with_borrow_mut(core::mem::take);
    let in_order: Vec<Vec<u8>> = vec![b"3".to_vec(), b"1".to_vec(), b"2".to_vec()];
    take();
    let out = alice
        .commit(
            &env,
            rng,
            vec![
                ephemeral(RECORDED, b"3"),
                ephemeral(LOG, b"ok"),
                ephemeral(RECORDED, b"1"),
                ephemeral(RECORDED, b"2"),
            ],
        )
        .expect("commits");
    assert_eq!(take(), in_order, "at the committer");
    let _ = bob
        .group
        .process(&env, &out.message, &NoPsks)
        .expect("Bob follows");
    assert_eq!(take(), in_order, "at the receiver");
    let _ = alice.group.merge(out.staged).expect("merges");
}

/// draft-ietf-mls-extensions-11 §4.8: "AppEphemeral proposals MUST be
/// processed after any default proposals ..., but before any
/// AppDataUpdate proposals." A commit lists an AppDataUpdate before an
/// AppEphemeral; the committer and the receiver each hand the ephemeral
/// data to its component before the update to its own.
#[test]
fn ephemeral_data_is_processed_before_updates() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(15);
    let (mut alice, mut bob) = alice_and_bob(&env, rng, Extensions(vec![dictionary(&[LOG], None)]));
    let take = || RECORDED_DATA.with_borrow_mut(core::mem::take);
    let in_order: Vec<Vec<u8>> = vec![b"e".to_vec(), LOG_UPDATED.to_vec()];
    take();
    let out = alice
        .commit(
            &env,
            rng,
            vec![
                update(LOG, AppDataOperation::Update(b"u".to_vec())),
                ephemeral(RECORDED, b"e"),
            ],
        )
        .expect("commits");
    assert_eq!(take(), in_order, "at the committer");
    let _ = bob
        .group
        .process(&env, &out.message, &NoPsks)
        .expect("Bob follows");
    assert_eq!(take(), in_order, "at the receiver");
    let _ = alice.group.merge(out.staged).expect("merges");
}

/// draft-ietf-mls-extensions-11 §4.9: a SafeAAD's items are sorted by
/// increasing component ID, one per component. Authenticated data whose
/// items are out of order or repeat a component does not decode, while
/// the same items in order do.
#[test]
fn safe_aad_items_must_be_sorted_and_unique() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(14);
    let alice = create(&env, rng, Extensions::default()).expect("creates");
    let mut d = AppDataDictionary::default();
    d.0.insert(
        APP_COMPONENTS,
        ComponentsList(vec![LOG]).to_bytes().expect("encodes"),
    );
    d.0.insert(
        SAFE_AAD,
        ComponentsList(vec![APP_ACK, LOG])
            .to_bytes()
            .expect("encodes"),
    );
    let context = emls::messages::GroupContext {
        extensions: Extensions(vec![d.to_extension().expect("encodes")]),
        ..alice.group.state().context().clone()
    };
    // A vector of 8 bytes: two items, each a 2-byte component ID and a
    // 1-byte opaque value.
    let item = |id: ComponentId, value: u8| {
        let [hi, lo] = id.0.to_be_bytes();
        [hi, lo, 1, value]
    };
    let aad = |first: [u8; 4], second: [u8; 4]| [&[8][..], &first, &second].concat();

    let sorted = SafeAad::for_group(&context, &aad(item(APP_ACK, b'a'), item(LOG, b'l')))
        .expect("sorted items decode")
        .expect("the group uses Safe AAD");
    assert_eq!(sorted.0.keys().copied().collect::<Vec<_>>(), [APP_ACK, LOG]);
    for (items, case) in [
        (aad(item(LOG, b'l'), item(APP_ACK, b'a')), "out of order"),
        (aad(item(LOG, b'l'), item(LOG, b'm')), "repeated"),
    ] {
        assert!(
            matches!(
                SafeAad::for_group(&context, &items),
                Err(Error::Decode(DecodeError {
                    kind: DecodeErrorKind::InvalidValue {
                        what: "app_data_dictionary order"
                    },
                    ..
                }))
            ),
            "{case}"
        );
    }
}

/// draft-ietf-mls-extensions-11 §5: a client does not join a group that
/// requires a component its leaf does not support. Carol's leaf supports
/// none; a committer without the extension's rules adds her to a group
/// requiring the log component, and Carol refuses the Welcome.
#[test]
fn a_joiner_refuses_a_group_requiring_a_component_it_lacks() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let plain = Registry::new();
    let plain_env = Env {
        crypto: &RustCryptoProvider,
        registry: &plain,
        now: 1,
    };
    let rng = &mut TestRng::new(15);
    let mut alice = create(&env, rng, Extensions(vec![dictionary(&[LOG], None)])).expect("creates");
    let (carol, _) = key_package(&env, rng, "carol", &[]);
    let out = alice
        .commit(
            &plain_env,
            rng,
            vec![Proposal::Add(Box::new(carol.key_package.clone()))],
        )
        .expect("no rule to refuse it");
    let MlsMessageBody::Welcome(welcome) = out.welcome.expect("a Welcome").body else {
        panic!("a Welcome message")
    };
    let err = Group::join(
        &env,
        &welcome,
        JoinInput {
            key_package: &carol.key_package,
            private: &carol.private,
            ratchet_tree: None,
            policy: Policy::default(),
        },
        &NoPsks,
    )
    .map(|_| ())
    .expect_err("Carol lacks the component");
    assert_eq!(
        err,
        Error::Tree(emls::tree::TreeError::Rejected {
            leaf: LeafIndex(1),
            reason: "a leaf lacks a component the group requires".into()
        })
    );
}

/// draft-ietf-mls-extensions-11 §7.5: component IDs are not restricted
/// to particular places. One application component ID serves as a
/// required component, a Safe AAD component, the key of state changed by
/// an AppDataUpdate, the target of an AppEphemeral, a SafeAAD item, and
/// the label of a safe export.
#[test]
fn a_component_id_serves_in_every_place() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(16);
    let leaf = || Extensions(vec![leaf_support(&[LOG], &[LOG]).expect("encodes")]);
    let alice = create_with(
        &env,
        rng,
        Extensions(vec![dictionary(&[LOG], None)]),
        leaf(),
    )
    .expect("a group requiring the component");
    let (mut alice, mut bob) = add_bob_with(&env, rng, alice, leaf());
    let out = alice
        .commit(
            &env,
            rng,
            vec![
                update(
                    SAFE_AAD,
                    AppDataOperation::Update(
                        ComponentsList(vec![LOG]).to_bytes().expect("encodes"),
                    ),
                ),
                update(LOG, AppDataOperation::Update(b"state".to_vec())),
                ephemeral(LOG, b"ok"),
            ],
        )
        .expect("commits");
    let _ = bob
        .group
        .process(&env, &out.message, &NoPsks)
        .expect("Bob follows");
    let _ = alice.group.merge(out.staged).expect("merges");
    assert_eq!(log_state(&bob.group).as_deref(), Some(&b"state"[..]));

    let mut items = SafeAad::default();
    items.0.insert(LOG, b"item".to_vec());
    let aad = items
        .to_authenticated_data(&alice.group.state().context().extensions)
        .expect("encodes");
    let message = send_app(&env, rng, &mut alice, &aad).expect("a SafeAAD item");
    let _ = bob
        .group
        .process(&env, &message, &NoPsks)
        .expect("Bob accepts");
    let (exported, _) = alice.group.safe_export(&env, LOG).expect("exports");
    let (also, _) = bob.group.safe_export(&env, LOG).expect("exports");
    assert_eq!(exported, also);
}

/// The user list of the all-or-nothing example: the log component holds
/// each user's name followed by `;`, so an AppDataUpdate of `b"carol;"`
/// adds Carol.
fn user_entry(name: &[u8]) -> Vec<u8> {
    [name, b";"].concat()
}

/// A commit policy that keeps two proposals together: an Add of a user's
/// client and the AppDataUpdate that puts the user on the list in the log
/// component. A commit carrying one without the other is refused, so the
/// pair is committed all together or not at all (docs/design/core-api.md,
/// "Committing proposals all together or not at all").
#[derive(Debug)]
struct AddsWithTheirUser;

/// Why [`AddsWithTheirUser`] refuses a commit.
const PARTIAL: &str = "an Add and its user-list update go together";

impl emls::registry::CommitPolicy for AddsWithTheirUser {
    fn check_commit(
        &self,
        c: &emls::registry::CommitCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        let mut added: Vec<Vec<u8>> = c
            .proposals
            .iter()
            .filter_map(|p| match &p.proposal {
                Proposal::Add(kp) => match &kp.leaf_node.credential {
                    Credential::Basic { identity } => Some(user_entry(identity)),
                    _ => None,
                },
                _ => None,
            })
            .collect();
        let mut listed: Vec<Vec<u8>> = c
            .proposals
            .iter()
            .filter_map(|p| match &p.proposal {
                Proposal::Other {
                    proposal_type,
                    body,
                } if *proposal_type == APP_DATA_UPDATE => {
                    match decode_exact::<AppDataUpdate>(body) {
                        Ok(AppDataUpdate {
                            component_id: LOG,
                            op: AppDataOperation::Update(entry),
                        }) => Some(entry),
                        _ => None,
                    }
                }
                _ => None,
            })
            .collect();
        added.sort();
        listed.sort();
        if added == listed {
            Ok(())
        } else {
            Err(PARTIAL.into())
        }
    }
}

/// Alice and Bob both hold the all-or-nothing policy. Alice cannot make a
/// commit that adds Carol's client without putting Carol on the user list;
/// made without the policy, Bob refuses it, so it never takes effect.
/// Nor can either half go alone. The commit carrying both proposals
/// passes for both.
#[test]
fn a_commit_policy_keeps_related_proposals_together() {
    let open = registry();
    let mut guarded = registry();
    guarded.set_commit_policy(Arc::new(AddsWithTheirUser));
    let env_with = |registry| Env {
        crypto: &RustCryptoProvider,
        registry,
        now: 1,
    };
    let (open, guarded) = (env_with(&open), env_with(&guarded));
    let rng = &mut TestRng::new(40);
    let (mut alice, mut bob) =
        alice_and_bob(&open, rng, Extensions(vec![dictionary(&[LOG], None)]));
    let (carol, _) = key_package(&open, rng, "carol", &[LOG]);
    let add = Proposal::Add(Box::new(carol.key_package.clone()));
    let list = update(LOG, AppDataOperation::Update(user_entry(b"carol")));
    let refused = Err(Error::Check(Check::CommitPolicy(PARTIAL.into())));

    for partial in [vec![add.clone()], vec![list.clone()]] {
        assert_eq!(
            alice.commit(&guarded, rng, partial.clone()).map(|_| ()),
            refused,
            "the committer's own check stops a partial commit"
        );
        let out = alice
            .commit(&open, rng, partial)
            .expect("commits without the policy");
        assert_eq!(
            bob.group
                .process(&guarded, &out.message, &NoPsks)
                .map(|_| ()),
            refused,
            "a member with the policy refuses it"
        );
    }

    let out = alice
        .commit(&guarded, rng, vec![add, list])
        .expect("the whole set commits");
    let _ = bob
        .group
        .process(&guarded, &out.message, &NoPsks)
        .expect("Bob follows the whole set");
    let _ = alice.group.merge(out.staged).expect("merges");
    assert_eq!(log_state(&bob.group).as_deref(), Some(&b"carol;"[..]));
    assert_eq!(log_state(&bob.group), log_state(&alice.group));
}

/// A media type list cannot be built empty, since receivers refuse one,
/// and a non-empty list keeps its types in order.
#[test]
fn a_media_type_list_is_never_empty() {
    assert_eq!(MediaTypeList::new(Vec::new()), None);
    let types = vec![MediaType::new("text/plain"), MediaType::new("image/png")];
    let list = MediaTypeList::new(types.clone()).expect("two types");
    assert_eq!(list.media_types(), types.as_slice());
}

/// Draft §5 checks a LeafNode in a commit's UpdatePath "against the
/// GroupContext before the Commit" as well as the resulting one. The
/// group requires the log component; a commit that stops requiring it,
/// with a path leaf that drops its support, meets the resulting context
/// but not the one before, and is refused. Done in two commits, first
/// the requirement and then the support, it is accepted, by Bob too.
#[test]
fn a_path_leaf_is_checked_against_the_context_before_the_commit() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(33);
    let (mut alice, mut bob) = alice_and_bob(&env, rng, Extensions(vec![dictionary(&[LOG], None)]));
    let unrequire = update(
        APP_COMPONENTS,
        AppDataOperation::Update(ComponentsList(vec![]).to_bytes().expect("encodes")),
    );
    let commit = |member: &mut Member, rng: &mut TestRng, proposals, drop_support: bool| {
        let options = CommitOptions::default()
            .with_proposals(proposals)
            .with_leaf(drop_support.then(|| {
                emls::group::LeafChange::default().with_extensions(Some(Extensions(vec![
                    leaf_support(&[], &[]).expect("encodes"),
                ])))
            }));
        let step = member.group.commit(&env, rng, options, &NoPsks)?;
        drive(
            step,
            &env,
            rng,
            &KeySigner {
                ops: ops(),
                key: &member.sig,
            },
        )
    };
    assert_eq!(
        commit(&mut alice, rng, vec![unrequire.clone()], true)
            .map(|_| ())
            .expect_err("the leaf lacks a component the old context requires"),
        Error::Check(Check::AddOnRule(
            "a leaf lacks a component the group requires".into()
        ))
    );
    for (proposals, drop_support) in [(vec![unrequire], false), (vec![], true)] {
        let out = commit(&mut alice, rng, proposals, drop_support).expect("commits");
        let _ = bob
            .group
            .process(&env, &out.message, &NoPsks)
            .expect("Bob follows");
        let _ = alice.group.merge(out.staged).expect("merges");
    }
}

/// A cached proposal that only a component's epoch check refuses is left
/// out of a default commit and reported as skipped, like any other
/// invalid cached proposal (RFC 9420 §12.4), rather than failing every
/// commit in the epoch. All-or-error mode refuses the whole Commit
/// instead. Bob proposes two log updates: a short one, and one the
/// update accepts but that leaves the log too long. Alice's default
/// commit carries the short one, and Bob follows it.
#[test]
fn a_cached_proposal_the_epoch_check_refuses_is_skipped() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(34);
    let (mut alice, mut bob) = alice_and_bob(&env, rng, Extensions(vec![dictionary(&[LOG], None)]));
    for data in [b"abc".to_vec(), vec![b'x'; LOG_MAX + 1]] {
        let unsigned = bob
            .group
            .frame_proposal(
                &env,
                update(LOG, AppDataOperation::Update(data)),
                WireFormat::PUBLIC_MESSAGE,
                vec![],
            )
            .expect("frames");
        let signature = ops()
            .sign(&bob.sig, &unsigned.request().content)
            .expect("signs");
        let message = bob
            .group
            .send(&env, rng, unsigned, signature, 0)
            .expect("sends")
            .message;
        let _ = alice
            .group
            .process(&env, &message, &NoPsks)
            .expect("Alice caches it");
    }
    let refused = alice
        .group
        .commit(
            &env,
            rng,
            CommitOptions::default().with_cached_proposal_mode(CachedProposalMode::AllOrError),
            &NoPsks,
        )
        .map(drop);
    assert_eq!(
        refused,
        Err(Error::Check(Check::AddOnRule(LOG_TOO_LONG.into())))
    );

    let out = alice.commit(&env, rng, vec![]).expect("commits");
    assert_eq!(out.skipped.len(), 1);
    let _ = bob
        .group
        .process(&env, &out.message, &NoPsks)
        .expect("Bob follows");
    let _ = alice.group.merge(out.staged).expect("merges");
    assert_eq!(log_state(&alice.group).as_deref(), Some(&b"abc"[..]));
    assert_eq!(log_state(&bob.group), log_state(&alice.group));
}

/// A malformed add-on proposal that reached the cache is not silently
/// dropped by an all-or-error commit: the codec error fails the whole
/// Commit. The default commit still falls back to the empty list and
/// reports the malformed proposal as skipped.
#[test]
fn a_malformed_cached_proposal_fails_an_all_or_error_commit() {
    let mut registry = registry();
    // Let the malformed body into the cache; the AppDataUpdate handler
    // still decodes it strictly when it applies.
    registry.register_proposal(APP_DATA_UPDATE, one_byte_body);
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(36);
    let (mut alice, _bob) = alice_and_bob(&env, rng, Extensions(vec![dictionary(&[LOG], None)]));
    let reference = ProposalRef(vec![0x42; 32]);
    let mut body = Writer::new();
    Sender::Member(LeafIndex(1))
        .encode(&mut body)
        .expect("encodes the sender");
    Proposal::Other {
        proposal_type: APP_DATA_UPDATE,
        body: vec![0xff],
    }
    .encode(&mut body)
    .expect("encodes the malformed proposal");
    body.u32(1);
    let cached: CachedProposal = env
        .registry
        .decode(&body.into_bytes())
        .expect("the permissive parser admits it");
    alice.group = with_cached(&env, &alice.group, reference.clone(), cached);

    let refused = alice
        .group
        .commit(
            &env,
            rng,
            CommitOptions::default().with_cached_proposal_mode(CachedProposalMode::AllOrError),
            &NoPsks,
        )
        .map(drop);
    assert!(matches!(refused, Err(Error::Decode(_))), "{refused:?}");

    let out = alice.commit(&env, rng, Vec::new()).expect("the fallback");
    assert_eq!(out.skipped, [reference]);
}

/// A component that implements neither `update` nor `update_in` refuses
/// every update through the defaults.
#[test]
fn default_update_refuses() {
    let updates: &[(Sender, &[u8])] = &[(Sender::Member(emls::tree::LeafIndex(0)), b"x")];
    assert!(Recorder.update(None, updates).is_err());
}
