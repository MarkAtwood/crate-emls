//! One set of rules for every component the registry does not name:
//! `Registration::other`. The rules decide by component ID, so an
//! application whose component logic is one function serves every
//! component with one registered object, and both the committer and the
//! receiver run it — the committer's result is in the GroupContext the
//! receiver recomputes.

extern crate alloc;

use alloc::sync::Arc;
use emls::error::{Check, Refusal};
use emls::group::{CommitOptions, CreateParams, Group, JoinInput, NoPsks};
use emls::key_package::{KeyPackageParams, NewKeyPackage, create_key_package};
use emls::messages::{
    Capabilities, CipherSuite, Credential, Extensions, Lifetime, MlsMessageBody, Proposal, Sender,
};
use emls::registry::{EpochCheck, Registry};
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls::{Env, Error};
use emls_codec::Encode;
use emls_crypto::{CryptoProvider, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_extensions::{
    APP_COMPONENTS, APP_DATA_DICTIONARY, APP_DATA_UPDATE, APP_EPHEMERAL, AppDataDictionary,
    AppDataOperation, AppDataUpdate, AppEphemeral, Before, Component, ComponentId, ComponentRules,
    ComponentsList, Registration, leaf_support,
};
use emls_test_vectors::TestRng;

/// The suite used.
const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// The longest lifetime the default policy admits.
const MAX_LIFETIME: Lifetime = Lifetime {
    not_before: 0,
    not_after: emls::state::DEFAULT_MAX_LEAF_LIFETIME,
};

/// A component the registry names, with rules of its own.
const NAMED: ComponentId = ComponentId(0x8000);

/// A component the registry does not name.
const OPEN: ComponentId = ComponentId(0x9001);

/// A second component the registry does not name.
const OTHER: ComponentId = ComponentId(0x9002);

/// The component [`Rules`] refuses to let anyone remove.
const PINNED: ComponentId = ComponentId(0x9003);

/// What [`Named`] writes, whatever the update says.
const NAMED_STATE: &[u8] = b"named";

/// The rules for every component the registry does not name: the state
/// is the component ID, the epoch the commit ends, and every update in
/// order, appended to what was there. An update of `b"no"` is refused,
/// `PINNED` may not be removed, only `b"ok"` is accepted as ephemeral
/// data, and a state over [`MAX_STATE`] bytes fails the epoch check.
#[derive(Debug)]
struct Rules;

/// The longest state [`Rules`] accepts in a settled epoch.
const MAX_STATE: usize = 32;

impl ComponentRules for Rules {
    fn update(
        &self,
        id: ComponentId,
        current: Option<&[u8]>,
        updates: &[(Sender, &[u8])],
        before: &Before<'_>,
    ) -> Result<Vec<u8>, Refusal> {
        if updates.iter().any(|(_, u)| *u == b"no") {
            return Err("an update the rules refuse".into());
        }
        let mut out = current.unwrap_or_default().to_vec();
        out.extend_from_slice(&id.0.to_be_bytes());
        out.push(u8::try_from(before.context.epoch).unwrap_or(0xff));
        for (_, u) in updates {
            out.extend_from_slice(u);
        }
        Ok(out)
    }

    fn remove(&self, id: ComponentId, _sender: Sender) -> Result<(), Refusal> {
        if id == PINNED {
            return Err("the rules pin this component".into());
        }
        Ok(())
    }

    fn ephemeral(&self, _id: ComponentId, _sender: Sender, data: &[u8]) -> Result<(), Refusal> {
        if data == b"ok" {
            Ok(())
        } else {
            Err("ephemeral data the rules refuse".into())
        }
    }

    fn validate_epoch(
        &self,
        _id: ComponentId,
        state: &[u8],
        _epoch: &EpochCheck<'_>,
    ) -> Result<(), Refusal> {
        if state.len() > MAX_STATE {
            return Err("a state the rules call too long".into());
        }
        Ok(())
    }
}

/// The rules of the one component the registry names: its state is
/// always [`NAMED_STATE`], so a test can tell them from [`Rules`].
#[derive(Debug)]
struct Named;

impl Component for Named {
    fn update(
        &self,
        _current: Option<&[u8]>,
        _updates: &[(Sender, &[u8])],
    ) -> Result<Vec<u8>, Refusal> {
        Ok(NAMED_STATE.to_vec())
    }
}

/// A registry with the extension, the named component, and `other`
/// rules if given.
fn registry(other: Option<Arc<dyn ComponentRules>>) -> Registry {
    let mut registry = Registry::new();
    emls_extensions::register_with(
        &mut registry,
        Registration::default()
            .with_components(vec![(NAMED, Arc::new(Named) as Arc<dyn Component>)])
            .with_other(other),
    );
    registry
}

/// The suite's operations.
fn ops() -> &'static dyn SuiteOps {
    RustCryptoProvider
        .suite(SUITE)
        .expect("suite 1 is implemented")
}

/// Capabilities for the extension's types.
fn capabilities() -> Capabilities {
    Capabilities {
        extensions: vec![APP_DATA_DICTIONARY],
        proposals: vec![APP_DATA_UPDATE, APP_EPHEMERAL],
        ..Capabilities::default()
    }
}

/// The signer for `sig`.
fn signer(sig: &SignaturePrivateKey) -> KeySigner<'_> {
    KeySigner {
        ops: ops(),
        key: sig,
    }
}

/// Every component the tests use, which each leaf lists and the group
/// requires.
const ALL: [ComponentId; 4] = [NAMED, OPEN, OTHER, PINNED];

/// A member.
#[derive(Debug)]
struct Member {
    /// The group.
    group: Group,
    /// Its signature key.
    sig: SignaturePrivateKey,
}

/// The group context's dictionary: it requires every component of
/// [`ALL`], which every leaf lists.
fn context_extensions() -> Extensions {
    let mut d = AppDataDictionary::default();
    d.0.insert(
        APP_COMPONENTS,
        ComponentsList(ALL.to_vec()).to_bytes().expect("encodes"),
    );
    Extensions(vec![d.to_extension().expect("encodes")])
}

/// Alice's group, with Bob added; both leaves list every component.
fn alice_and_bob(env: &Env<'_>, rng: &mut TestRng) -> (Member, Group) {
    let leaf = || Extensions(vec![leaf_support(&ALL, &[]).expect("encodes")]);
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = Group::create(
        env,
        rng,
        CreateParams::new(
            b"rules".to_vec(),
            SUITE,
            Credential::Basic {
                identity: b"alice".to_vec(),
            },
            public,
            MAX_LIFETIME,
        )
        .with_capabilities(capabilities())
        .with_leaf_extensions(leaf())
        .with_extensions(context_extensions()),
    )
    .expect("starts");
    let group = drive(step, env, rng, &signer(&sig)).expect("creates").group;
    let mut alice = Member { group, sig };
    let (bob, _) = key_package(env, rng, leaf());
    let out = commit(
        env,
        rng,
        &mut alice,
        vec![Proposal::Add(Box::new(bob.key_package.clone()))],
    )
    .expect("adds Bob");
    let MlsMessageBody::Welcome(welcome) = out.welcome.expect("a Welcome").body else {
        panic!("a Welcome")
    };
    let joined = Group::join(
        env,
        &welcome,
        JoinInput {
            key_package: &bob.key_package,
            private: &bob.private,
            ratchet_tree: None,
            policy: Policy::default(),
        },
        &NoPsks,
    )
    .expect("Bob joins")
    .group;
    (alice, joined)
}

/// A KeyPackage whose leaf has `leaf_extensions`.
fn key_package(
    env: &Env<'_>,
    rng: &mut TestRng,
    leaf_extensions: Extensions,
) -> (NewKeyPackage, SignaturePrivateKey) {
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = create_key_package(
        env,
        rng,
        KeyPackageParams::new(
            SUITE,
            Credential::Basic {
                identity: b"bob".to_vec(),
            },
            public,
            MAX_LIFETIME,
        )
        .with_capabilities(capabilities())
        .with_leaf_extensions(leaf_extensions)
        .with_extensions(Extensions::default()),
    )
    .expect("starts");
    let kp = drive(step, env, rng, &signer(&sig)).expect("creates");
    (kp, sig)
}

/// Commits `proposals` from `member` and merges.
fn commit(
    env: &Env<'_>,
    rng: &mut TestRng,
    member: &mut Member,
    proposals: Vec<Proposal>,
) -> emls::Result<emls::group::CommitOutput> {
    let step = member.group.commit(
        env,
        rng,
        CommitOptions::default()
            .with_proposals(proposals)
            .with_force_path(false),
        &NoPsks,
    )?;
    let out = drive(step, env, rng, &signer(&member.sig))?;
    let _ = member.group.merge(out.staged.clone())?;
    Ok(out)
}

/// An AppDataUpdate proposal for `id`.
fn update(id: ComponentId, op: AppDataOperation) -> Proposal {
    Proposal::Other {
        proposal_type: APP_DATA_UPDATE,
        body: AppDataUpdate {
            component_id: id,
            op,
        }
        .to_bytes()
        .expect("encodes"),
    }
}

/// An AppEphemeral proposal for `id`.
fn ephemeral(id: ComponentId, data: &[u8]) -> Proposal {
    Proposal::Other {
        proposal_type: APP_EPHEMERAL,
        body: AppEphemeral {
            component_id: id,
            data: data.to_vec(),
        }
        .to_bytes()
        .expect("encodes"),
    }
}

/// The state of `id` in `group`'s context.
fn state(group: &Group, id: ComponentId) -> Option<Vec<u8>> {
    AppDataDictionary::from_extensions(&group.state().context().extensions)
        .expect("decodes")
        .and_then(|d| d.0.get(&id).cloned())
}

/// The test environment for `registry`.
fn env<'a>(registry: &'a Registry) -> Env<'a> {
    Env {
        crypto: &RustCryptoProvider,
        registry,
        now: 0,
    }
}

/// Whether an add-on rule refused the operation.
#[track_caller]
fn refused<T: core::fmt::Debug>(result: emls::Result<T>) -> bool {
    matches!(
        result.expect_err("refused"),
        Error::Check(Check::AddOnRule(_))
    )
}

/// One set of rules serves every component the registry does not name,
/// deciding by component ID, while a named component keeps its own
/// rules. The receiver runs the same rules on the same commit and
/// reaches the same epoch, which is what makes this a registered rule
/// and not a per-call decision.
#[test]
fn one_rule_serves_the_components_the_registry_does_not_name() {
    let registry = registry(Some(Arc::new(Rules)));
    let env = env(&registry);
    let rng = &mut TestRng::new(81);
    let (mut alice, mut bob) = alice_and_bob(&env, rng);
    let epoch = alice.group.state().epoch();

    let out = commit(
        &env,
        rng,
        &mut alice,
        vec![
            update(OPEN, AppDataOperation::Update(b"a".to_vec())),
            update(OPEN, AppDataOperation::Update(b"b".to_vec())),
            update(OTHER, AppDataOperation::Update(b"c".to_vec())),
            update(NAMED, AppDataOperation::Update(b"ignored".to_vec())),
        ],
    )
    .expect("the rules accept the updates");

    // The ID and the epoch the commit ends reach the rules, and the
    // updates arrive folded in commit order.
    let mut expected = OPEN.0.to_be_bytes().to_vec();
    expected.push(u8::try_from(epoch).expect("a small epoch"));
    expected.extend_from_slice(b"ab");
    assert_eq!(state(&alice.group, OPEN).as_deref(), Some(&expected[..]));
    assert_eq!(
        state(&alice.group, OTHER).as_deref().map(|s| &s[..2]),
        Some(&OTHER.0.to_be_bytes()[..])
    );
    assert_eq!(state(&alice.group, NAMED).as_deref(), Some(NAMED_STATE));

    let _ = bob
        .process(&env, &out.message, &NoPsks)
        .expect("Bob runs the same rules");
    assert_eq!(
        bob.epoch_authenticator(),
        alice.group.epoch_authenticator(),
        "committer and receiver computed the same state"
    );
    assert_eq!(state(&bob, OPEN), state(&alice.group, OPEN));
}

/// Without rules for the rest, an AppDataUpdate or an AppEphemeral for
/// a component the registry does not name is refused, as before.
#[test]
fn without_rules_an_unnamed_component_is_refused() {
    let registry = registry(None);
    let env = env(&registry);
    let rng = &mut TestRng::new(82);
    let (mut alice, _bob) = alice_and_bob(&env, rng);
    assert!(refused(commit(
        &env,
        rng,
        &mut alice,
        vec![update(OPEN, AppDataOperation::Update(b"a".to_vec()))]
    )));
    assert!(refused(commit(
        &env,
        rng,
        &mut alice,
        vec![ephemeral(OPEN, b"ok")]
    )));
    assert!(state(&alice.group, OPEN).is_none());
}

/// The rules refuse an update, a remove, ephemeral data and an epoch
/// state, and each refusal rejects the commit.
#[test]
fn the_rules_refuse_on_every_path() {
    let registry = registry(Some(Arc::new(Rules)));
    let env = env(&registry);
    let rng = &mut TestRng::new(83);
    let (mut alice, _bob) = alice_and_bob(&env, rng);

    assert!(refused(commit(
        &env,
        rng,
        &mut alice,
        vec![update(OPEN, AppDataOperation::Update(b"no".to_vec()))]
    )));
    assert!(refused(commit(
        &env,
        rng,
        &mut alice,
        vec![ephemeral(OPEN, b"not ok")]
    )));
    commit(&env, rng, &mut alice, vec![ephemeral(OPEN, b"ok")])
        .expect("the rules accept this ephemeral data");

    // A remove reaches the rules, which pin one component.
    commit(
        &env,
        rng,
        &mut alice,
        vec![update(PINNED, AppDataOperation::Update(b"x".to_vec()))],
    )
    .expect("sets the pinned component");
    assert!(refused(commit(
        &env,
        rng,
        &mut alice,
        vec![update(PINNED, AppDataOperation::Remove)]
    )));
    commit(
        &env,
        rng,
        &mut alice,
        vec![
            update(OPEN, AppDataOperation::Update(b"x".to_vec())),
            update(OPEN, AppDataOperation::Remove),
        ],
    )
    .expect_err("an update and a remove for one component is refused by the draft's own rule");

    // The epoch check runs on the state the rules serve: each commit
    // appends, so enough of them pass MAX_STATE.
    let long = b"0123456789abcdef".to_vec();
    let mut refused_by_epoch = false;
    for _ in 0..4 {
        if commit(
            &env,
            rng,
            &mut alice,
            vec![update(OTHER, AppDataOperation::Update(long.clone()))],
        )
        .is_err()
        {
            refused_by_epoch = true;
            break;
        }
    }
    assert!(
        refused_by_epoch,
        "the rules' epoch check refuses a state over {MAX_STATE} bytes"
    );
}

/// A component the registry names keeps its own rules even when rules
/// for the rest are registered: the two do not overlap.
#[test]
fn a_named_component_keeps_its_own_rules() {
    let registry = registry(Some(Arc::new(Rules)));
    let env = env(&registry);
    let rng = &mut TestRng::new(84);
    let (mut alice, _bob) = alice_and_bob(&env, rng);
    commit(
        &env,
        rng,
        &mut alice,
        vec![
            update(NAMED, AppDataOperation::Update(b"no".to_vec())),
            update(OPEN, AppDataOperation::Update(b"a".to_vec())),
        ],
    )
    .expect("b\"no\" is refused by the rules for the rest, not by the named component");
    assert_eq!(state(&alice.group, NAMED).as_deref(), Some(NAMED_STATE));
}
