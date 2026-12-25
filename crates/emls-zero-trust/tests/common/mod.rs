//! A group of members that support the zero-trust components, and
//! helpers to commit their updates and read the outcomes.

#![allow(dead_code)]

use alloc::sync::Arc;
use emls::group::{CommitOptions, CreateParams, Group, JoinInput, NoPsks, Received};
use emls::key_package::{KeyPackageParams, create_key_package};
use emls::messages::{
    Capabilities, CipherSuite, Credential, Extensions, GroupContext, Lifetime, MlsMessage,
    MlsMessageBody, Proposal,
};
use emls::registry::{CommittedProposal, Registry};
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls::tree::PublicTree;
use emls::{Env, Error};
use emls_codec::Encode;
use emls_crypto::{CryptoProvider, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_extensions::{
    APP_COMPONENTS, APP_DATA_DICTIONARY, APP_DATA_UPDATE, AppDataDictionary, ComponentId,
    ComponentsList, leaf_support,
};
use emls_test_vectors::TestRng;
use emls_zero_trust::commit_reveal::{RunList, RunState};
use emls_zero_trust::pk_run::{
    Outcome, PkOperation, PkReveal, PkRunList, PkRunState, PkSigned, PkUpdate, Profile, seal,
    signed_content,
};

/// The suite used.
pub(crate) const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// The group's ID.
pub(crate) const GROUP_ID: &[u8] = b"zero-trust";

/// The components every member supports and the group requires.
pub(crate) const COMPONENTS: &[ComponentId] = &[
    emls_zero_trust::commit_reveal::COMMIT_REVEAL,
    emls_zero_trust::pk_run::PUBLIC_KEY_RUN,
    emls_zero_trust::standing::STANDING_VALUE,
];

/// The longest lifetime the default policy admits, from the Unix epoch on.
const MAX_LIFETIME: Lifetime = Lifetime {
    not_before: 0,
    not_after: emls::state::DEFAULT_MAX_LEAF_LIFETIME,
};

/// The suite's operations.
pub(crate) fn ops() -> &'static dyn SuiteOps {
    RustCryptoProvider
        .suite(SUITE)
        .expect("suite 1 is implemented")
}

/// The profiles of the companion drafts.
pub(crate) fn profiles() -> Vec<Arc<dyn Profile>> {
    vec![
        Arc::new(emls_zero_trust::sum::SecureSum),
        Arc::new(emls_zero_trust::ballot::BoardroomBallot),
        Arc::new(emls_zero_trust::deal::ShuffleAndDeal),
        Arc::new(emls_zero_trust::ballot::AnonymousVeto),
    ]
}

/// A registry with emls-extensions and the zero-trust components, with
/// the companion drafts' profiles.
pub(crate) fn registry() -> Registry {
    registry_with(profiles())
}

/// A registry with emls-extensions and the zero-trust components, with
/// `profiles`.
pub(crate) fn registry_with(profiles: Vec<Arc<dyn Profile>>) -> Registry {
    let mut registry = Registry::new();
    emls_extensions::register(
        &mut registry,
        [
            emls_zero_trust::commit_reveal::component(),
            emls_zero_trust::pk_run::component(profiles),
            emls_zero_trust::standing::component(),
        ],
    );
    registry
}

/// An environment at time `now`.
pub(crate) fn env(registry: &Registry, now: u64) -> Env<'_> {
    Env {
        crypto: &RustCryptoProvider,
        registry,
        now,
    }
}

/// Leaf capabilities that admit the dictionary and AppDataUpdates.
fn capabilities() -> Capabilities {
    Capabilities {
        extensions: vec![APP_DATA_DICTIONARY],
        proposals: vec![APP_DATA_UPDATE],
        ..Capabilities::default()
    }
}

/// Leaf extensions that support the components.
fn leaf_extensions() -> Extensions {
    Extensions(vec![leaf_support(COMPONENTS, &[]).expect("encodes")])
}

/// A basic credential for `name`.
fn credential(name: &str) -> Credential {
    Credential::Basic {
        identity: name.as_bytes().to_vec(),
    }
}

/// Group context extensions requiring the components, with `state` as
/// the state of the components that have some.
pub(crate) fn context_extensions(state: &[(ComponentId, Vec<u8>)]) -> Extensions {
    let mut d = AppDataDictionary::default();
    d.0.insert(
        APP_COMPONENTS,
        ComponentsList(COMPONENTS.to_vec())
            .to_bytes()
            .expect("encodes"),
    );
    for (id, s) in state {
        d.0.insert(*id, s.clone());
    }
    Extensions(vec![d.to_extension().expect("encodes")])
}

/// A member.
#[derive(Debug)]
pub(crate) struct Member {
    /// The group.
    pub(crate) group: Group,
    /// Its signature key.
    pub(crate) sig: SignaturePrivateKey,
}

impl Member {
    /// Signs `content` with the member's leaf signature key.
    pub(crate) fn sign(&self, content: &[u8]) -> Vec<u8> {
        ops().sign(&self.sig, content).expect("signs")
    }

    /// Public key run `run_id` as the member holds it, made to look as in
    /// round `round`: rounds after it dropped and missing ones copied,
    /// which is all a signature or commitment for that round reads.
    fn pk_run_at(&self, run_id: &[u8], round: u32) -> PkRunState {
        let mut run = pk_run(self, run_id).expect("the run is open");
        let current = run.current().clone();
        run.rounds.resize(round as usize + 1, current);
        run
    }

    /// The content the member signs for `operation` with `data` in round
    /// `round` of public key run `run_id`.
    pub(crate) fn content(
        &self,
        run_id: &[u8],
        round: u32,
        operation: PkOperation,
        data: &[u8],
    ) -> Vec<u8> {
        let run = self.pk_run_at(run_id, round);
        signed_content(GROUP_ID, &run, self.leaf(), operation, data).expect("encodes")
    }

    /// The member's signed `data` for `operation` in round `round` of
    /// public key run `run_id`.
    pub(crate) fn signed(
        &self,
        run_id: &[u8],
        round: u32,
        operation: PkOperation,
        data: &[u8],
    ) -> PkSigned {
        PkSigned {
            leaf_index: self.leaf(),
            data: data.to_vec(),
            signature: self.sign(&self.content(run_id, round, operation, data)),
        }
    }

    /// The member's commitment to `body` with `nonce` in round `round` of
    /// public key run `run_id`.
    pub(crate) fn seal(&self, run_id: &[u8], round: u32, nonce: &[u8], body: &[u8]) -> Vec<u8> {
        let run = self.pk_run_at(run_id, round);
        seal(ops(), GROUP_ID, &run, self.leaf(), nonce, body).expect("encodes")
    }

    /// The standing values as the member holds them.
    pub(crate) fn values(&self) -> emls_zero_trust::standing::StandingValueList {
        emls_zero_trust::standing::StandingValueList::from_extensions(
            &self.group.state().context().extensions,
        )
        .expect("decodes")
    }

    /// One standing value as the member holds it.
    pub(crate) fn value(
        &self,
        owner: u32,
        label: &[u8],
    ) -> Option<emls_zero_trust::standing::StandingValue> {
        self.values().value(owner, label).cloned()
    }

    /// A signed update of the value `(owner, label)`, from this member,
    /// replacing `prior` with `next`.
    ///
    /// The caller gives both commitments because the signature covers
    /// them: a create leaves `start()`, a reveal and a settle leave what
    /// they found, and the two increments say what they leave.
    pub(crate) fn st_update(
        &self,
        owner: u32,
        label: &[u8],
        body: emls_zero_trust::standing::StandingBody,
        prior: &[u8; 32],
        next: &[u8; 32],
    ) -> Proposal {
        let mut update = emls_zero_trust::standing::StandingUpdate {
            sender: self.leaf(),
            owner,
            label: label.to_vec(),
            body,
            signature: Vec::new(),
        };
        let content =
            emls_zero_trust::standing::update_content(GROUP_ID, self.epoch(), &update, prior, next)
                .expect("encodes");
        update.signature = self.sign(&content);
        update.proposal().expect("encodes")
    }

    /// Commit-reveal run `run_id` as the member holds it.
    pub(crate) fn cr_run(&self, run_id: &[u8]) -> RunState {
        RunList::from_extensions(&self.group.state().context().extensions)
            .expect("decodes")
            .run(run_id)
            .cloned()
            .expect("the run is open")
    }

    /// The member's leaf index.
    pub(crate) fn leaf(&self) -> u32 {
        self.group.own_leaf().0
    }

    /// The epoch the member is in, which is the epoch a proposal it sends
    /// now is sent in.
    pub(crate) fn epoch(&self) -> u64 {
        self.group.state().context().epoch
    }

    /// A signed open of commit-reveal run `run_id`, from this member.
    ///
    /// Sets `sender` and `signature`, so a caller leaves both at whatever
    /// a struct literal needs to compile. Call it in the epoch the commit
    /// carrying the open is sent in, since that epoch is signed.
    pub(crate) fn cr_open(
        &self,
        run_id: &[u8],
        mut open: emls_zero_trust::commit_reveal::RunOpen,
    ) -> emls_zero_trust::commit_reveal::RunOpen {
        open.sender = self.leaf();
        let content =
            emls_zero_trust::commit_reveal::open_content(GROUP_ID, run_id, self.epoch(), &open)
                .expect("encodes");
        open.signature = self.sign(&content);
        open
    }

    /// A signed abort of commit-reveal run `run_id`, from this member,
    /// signed for the epoch the member is in.
    pub(crate) fn cr_abort(
        &self,
        run_id: &[u8],
        time_proof: &[u8],
    ) -> emls_zero_trust::run::RunAbort {
        let mut abort = emls_zero_trust::run::RunAbort {
            sender: self.leaf(),
            time_proof: time_proof.to_vec(),
            signature: Vec::new(),
        };
        let content =
            emls_zero_trust::commit_reveal::abort_content(GROUP_ID, run_id, self.epoch(), &abort)
                .expect("encodes");
        abort.signature = self.sign(&content);
        abort
    }

    /// A signed open of public key run `run_id`, from this member.
    ///
    /// Sets `sender` and `signature`, as [`Member::cr_open`] does.
    pub(crate) fn pk_open(
        &self,
        run_id: &[u8],
        mut open: emls_zero_trust::pk_run::PkOpen,
    ) -> emls_zero_trust::pk_run::PkOpen {
        open.sender = self.leaf();
        let content = emls_zero_trust::pk_run::open_content(GROUP_ID, run_id, self.epoch(), &open)
            .expect("encodes");
        open.signature = self.sign(&content);
        open
    }

    /// A signed abort of public key run `run_id`, from this member,
    /// signed for the epoch the member is in.
    pub(crate) fn pk_abort(
        &self,
        run_id: &[u8],
        time_proof: &[u8],
    ) -> emls_zero_trust::run::RunAbort {
        let mut abort = emls_zero_trust::run::RunAbort {
            sender: self.leaf(),
            time_proof: time_proof.to_vec(),
            signature: Vec::new(),
        };
        let content =
            emls_zero_trust::pk_run::abort_content(GROUP_ID, run_id, self.epoch(), &abort)
                .expect("encodes");
        abort.signature = self.sign(&content);
        abort
    }
}

/// The group before a commit, kept to compute the commit's outcomes.
pub(crate) struct Snapshot {
    /// The context.
    pub(crate) context: GroupContext,
    /// The ratchet tree.
    pub(crate) tree: PublicTree,
}

impl Snapshot {
    /// The group `m` is in now.
    pub(crate) fn of(m: &Member) -> Self {
        Self {
            context: m.group.state().context().clone(),
            tree: m.group.state().tree().clone(),
        }
    }

    /// The [`emls_extensions::Before`] it describes.
    pub(crate) fn before(&self) -> emls_extensions::Before<'_> {
        emls_extensions::Before::new(&self.context, &self.tree)
    }
}

/// Signs and commits `proposals` by value as `by`.
pub(crate) fn commit(
    env: &Env<'_>,
    rng: &mut TestRng,
    by: &mut Member,
    proposals: Vec<Proposal>,
) -> Result<emls::group::CommitOutput, Error> {
    let options = CommitOptions {
        proposals,
        ..CommitOptions::default()
    };
    let step = by.group.commit(env, rng, options, &NoPsks)?;
    drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &by.sig,
        },
    )
}

/// Commits `proposals` by value as member `by` and delivers the commit to
/// every other member; returns the commit's proposals as the members
/// report them.
pub(crate) fn commit_all(
    env: &Env<'_>,
    rng: &mut TestRng,
    members: &mut [Member],
    by: usize,
    proposals: Vec<Proposal>,
) -> Result<Vec<CommittedProposal>, Error> {
    let out = commit(env, rng, &mut members[by], proposals)?;
    let mut reported = None;
    for (i, m) in members.iter_mut().enumerate() {
        let received = if i == by {
            m.group.merge(out.staged.clone())?.0
        } else {
            m.group.process(env, &out.message, &NoPsks)?.0
        };
        let Received::Commit { proposals, .. } = received else {
            panic!("a commit")
        };
        assert!(reported.as_ref().is_none_or(|r| *r == proposals));
        reported = Some(proposals);
    }
    for m in &members[1..] {
        assert_eq!(
            m.group.epoch_authenticator(),
            members[0].group.epoch_authenticator()
        );
    }
    Ok(reported.expect("a member"))
}

/// Creates a group with context `extensions` whose only member is
/// "member 0".
pub(crate) fn create(
    env: &Env<'_>,
    rng: &mut TestRng,
    extensions: Extensions,
) -> Result<Member, Error> {
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = Group::create(
        env,
        rng,
        CreateParams {
            group_id: GROUP_ID.to_vec(),
            cipher_suite: SUITE,
            credential: credential("member 0"),
            signature_key: public,
            capabilities: capabilities(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: leaf_extensions(),
            extensions,
            policy: Policy::default(),
        },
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

/// Creates a group of `n` members with context `extensions`: the first
/// creates it and adds the others in one commit.
pub(crate) fn group(
    env: &Env<'_>,
    rng: &mut TestRng,
    n: usize,
    extensions: Extensions,
) -> Vec<Member> {
    let mut first = create(env, rng, extensions).expect("creates");
    let (adds, joiners): (Vec<_>, Vec<_>) = (1..n).map(|i| key_package(env, rng, i)).unzip();
    let out = commit(env, rng, &mut first, adds).expect("adds");
    let _ = first.group.merge(out.staged).expect("merges");
    let welcome = out.welcome.expect("a Welcome");
    let mut members = vec![first];
    for (kp, sig) in joiners {
        members.push(join(env, &welcome, kp, sig).expect("joins"));
    }
    members
}

/// A new member's Add proposal, with its key package and signature key.
pub(crate) fn key_package(
    env: &Env<'_>,
    rng: &mut TestRng,
    i: usize,
) -> (
    Proposal,
    (emls::key_package::NewKeyPackage, SignaturePrivateKey),
) {
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = create_key_package(
        env,
        rng,
        KeyPackageParams {
            cipher_suite: SUITE,
            credential: credential(&format!("member {i}")),
            signature_key: public,
            capabilities: capabilities(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: leaf_extensions(),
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
    (Proposal::Add(Box::new(kp.key_package.clone())), (kp, sig))
}

/// Joins by `welcome` with key package `kp`.
pub(crate) fn join(
    env: &Env<'_>,
    welcome: &MlsMessage,
    kp: emls::key_package::NewKeyPackage,
    sig: SignaturePrivateKey,
) -> Result<Member, Error> {
    let MlsMessageBody::Welcome(welcome) = &welcome.body else {
        panic!("a Welcome message")
    };
    let group = Group::join(
        env,
        welcome,
        JoinInput {
            key_package: &kp.key_package,
            private: &kp.private,
            ratchet_tree: None,
            policy: Policy::default(),
        },
        &NoPsks,
    )?
    .group;
    Ok(Member { group, sig })
}

/// The reason an add-on refused `result`'s operation.
#[track_caller]
pub(crate) fn refusal<T: core::fmt::Debug>(result: Result<T, Error>) -> String {
    let Err(e) = result else {
        panic!("not refused")
    };
    match e {
        Error::Check(emls::error::Check::AddOnRule(r)) => r.to_string(),
        e => panic!("not an add-on refusal: {e:?}"),
    }
}

/// Public key run `run_id` as member `m` holds it.
pub(crate) fn pk_run(m: &Member, run_id: &[u8]) -> Option<PkRunState> {
    PkRunList::from_extensions(&m.group.state().context().extensions)
        .expect("decodes")
        .run(run_id)
        .cloned()
}

/// A contribute update for public key run `run_id` with each member's
/// body, signed for round `round`.
pub(crate) fn contribute<'m, B: AsRef<[u8]>>(
    run_id: &[u8],
    round: u32,
    bodies: impl IntoIterator<Item = (&'m Member, B)>,
) -> Proposal {
    PkUpdate::Contribute {
        run_id: run_id.to_vec(),
        bodies: bodies
            .into_iter()
            .map(|(m, b)| m.signed(run_id, round, PkOperation::Contribute, b.as_ref()))
            .collect(),
    }
    .proposal()
    .expect("encodes")
}

/// Opens public key run `run_id` of `profile` with `parameters` over every
/// member, committed by member 0.
pub(crate) fn open_pk(
    env: &Env<'_>,
    rng: &mut TestRng,
    members: &mut [Member],
    run_id: &[u8],
    profile: u16,
    parameters: Vec<u8>,
) {
    let open = emls_zero_trust::pk_run::PkUpdate::Open {
        run_id: run_id.to_vec(),
        open: members[0].pk_open(
            run_id,
            emls_zero_trust::pk_run::PkOpen {
                sender: 0,
                profile,
                context: b"test run".to_vec(),
                participants: vec![],
                parameters,
                deadline: 1000,
                extensions: vec![],
                signature: vec![],
            },
        ),
    };
    commit_all(
        env,
        rng,
        members,
        0,
        vec![open.proposal().expect("encodes")],
    )
    .expect("opens");
}

/// Contributes `bodies`, one per member in order, to the current open or
/// turn round of public key run `run_id`, committed by member `by`, and
/// returns the run's outcomes.
pub(crate) fn contribute_all(
    env: &Env<'_>,
    rng: &mut TestRng,
    members: &mut [Member],
    run_id: &[u8],
    by: usize,
    bodies: Vec<Vec<u8>>,
) -> Vec<emls_zero_trust::pk_run::Outcome> {
    let round = pk_run(&members[0], run_id).expect("open").round_index();
    let p = contribute(run_id, round, members.iter().zip(&bodies));
    commit_outcomes(env, rng, members, by, vec![p])
}

/// Commits to `bodies`, one per member in order, in the current sealed
/// round of public key run `run_id`, in a commit by member 0, and returns
/// the update that reveals them.
pub(crate) fn commit_sealed(
    env: &Env<'_>,
    rng: &mut TestRng,
    members: &mut [Member],
    run_id: &[u8],
    bodies: Vec<Vec<u8>>,
) -> Proposal {
    let round = pk_run(&members[0], run_id).expect("open").round_index();
    let nonces: Vec<Vec<u8>> = bodies
        .iter()
        .map(|_| emls_zero_trust::commit_reveal::new_nonce(ops(), rng).expect("random"))
        .collect();
    let commitments = members
        .iter()
        .zip(bodies.iter().zip(&nonces))
        .map(|(m, (b, n))| {
            let c = m.seal(run_id, round, n, b);
            m.signed(run_id, round, PkOperation::Commit, &c)
        })
        .collect();
    let update = PkUpdate::Commit {
        run_id: run_id.to_vec(),
        commitments,
    };
    commit_all(
        env,
        rng,
        members,
        0,
        vec![update.proposal().expect("encodes")],
    )
    .expect("commits");
    let reveals = members
        .iter()
        .zip(bodies.into_iter().zip(nonces))
        .map(|(m, (body, nonce))| PkReveal {
            leaf_index: m.leaf(),
            nonce,
            body,
        })
        .collect();
    PkUpdate::Reveal {
        run_id: run_id.to_vec(),
        reveals,
    }
    .proposal()
    .expect("encodes")
}

/// Runs the current sealed round of public key run `run_id` with
/// `bodies`, one per member in order: the commitments in one commit and
/// the reveals in the next, by member 1. Returns the outcomes of the
/// reveals.
pub(crate) fn seal_all(
    env: &Env<'_>,
    rng: &mut TestRng,
    members: &mut [Member],
    run_id: &[u8],
    bodies: Vec<Vec<u8>>,
) -> Vec<Outcome> {
    let reveal = commit_sealed(env, rng, members, run_id, bodies);
    commit_outcomes(env, rng, members, 1, vec![reveal])
}

/// Commits `proposals` as member `by` and returns the public key run
/// outcomes member 0 computes with the companion drafts' profiles.
pub(crate) fn commit_outcomes(
    env: &Env<'_>,
    rng: &mut TestRng,
    members: &mut [Member],
    by: usize,
    proposals: Vec<Proposal>,
) -> Vec<Outcome> {
    commit_outcomes_with(profiles(), env, rng, members, by, proposals)
}

/// Commits `proposals` as member `by` and returns the public key run
/// outcomes member 0 computes with `profiles`.
pub(crate) fn commit_outcomes_with(
    profiles: Vec<Arc<dyn Profile>>,
    env: &Env<'_>,
    rng: &mut TestRng,
    members: &mut [Member],
    by: usize,
    proposals: Vec<Proposal>,
) -> Vec<Outcome> {
    let snapshot = Snapshot::of(&members[0]);
    let committed = commit_all(env, rng, members, by, proposals).expect("commits");
    emls_zero_trust::pk_run::outcomes(profiles, ops(), &snapshot.before(), &committed, env.now)
        .expect("valid")
}
