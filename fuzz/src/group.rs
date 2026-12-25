//! Group evolution: a bounded program of operations, decoded from fuzz
//! input with `arbitrary`, drives two to six members, a hub and a
//! simulated delivery service (DS) through random histories, and checks
//! after every operation that everyone agrees.
//!
//! The DS works as RFC 9420 §14 and RFC 9750 §5.2 describe one. It accepts
//! a handshake message only for its current epoch, and the first commit of
//! an epoch wins: a commit submitted later is refused and its sender drops
//! it. When the hub can read the group's handshakes (PublicMessages), the
//! DS validates every handshake with it first; the first private handshake
//! retires the hub. The DS queues what it accepts for each member that is
//! in the message's epoch. A member reads its queue at its own pace:
//! handshake messages in order, application messages in any order, late,
//! twice or never.
//!
//! Every message the DS accepted comes from an honest member, so each must
//! process, except where RFC 9420 prescribes otherwise: a handshake of an
//! epoch the member has left, application data from an epoch it no longer
//! keeps or that it has already read, and the commit that removes it.
//!
//! What is checked:
//! 1. nothing panics;
//! 2. every member in an epoch, and the hub in the DS's epoch, agrees with
//!    the committer of that epoch on the group context, the tree (and the
//!    context's tree hash is the tree's), the epoch authenticator, an
//!    exported secret and the member list;
//! 3. a refusal leaves the member or hub exactly as it was;
//! 4. a member or hub rebuilt from the parts it persisted equals the live
//!    one;
//! 5. application data read within retention opens with the data, sender,
//!    epoch and generation that were sent, so gaps in generations are
//!    exactly the messages not delivered;
//! 6. a two-phase transaction that is dropped leaves the group unchanged;
//! 7. a commit that makes one Welcome per joiner makes one for each member
//!    it adds, holding only that member's group secrets, and the member
//!    joins from it at the leaf it names.

use arbitrary::{Arbitrary, Unstructured};
use emls::Env;
use emls::group::{
    CommitOptions, CreateParams, ExternalJoinParams, Group, JoinInput, JoinerWelcome, LeafChange,
    Received, StagedCommit,
};
use emls::hub::{HubGroup, Verdict};
use emls::key_package::{KeyPackageParams, NewKeyPackage, create_key_package, key_package_ref};
use emls::messages::{
    Capabilities, CipherSuite, Credential, Extension, ExtensionType, Extensions, GroupContext,
    GroupInfo, LeafNode, Lifetime, MlsMessage, MlsMessageBody, PreSharedKeyId, Proposal,
    ProtocolVersion, Psk, ReInit, Sender, WireFormat,
};
use emls::registry::Committer;
use emls::registry::{CommitCheck, CommitPolicy, ProposalCheck, Registry};
use emls::secret_tree::RatchetConfig;
use emls::state::{Changes, PartKey, Policy};
use emls::step::{KeySigner, drive};
use emls::tree::{LeafIndex, PublicTree};
use emls_crypto::{CryptoProvider, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

/// The most operations a program runs.
pub const MAX_OPS: usize = 32;

/// The most members at once, counting clients an Add of the epoch names.
pub const MAX_MEMBERS: usize = 6;

/// How many past epochs every member keeps for late application data.
const PAST_EPOCHS: u32 = 2;

/// How many generations below the newest one a member keeps keys for:
/// more than a program can send, so that reordering alone never loses a
/// message.
const OUT_OF_ORDER: u32 = 64;

/// The suite used: fast, and the mandatory one.
const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// The longest lifetime the default policy admits, from the Unix epoch
/// on: far longer than a program's clock runs, so that the clock only
/// ages past epochs.
const LIFETIME: Lifetime = Lifetime {
    not_before: 0,
    not_after: emls::state::DEFAULT_MAX_LEAF_LIFETIME,
};

/// How many seconds a past epoch keeps its secrets after it ended
/// ([`Policy::past_epoch_max_age`]): a few [`Op::Tick`]s.
const PAST_EPOCH_AGE: u64 = 300;

/// The group's ID.
const GROUP_ID: &[u8] = b"group-fuzz";

/// The external PSKs every client holds.
const PSKS: [(&[u8], &[u8]); 3] = [(b"psk-0", b"zero"), (b"psk-1", b"one"), (b"psk-2", b"two")];

/// An extension type no RFC defines, which every client lists, so that a
/// GroupContextExtensions proposal can add it.
const PRIVATE_EXTENSION: ExtensionType = ExtensionType(0xff10);

/// The label of the secret members export to compare.
const EXPORT_LABEL: &[u8] = b"group-fuzz";

/// A program: the randomness seed, the initial group size and the
/// operations.
#[derive(Debug, Clone)]
pub struct Program {
    /// Seeds the randomness of keys, nonces and paths.
    pub seed: u64,
    /// The initial number of members, as 2 plus this modulo 5.
    pub size: u8,
    /// What happens, in order.
    pub ops: Vec<Op>,
}

impl Program {
    /// Decodes a program from fuzz input: the seed, the size, then
    /// operations until the input or [`MAX_OPS`] runs out. Every input
    /// decodes to some program.
    #[must_use]
    pub fn decode(data: &[u8]) -> Self {
        let mut u = Unstructured::new(data);
        let seed = u.arbitrary().unwrap_or_default();
        let size = u.arbitrary().unwrap_or_default();
        let mut ops = Vec::new();
        while ops.len() < MAX_OPS && !u.is_empty() {
            match u.arbitrary() {
                Ok(op) => ops.push(op),
                Err(_) => break,
            }
        }
        Self { seed, size, ops }
    }
}

/// One operation. Members are picked by index modulo the number of
/// members.
#[derive(Debug, Clone, Copy, Arbitrary)]
pub enum Op {
    /// A member sends a proposal, which the DS accepts if it is for the
    /// DS's epoch.
    Propose {
        /// The member.
        who: u8,
        /// The proposal.
        what: Choice,
        /// Whether to send it as a PrivateMessage.
        private: bool,
        /// Whether to prepare and drop the send first.
        drop_first: bool,
    },
    /// A member makes a commit and stages it, to submit later. A commit it
    /// held and had not submitted is dropped.
    Commit {
        /// The member.
        who: u8,
        /// A proposal to commit by value.
        by_value: Option<Choice>,
        /// Whether to include the cached proposals.
        cached: bool,
        /// Whether to send a path when no proposal requires one.
        path: bool,
        /// Whether to send it as a PrivateMessage.
        private: bool,
        /// Whether the Welcome carries the ratchet tree.
        tree_in_welcome: bool,
        /// Whether to make one Welcome per added member rather than one
        /// for all of them.
        per_joiner: bool,
        /// Whether to prepare and drop the staging first.
        drop_first: bool,
    },
    /// A member submits its staged commit to the DS.
    Submit {
        /// The member.
        who: u8,
        /// Whether, once accepted, the member merges its staged commit at
        /// once rather than following the DS's echo of it.
        merge_now: bool,
        /// Whether the commit goes to the hub with the committer's
        /// GroupInfo for the new epoch.
        group_info: bool,
        /// Whether to prepare and drop the merge and the hub's apply
        /// first.
        drop_first: bool,
    },
    /// A member drops the commit it staged without submitting it.
    DropStaged {
        /// The member.
        who: u8,
    },
    /// A member sends application data.
    Send {
        /// The member.
        who: u8,
        /// Whether to prepare and drop the send first.
        drop_first: bool,
    },
    /// The DS delivers one queued message to a member.
    Deliver {
        /// The member.
        who: u8,
        /// Which message, and how.
        how: Delivery,
        /// Whether to prepare and drop the processing first.
        drop_first: bool,
    },
    /// The DS delivers every queued message, in order, to every member.
    DeliverAll,
    /// A member, or the hub, restarts from its persisted parts and loses
    /// whatever it held only in memory: its staged commit.
    Reload {
        /// The member, or the hub for the index one past the members.
        who: u8,
    },
    /// A new client joins by external commit from a member's GroupInfo.
    ExternalJoin {
        /// The member whose GroupInfo is used.
        by: u8,
        /// Whether to include the epoch's SelfRemoves by reference.
        self_removes: bool,
    },
    /// A member rejoins by external commit, removing its old leaf.
    Resync {
        /// The member.
        who: u8,
        /// The member whose GroupInfo is used.
        by: u8,
        /// Whether the rejoined group adopts the old one's past epochs,
        /// to read late application data of them.
        adopt: bool,
    },
    /// A member erases the past epochs that have outlived
    /// [`PAST_EPOCH_AGE`].
    Expire {
        /// The member.
        who: u8,
    },
    /// Time passes.
    Tick {
        /// How many seconds.
        seconds: u8,
    },
}

/// A proposal to make.
#[derive(Debug, Clone, Copy, Arbitrary)]
pub enum Choice {
    /// Add a new client.
    Add,
    /// Remove the member at this index among the others.
    Remove(u8),
    /// Update the member's own leaf.
    Update,
    /// Remove the member itself (draft-ietf-mls-extensions §6.3).
    SelfRemove,
    /// Inject this external PSK.
    Psk(u8),
    /// Replace the group context extensions with this set.
    Extensions(u8),
    /// Reinitialize the group.
    ReInit,
}

/// How the DS delivers a message to a member.
#[derive(Debug, Clone, Copy, Arbitrary)]
pub enum Delivery {
    /// The first queued message.
    Next,
    /// The first queued handshake message, leaving earlier application
    /// data to arrive late.
    Handshake,
    /// This queued application message, out of order.
    App(u8),
    /// This message, already read, again.
    Duplicate(u8),
    /// Drop this queued application message.
    Drop(u8),
}

/// Runs `data` as a program, panicking on the first broken invariant.
pub fn run(data: &[u8]) {
    run_program(&Program::decode(data));
}

/// Runs `program`, panicking on the first broken invariant. Returns
/// what the program did, so that seeds can be chosen for coverage.
pub fn run_program(program: &Program) -> Coverage {
    let mut world = initial(usize::from(program.size % 5) + 2).clone();
    // Hashed, so that no seed continues the stream that built the
    // initial world and repeats its keys.
    let digest = ops().hash(&program.seed.to_le_bytes());
    let mut seed = [0; 8];
    seed.copy_from_slice(&digest[..8]);
    world.rng = TestRng::new(u64::from_le_bytes(seed));
    for op in &program.ops {
        world.step(*op);
        world.check();
    }
    world.flush();
    world.finish();
    world.coverage
}

/// What a program did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Coverage {
    /// Commits the DS accepted.
    pub commits: u32,
    /// Commits the DS refused because another won the epoch.
    pub lost: u32,
    /// Members joined from a Welcome.
    pub welcomed: u32,
    /// Members joined from a Welcome made for them alone.
    pub welcomed_alone: u32,
    /// External joins and resyncs the DS accepted.
    pub external: u32,
    /// Members removed.
    pub removed: u32,
    /// Application messages read in a later epoch than they were sent.
    pub late: u32,
    /// Messages refused as RFC 9420 prescribes.
    pub refused: u32,
    /// Members that followed their own commit's echo.
    pub echoes: u32,
    /// Members that rejoined and adopted their old group's past epochs.
    pub adopted: u32,
    /// Late application data refused because its epoch outlived
    /// [`PAST_EPOCH_AGE`].
    pub aged: u32,
    /// Whether the group was reinitialized.
    pub reinit: bool,
    /// Whether the hub followed the group to the end.
    pub hub: bool,
}

/// The environment the shared registry and the backend make at `now`.
fn env(now: u64) -> Env<'static> {
    Env {
        crypto: &RustCryptoProvider,
        registry: registry(),
        now,
    }
}

/// A [`CommitPolicy`] that refuses nothing and checks that what it is
/// shown is consistent: a member committer and every member sender has a
/// leaf in the tree it is given. Every member and the hub run it, so the
/// policy hook is exercised without changing what the group agrees on.
#[derive(Debug)]
struct Observer;

impl CommitPolicy for Observer {
    fn check_proposal(
        &self,
        p: &ProposalCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        if let Sender::Member(at) = p.sender {
            assert!(p.tree.leaf(at).is_some(), "a proposal's sender has a leaf");
        }
        Ok(())
    }

    fn check_commit(&self, c: &CommitCheck<'_>) -> core::result::Result<(), emls::error::Refusal> {
        if let Committer::Member(at) = c.committer {
            assert!(c.tree.leaf(at).is_some(), "the committer has a leaf");
        }
        for p in c.proposals {
            if let Sender::Member(at) = p.sender {
                assert!(c.tree.leaf(at).is_some(), "a proposal's sender has a leaf");
            }
        }
        Ok(())
    }
}

/// The registry, with emls-extensions for SelfRemove and the
/// [`Observer`] policy.
fn registry() -> &'static Registry {
    static REGISTRY: OnceLock<Registry> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        let mut registry = Registry::new();
        emls_extensions::register(&mut registry, []);
        registry.set_commit_policy(std::sync::Arc::new(Observer));
        registry
    })
}

/// The suite's operations.
fn ops() -> &'static dyn SuiteOps {
    RustCryptoProvider
        .suite(SUITE)
        .expect("the backend implements suite 1")
}

/// The external PSK store every client holds.
fn psks() -> &'static BTreeMap<Vec<u8>, Vec<u8>> {
    static PSK_STORE: OnceLock<BTreeMap<Vec<u8>, Vec<u8>>> = OnceLock::new();
    PSK_STORE.get_or_init(|| {
        PSKS.iter()
            .map(|(id, value)| (id.to_vec(), value.to_vec()))
            .collect()
    })
}

/// What every client supports beyond the defaults: SelfRemove and the
/// private extension.
fn capabilities() -> Capabilities {
    Capabilities {
        proposals: vec![emls_extensions::SELF_REMOVE],
        extensions: vec![PRIVATE_EXTENSION],
        ..Capabilities::default()
    }
}

/// Every member's policy: [`PAST_EPOCHS`], [`PAST_EPOCH_AGE`],
/// [`OUT_OF_ORDER`], and a member cap of [`MAX_MEMBERS`], which the
/// programs never exceed, so that no honest change is refused for it.
fn policy() -> Policy {
    Policy {
        max_members: Some(MAX_MEMBERS as u32),
        past_epochs: PAST_EPOCHS,
        past_epoch_max_age: Some(PAST_EPOCH_AGE),
        ratchet: RatchetConfig {
            out_of_order_tolerance: OUT_OF_ORDER,
            ..RatchetConfig::default()
        },
        ..Policy::default()
    }
}

/// A basic credential for `name`.
fn credential(name: &[u8]) -> Credential {
    Credential::Basic {
        identity: name.to_vec(),
    }
}

/// The identity of `leaf`.
///
/// # Panics
///
/// Panics if the leaf's credential is not a basic one: every client
/// here uses basic credentials.
fn identity(leaf: &LeafNode) -> &[u8] {
    match &leaf.credential {
        Credential::Basic { identity } => identity,
        other => panic!("a leaf with a credential no client used: {other:?}"),
    }
}

/// The identities of the members of `tree`.
fn roster(tree: &PublicTree) -> BTreeSet<Vec<u8>> {
    tree.leaves().map(|(_, l)| identity(l).to_vec()).collect()
}

/// The leaf of the member named `name` in `tree`.
fn leaf_of(tree: &PublicTree, name: &[u8]) -> Option<LeafIndex> {
    tree.leaves()
        .find(|(_, l)| identity(l) == name)
        .map(|(i, _)| i)
}

/// A group context extension set for a GroupContextExtensions proposal.
fn extension_set(which: u8) -> Extensions {
    let required = |data: Vec<u8>| Extension {
        extension_type: ExtensionType::REQUIRED_CAPABILITIES,
        extension_data: data,
    };
    let private = Extension {
        extension_type: PRIVATE_EXTENSION,
        extension_data: vec![which],
    };
    Extensions(match which % 4 {
        0 => vec![],
        // Requires nothing.
        1 => vec![required(vec![0, 0, 0])],
        // Requires SelfRemove: no extension types, one proposal type, no
        // credential types.
        2 => vec![required(vec![0, 2, 0x00, 0x0a, 0]), private],
        _ => vec![private],
    })
}

/// Asserts that `group` rebuilds from `store` as itself.
#[track_caller]
fn assert_reloads(group: &Group, store: &BTreeMap<PartKey, Vec<u8>>, who: &[u8]) -> Group {
    let rebuilt = Group::from_parts(store.iter().map(|(k, v)| (k, v.as_slice())), registry())
        .unwrap_or_else(|e| panic!("{}: its parts do not load: {e}", show(who)));
    assert!(
        rebuilt == *group,
        "{}: the group rebuilt from its parts differs from the live one",
        show(who)
    );
    rebuilt
}

/// `name` for messages.
fn show(name: &[u8]) -> String {
    String::from_utf8_lossy(name).into_owned()
}

/// Prepares a two-phase operation on `$group` (bound to `$g` in
/// `$prepare`), drops its transaction, asserts that the group is
/// unchanged, and evaluates to whether the operation prepared.
macro_rules! dropped {
    ($group:expr, |$g:ident| $prepare:expr) => {{
        let before = $group.state().clone();
        let prepared = {
            let $g = &mut $group;
            $prepare.is_ok()
        };
        assert!(
            *$group.state() == before,
            "a dropped transaction changed the group"
        );
        prepared
    }};
}

/// A message the DS accepted, as queued for one member.
#[derive(Debug, Clone)]
struct Envelope {
    /// The epoch it was sent in.
    epoch: u64,
    /// The message.
    message: Arc<MlsMessage>,
    /// What it is.
    kind: Kind,
}

/// What a queued message is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    /// A proposal.
    Proposal,
    /// A commit.
    Commit,
    /// Application data.
    App {
        /// The sender's leaf.
        leaf: LeafIndex,
        /// The generation its sender reported.
        generation: u32,
        /// The data.
        data: Vec<u8>,
    },
}

/// A commit a member staged and has not submitted.
#[derive(Debug, Clone)]
struct Outbox {
    /// The epoch it was made in.
    epoch: u64,
    /// The commit.
    message: Arc<MlsMessage>,
    /// The commit to merge, while the member holds it in memory.
    staged: Option<StagedCommit>,
    /// The Welcome for the members it adds, if it makes one for all.
    welcome: Option<MlsMessage>,
    /// The Welcome for each member it adds, if it makes one for each.
    joiner_welcomes: Vec<JoinerWelcome>,
    /// Whether the Welcome carries the ratchet tree.
    tree_in_welcome: bool,
    /// When it was made.
    made: u64,
}

/// A member.
#[derive(Debug)]
struct Member {
    /// Its identity.
    name: Vec<u8>,
    /// Its signature key.
    sig: SignaturePrivateKey,
    /// Its signature public key.
    public: Vec<u8>,
    /// Its group.
    group: Group,
    /// What it has persisted.
    store: BTreeMap<PartKey, Vec<u8>>,
    /// Messages the DS has queued for it.
    inbox: Vec<Envelope>,
    /// Messages it has read, for duplicates.
    read: Vec<Envelope>,
    /// The first epoch it holds.
    joined: u64,
    /// The epoch whose accepted commit removes it, once there is one.
    removed_in: Option<u64>,
    /// Whether it has processed a ReInit commit.
    reinit: bool,
    /// The commit it staged and has not submitted.
    outbox: Option<Outbox>,
    /// Its commit the DS accepted, whose echo it is to follow, with the
    /// time it made it.
    echo: Option<(Arc<MlsMessage>, u64)>,
    /// When each past epoch it holds ended, as the earliest and latest
    /// time the model allows: for its own commit, between making it and
    /// following it.
    ended: BTreeMap<u64, (u64, u64)>,
    /// Epochs after its first that it does not hold: those it skipped
    /// by rejoining and adopting its old group's past epochs.
    skipped: Vec<(u64, u64)>,
}

/// A copy for each run of a world built once; the group is rebuilt from
/// its parts, since `Group` is not `Clone`.
impl Clone for Member {
    fn clone(&self) -> Self {
        Self {
            name: self.name.clone(),
            sig: self.sig.clone(),
            public: self.public.clone(),
            group: copy(&env(0), &self.group),
            store: self.store.clone(),
            inbox: self.inbox.clone(),
            read: self.read.clone(),
            joined: self.joined,
            removed_in: self.removed_in,
            reinit: self.reinit,
            outbox: self.outbox.clone(),
            echo: self.echo.clone(),
            ended: self.ended.clone(),
            skipped: self.skipped.clone(),
        }
    }
}

impl Member {
    /// Persists `changes`.
    fn persist(&mut self, changes: &Changes) {
        changes.apply_to(&mut self.store);
    }

    /// Whether the member is in `epoch`'s group: it joined by then and no
    /// earlier commit removed it.
    fn in_epoch(&self, epoch: u64) -> bool {
        self.joined <= epoch && self.removed_in.is_none_or(|r| r >= epoch)
    }
}

/// A client named in an Add of the epoch, waiting for its Welcome.
#[derive(Debug, Clone)]
struct Joiner {
    /// Its identity.
    name: Vec<u8>,
    /// Its signature key.
    sig: SignaturePrivateKey,
    /// Its signature public key.
    public: Vec<u8>,
    /// Its KeyPackage.
    key_package: NewKeyPackage,
}

/// The hub and what it persisted.
#[derive(Debug, Clone)]
struct Hub {
    /// The hub's group.
    group: HubGroup,
    /// What it has persisted.
    store: BTreeMap<PartKey, Vec<u8>>,
}

/// An epoch as its committer entered it.
#[derive(Debug, Clone)]
struct Record {
    /// The group context.
    context: GroupContext,
    /// The tree.
    tree: PublicTree,
    /// The epoch authenticator.
    authenticator: Vec<u8>,
    /// An exported secret.
    export: Vec<u8>,
    /// The members.
    roster: BTreeSet<Vec<u8>>,
}

impl Record {
    /// Records the epoch `group` is in, checking that the context's tree
    /// hash is the tree's.
    fn of(group: &Group) -> Self {
        let state = group.state();
        let tree_hash = state
            .tree()
            .tree_hash(ops())
            .expect("a group's tree hashes");
        assert_eq!(
            tree_hash,
            state.context().tree_hash,
            "epoch {}: the context's tree hash is not the tree's",
            state.epoch()
        );
        Self {
            context: state.context().clone(),
            tree: state.tree().clone(),
            authenticator: group.epoch_authenticator().to_vec(),
            export: export(group),
            roster: roster(state.tree()),
        }
    }
}

/// The secret `group` exports for comparison.
fn export(group: &Group) -> Vec<u8> {
    group
        .export(&env(0), EXPORT_LABEL, b"", 32)
        .expect("32-byte exports are in range")
        .as_bytes()
        .to_vec()
}

/// The delivery service, the members and the clients about to join.
#[derive(Debug, Clone)]
struct World {
    /// Randomness for keys, nonces and paths.
    rng: TestRng,
    /// The time.
    now: u64,
    /// The members, including those an accepted commit removes until they
    /// process it.
    members: Vec<Member>,
    /// Clients an Add of the DS's epoch names.
    joiners: Vec<Joiner>,
    /// The DS's epoch.
    epoch: u64,
    /// Whether a ReInit commit closed the group to handshakes.
    closed: bool,
    /// Every epoch, as its committer entered it.
    records: BTreeMap<u64, Record>,
    /// The hub, while it can follow the group.
    hub: Option<Hub>,
    /// The SelfRemoves the DS accepted in its epoch, which it attaches
    /// to its GroupInfo for external joiners.
    self_removes: Vec<Arc<MlsMessage>>,
    /// Clients made, to name the next one.
    clients: u32,
    /// Application messages sent, to make each one's data unique.
    sent: u32,
    /// What happened.
    coverage: Coverage,
}

/// The world with `size` members, built once per size with fixed
/// randomness.
fn initial(size: usize) -> &'static World {
    static WORLDS: OnceLock<Vec<World>> = OnceLock::new();
    &WORLDS.get_or_init(|| (2..=MAX_MEMBERS).map(build).collect())[size - 2]
}

/// Builds a world: the first client creates the group and adds the
/// others in one commit, and the hub follows from its GroupInfo.
fn build(size: usize) -> World {
    let mut world = World {
        rng: TestRng::new(size as u64),
        now: 1,
        members: Vec::new(),
        joiners: Vec::new(),
        epoch: 0,
        closed: false,
        records: BTreeMap::new(),
        hub: None,
        self_removes: Vec::new(),
        clients: 0,
        sent: 0,
        coverage: Coverage::default(),
    };
    let env = env(world.now);
    let (name, sig, public) = world.client();
    let step = Group::create(
        &env,
        &mut world.rng,
        CreateParams {
            group_id: GROUP_ID.to_vec(),
            cipher_suite: SUITE,
            credential: credential(&name),
            signature_key: public.clone(),
            capabilities: capabilities(),
            lifetime: LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
            policy: policy(),
        },
    )
    .expect("creation starts");
    let signer = KeySigner {
        ops: ops(),
        key: &sig,
    };
    let created = drive(step, &env, &mut world.rng, &signer).expect("creation completes");
    let mut creator = Member {
        name,
        sig: sig.clone(),
        public,
        group: created.group,
        store: BTreeMap::new(),
        inbox: Vec::new(),
        read: Vec::new(),
        joined: 0,
        removed_in: None,
        reinit: false,
        outbox: None,
        echo: None,
        ended: BTreeMap::new(),
        skipped: Vec::new(),
    };
    creator.persist(&created.changes);
    let adds = (1..size)
        .map(|_| world.add().expect("the initial group fits"))
        .collect();
    let options = CommitOptions {
        proposals: adds,
        ..CommitOptions::default()
    };
    let step = creator
        .group
        .commit(&env, &mut world.rng, options, psks())
        .expect("the initial commit starts");
    let out = drive(step, &env, &mut world.rng, &signer).expect("the initial commit completes");
    let (_, changes) = creator.group.merge(out.staged).expect("merges");
    creator.persist(&changes);
    creator.joined = 1;
    world.epoch = 1;
    world.records.insert(1, Record::of(&creator.group));
    let group_info = drive(
        creator
            .group
            .frame_group_info(&env, emls::group::RatchetTreeExtension::Included)
            .expect("frames"),
        &env,
        &mut world.rng,
        &signer,
    )
    .expect("signs");
    let (hub, changes) =
        HubGroup::from_group_info(&env, &group_info, None, policy()).expect("the hub follows");
    let mut hub = Hub {
        group: hub,
        store: BTreeMap::new(),
    };
    changes.apply_to(&mut hub.store);
    world.hub = Some(hub);
    world.members.push(creator);
    let welcome = out.welcome.expect("adds produce a Welcome");
    world.welcome(Some(&welcome), &[], None);
    world.check();
    world
}

impl World {
    /// The environment now.
    fn env(&self) -> Env<'static> {
        env(self.now)
    }

    /// Makes a new client: its name, signature key and public key.
    fn client(&mut self) -> (Vec<u8>, SignaturePrivateKey, Vec<u8>) {
        let name = format!("m{}", self.clients).into_bytes();
        self.clients += 1;
        let (sig, public) = ops()
            .signature_key_pair(&mut self.rng)
            .expect("key generation");
        (name, sig, public)
    }

    /// Makes a new client with a KeyPackage, waiting to join, and returns
    /// the Add proposal for it; `None` if the group is full.
    fn add(&mut self) -> Option<Proposal> {
        if self.members.len() + self.joiners.len() >= MAX_MEMBERS {
            return None;
        }
        let env = self.env();
        let (name, sig, public) = self.client();
        let step = create_key_package(
            &env,
            &mut self.rng,
            KeyPackageParams {
                cipher_suite: SUITE,
                credential: credential(&name),
                signature_key: public.clone(),
                capabilities: capabilities(),
                lifetime: LIFETIME,
                leaf_extensions: Extensions::default(),
                extensions: Extensions::default(),
            },
        )
        .expect("KeyPackage starts");
        let key_package = drive(
            step,
            &env,
            &mut self.rng,
            &KeySigner {
                ops: ops(),
                key: &sig,
            },
        )
        .expect("KeyPackage completes");
        let proposal = Proposal::Add(Box::new(key_package.key_package.clone()));
        self.joiners.push(Joiner {
            name,
            sig,
            public,
            key_package,
        });
        Some(proposal)
    }

    /// The index of the member `who` picks, if there are members.
    fn pick(&self, who: u8) -> Option<usize> {
        (!self.members.is_empty()).then(|| usize::from(who) % self.members.len())
    }

    /// Makes the proposal `choice` describes for member `i`, or `None`
    /// when there is none to make.
    fn proposal(&mut self, i: usize, choice: Choice) -> Option<Proposal> {
        Some(match choice {
            Choice::Add => self.add()?,
            Choice::Remove(k) => {
                let group = &self.members[i].group;
                let own = group.own_leaf();
                let others: Vec<LeafIndex> = group
                    .state()
                    .tree()
                    .leaves()
                    .map(|(l, _)| l)
                    .filter(|l| *l != own)
                    .collect();
                if others.is_empty() {
                    return None;
                }
                Proposal::Remove(others[usize::from(k) % others.len()])
            }
            // Made by `frame_update`, not here.
            Choice::Update => return None,
            Choice::SelfRemove => emls_extensions::self_remove(),
            Choice::Psk(k) => {
                let mut psk_nonce = vec![0; ops().hash_len()];
                emls_crypto::RandomSource::fill(&mut self.rng, &mut psk_nonce)
                    .expect("the test generator never fails");
                Proposal::Psk(PreSharedKeyId {
                    psk: Psk::External {
                        psk_id: PSKS[usize::from(k) % PSKS.len()].0.to_vec(),
                    },
                    psk_nonce,
                })
            }
            Choice::Extensions(k) => Proposal::GroupContextExtensions(extension_set(k)),
            Choice::ReInit => Proposal::ReInit(ReInit {
                group_id: b"group-fuzz-reinit".to_vec(),
                version: ProtocolVersion::MLS10,
                cipher_suite: SUITE,
                extensions: Extensions::default(),
            }),
        })
    }

    /// Runs one operation.
    fn step(&mut self, op: Op) {
        match op {
            Op::Propose {
                who,
                what,
                private,
                drop_first,
            } => {
                if let Some(i) = self.pick(who) {
                    self.propose(i, what, private, drop_first);
                }
            }
            Op::Commit {
                who,
                by_value,
                cached,
                path,
                private,
                tree_in_welcome,
                per_joiner,
                drop_first,
            } => {
                if let Some(i) = self.pick(who) {
                    let options = CommitOptions {
                        proposals: Vec::new(),
                        include_cached: cached,
                        force_path: path,
                        wire_format: if private {
                            WireFormat::PRIVATE_MESSAGE
                        } else {
                            WireFormat::PUBLIC_MESSAGE
                        },
                        ratchet_tree_in_welcome: tree_in_welcome,
                        welcome_per_joiner: per_joiner,
                        ..CommitOptions::default()
                    };
                    self.commit(i, by_value, options, drop_first);
                }
            }
            Op::Submit {
                who,
                merge_now,
                group_info,
                drop_first,
            } => {
                if let Some(i) = self.pick(who) {
                    self.submit(i, merge_now, group_info, drop_first);
                }
            }
            Op::DropStaged { who } => {
                if let Some(i) = self.pick(who) {
                    self.members[i].outbox = None;
                }
            }
            Op::Send { who, drop_first } => {
                if let Some(i) = self.pick(who) {
                    self.send(i, drop_first);
                }
            }
            Op::Deliver {
                who,
                how,
                drop_first,
            } => {
                if let Some(i) = self.pick(who) {
                    self.deliver_by(i, how, drop_first);
                }
            }
            Op::DeliverAll => self.flush(),
            Op::Reload { who } => self.reload(usize::from(who) % (self.members.len() + 1)),
            Op::ExternalJoin { by, self_removes } => {
                if let Some(by) = self.pick(by) {
                    self.external(None, by, self_removes);
                }
            }
            Op::Resync { who, by, adopt } => {
                if let (Some(who), Some(by)) = (self.pick(who), self.pick(by)) {
                    self.external(Some((who, adopt)), by, false);
                }
            }
            Op::Expire { who } => {
                if let Some(i) = self.pick(who) {
                    let env = self.env();
                    let m = &mut self.members[i];
                    let changes = m
                        .group
                        .expire_past_epochs(&env)
                        .unwrap_or_else(|e| panic!("{}: cannot expire epochs: {e}", show(&m.name)));
                    m.persist(&changes);
                }
            }
            Op::Tick { seconds } => self.now += u64::from(seconds),
        }
    }

    /// Whether the DS takes a handshake message of `epoch`.
    fn takes(&self, epoch: u64) -> bool {
        !self.closed && epoch == self.epoch
    }

    /// Has the hub validate a handshake message the DS takes, with the
    /// GroupInfo for the new epoch if one comes with a commit, and apply
    /// it, and returns its verdict; retires the hub for a PrivateMessage,
    /// which it cannot follow.
    fn hub_takes(
        &mut self,
        message: &MlsMessage,
        group_info: Option<&GroupInfo>,
        drop_first: bool,
    ) -> Option<Verdict> {
        if !matches!(message.body, MlsMessageBody::PublicMessage(_)) {
            self.hub = None;
            return None;
        }
        let env = self.env();
        let hub = self.hub.as_mut()?;
        let staged = hub
            .group
            .validate(&env, message, group_info)
            .unwrap_or_else(|e| panic!("the hub refuses an honest handshake: {e:?}"));
        let verdict = staged.verdict.clone();
        if drop_first {
            assert!(
                dropped!(hub.group, |g| g.prepare_apply(staged.clone())),
                "the hub cannot apply what it validated"
            );
        }
        let changes = hub
            .group
            .apply(staged)
            .unwrap_or_else(|e| panic!("the hub cannot apply what it validated: {e}"));
        changes.apply_to(&mut hub.store);
        Some(verdict)
    }

    /// Member `i` sends `choice` as a proposal.
    fn propose(&mut self, i: usize, choice: Choice, private: bool, drop_first: bool) {
        let env = self.env();
        // SelfRemove is sent as a PublicMessage only (§6.3).
        let wire_format = if private && !matches!(choice, Choice::SelfRemove) {
            WireFormat::PRIVATE_MESSAGE
        } else {
            WireFormat::PUBLIC_MESSAGE
        };
        let unsigned = if matches!(choice, Choice::Update) {
            let m = &self.members[i];
            let Ok(step) = m.group.frame_update(
                &env,
                &mut self.rng,
                LeafChange::default(),
                wire_format,
                Vec::new(),
            ) else {
                return;
            };
            let signer = KeySigner {
                ops: ops(),
                key: &m.sig,
            };
            match drive(step, &env, &mut self.rng, &signer) {
                Ok(unsigned) => unsigned,
                Err(e) => panic!("{}: an honest Update fails: {e}", show(&m.name)),
            }
        } else {
            let Some(proposal) = self.proposal(i, choice) else {
                return;
            };
            let Ok(unsigned) =
                self.members[i]
                    .group
                    .frame_proposal(&env, proposal, wire_format, Vec::new())
            else {
                return;
            };
            unsigned
        };
        let m = &mut self.members[i];
        let signature = ops()
            .sign(&m.sig, &unsigned.request().content)
            .expect("signs");
        let epoch = m.group.state().epoch();
        let before = m.group.state().clone();
        let prepared = drop_first.then(|| {
            dropped!(m.group, |g| g.prepare_send(
                &env,
                &mut self.rng,
                unsigned.clone(),
                signature.clone(),
                0
            ))
        });
        let sent = match m.group.send(&env, &mut self.rng, unsigned, signature, 0) {
            Ok(sent) => sent,
            Err(_) => {
                assert!(
                    *m.group.state() == before,
                    "a refused send changed the group"
                );
                assert_ne!(prepared, Some(true), "a send prepared, then failed");
                return;
            }
        };
        assert_ne!(prepared, Some(false), "a send failed to prepare, then sent");
        m.persist(&sent.changes);
        if !self.takes(epoch) {
            return;
        }
        let message = Arc::new(sent.message);
        if let Some(verdict) = self.hub_takes(&message, None, drop_first) {
            assert!(
                matches!(verdict, Verdict::Proposal { .. }),
                "the hub reads a proposal as {verdict:?}"
            );
        }
        if matches!(choice, Choice::SelfRemove) {
            self.self_removes.push(message.clone());
        }
        self.enqueue(Some(i), epoch, &message, &Kind::Proposal);
    }

    /// Queues `message` of `epoch` for every member in that epoch but
    /// `except`.
    fn enqueue(
        &mut self,
        except: Option<usize>,
        epoch: u64,
        message: &Arc<MlsMessage>,
        kind: &Kind,
    ) {
        for (j, m) in self.members.iter_mut().enumerate() {
            if Some(j) != except && m.in_epoch(epoch) {
                m.inbox.push(Envelope {
                    epoch,
                    message: message.clone(),
                    kind: kind.clone(),
                });
            }
        }
    }

    /// Member `i` makes a commit with `options` and `by_value`, and stages
    /// it, replacing any commit it had not submitted.
    fn commit(
        &mut self,
        i: usize,
        by_value: Option<Choice>,
        mut options: CommitOptions,
        drop_first: bool,
    ) {
        let env = self.env();
        if let Some(choice) = by_value
            && let Some(p) = self.proposal(i, choice)
        {
            options.proposals.push(p);
        }
        let tree_in_welcome = options.ratchet_tree_in_welcome;
        let m = &mut self.members[i];
        let Ok(step) = m.group.commit(&env, &mut self.rng, options, psks()) else {
            return;
        };
        let signer = KeySigner {
            ops: ops(),
            key: &m.sig,
        };
        let out = drive(step, &env, &mut self.rng, &signer)
            .unwrap_or_else(|e| panic!("{}: an honest commit fails: {e}", show(&m.name)));
        if drop_first {
            assert!(
                dropped!(m.group, |g| g.prepare_stage(&out.staged)),
                "a fresh commit does not stage"
            );
        }
        let changes = m.group.stage(&out.staged).expect("a fresh commit stages");
        m.persist(&changes);
        m.outbox = Some(Outbox {
            epoch: m.group.state().epoch(),
            message: Arc::new(out.message),
            staged: Some(out.staged),
            made: self.now,
            welcome: out.welcome,
            joiner_welcomes: out.joiner_welcomes,
            tree_in_welcome,
        });
    }

    /// Member `i` submits its staged commit; if the DS accepts it, the
    /// member merges it at once when `merge_now` and it still holds it,
    /// and otherwise follows its echo.
    fn submit(&mut self, i: usize, merge_now: bool, group_info: bool, drop_first: bool) {
        let Some(outbox) = self.members[i].outbox.take() else {
            return;
        };
        let env = self.env();
        if !self.takes(outbox.epoch) {
            if let Some(hub) = &self.hub {
                let before = hub.group.clone();
                assert!(
                    hub.group.validate(&env, &outbox.message, None).is_err(),
                    "the hub takes a commit of epoch {} in epoch {}",
                    outbox.epoch,
                    self.epoch
                );
                assert!(hub.group == before, "validation changed the hub");
            }
            self.coverage.lost += 1;
            return;
        }
        let m = &mut self.members[i];
        let mut next = copy(&env, &m.group);
        let received = match &outbox.staged {
            Some(staged) => next.merge(staged.clone()).map(|(r, _)| r),
            None => next.process(&env, &outbox.message, psks()).map(|(r, _)| r),
        }
        .unwrap_or_else(|e| panic!("{}: cannot enter its own commit: {e}", show(&m.name)));
        let Received::Commit { reinit, .. } = received else {
            panic!("{}: its own commit reads as {received:?}", show(&m.name));
        };
        let info = group_info.then(|| {
            drive(
                next.frame_group_info(&env, emls::group::RatchetTreeExtension::Omitted)
                    .expect("frames"),
                &env,
                &mut self.rng,
                &KeySigner {
                    ops: ops(),
                    key: &m.sig,
                },
            )
            .expect("signs")
        });
        let verdict = self.hub_takes(&outbox.message, info.as_ref(), drop_first);
        if let Some(verdict) = verdict {
            assert!(
                matches!(verdict, Verdict::Commit { epoch, .. } if epoch == outbox.epoch + 1),
                "the hub reads a commit as {verdict:?}"
            );
            if let (Some(info), Some(hub)) = (&info, &self.hub) {
                assert_eq!(
                    hub.group.state().group_info(),
                    Some(info),
                    "the hub keeps another GroupInfo"
                );
            }
        }
        let m = &mut self.members[i];
        let mut skip = None;
        if merge_now && let Some(staged) = outbox.staged {
            if drop_first {
                assert!(
                    dropped!(m.group, |g| g.prepare_merge(staged.clone())),
                    "a staged commit does not merge"
                );
            }
            let (_, changes) = m.group.merge(staged).expect("a staged commit merges");
            m.persist(&changes);
            m.reinit = reinit.is_some();
            m.ended.insert(outbox.epoch, (outbox.made, self.now));
            skip = Some(i);
        } else {
            m.echo = Some((outbox.message.clone(), outbox.made));
        }
        let record = Record::of(&next);
        self.advance(
            skip,
            outbox.epoch,
            &outbox.message,
            record,
            reinit.is_some(),
        );
        let tree = (!outbox.tree_in_welcome).then(|| next.state().tree().to_message());
        self.welcome(
            outbox.welcome.as_ref(),
            &outbox.joiner_welcomes,
            tree.as_ref(),
        );
        self.joiners.clear();
    }

    /// Moves the DS past `epoch` with the accepted `commit`, which leads
    /// to `record`: marks the members it removes and queues it for every
    /// member of `epoch` but `except`.
    fn advance(
        &mut self,
        except: Option<usize>,
        epoch: u64,
        commit: &Arc<MlsMessage>,
        record: Record,
        reinit: bool,
    ) {
        self.coverage.commits += 1;
        for (j, m) in self.members.iter_mut().enumerate() {
            if Some(j) != except && m.in_epoch(epoch) && !record.roster.contains(&m.name) {
                m.removed_in = Some(epoch);
            }
        }
        self.enqueue(except, epoch, commit, &Kind::Commit);
        self.epoch = epoch + 1;
        self.records.insert(self.epoch, record);
        self.self_removes.clear();
        if reinit {
            self.closed = true;
            self.coverage.reinit = true;
        }
    }

    /// Has every client waiting to join that the DS's epoch lists join,
    /// with `tree` if the Welcome does not carry it: from `shared`, the
    /// commit's one Welcome, or from its own among `own`, the commit's
    /// Welcomes per joiner, which must be one for each joiner and none
    /// for anyone else. A commit that adds no one has neither.
    fn welcome(
        &mut self,
        shared: Option<&MlsMessage>,
        own: &[JoinerWelcome],
        tree: Option<&emls::messages::RatchetTree>,
    ) {
        assert!(
            shared.is_none() || own.is_empty(),
            "a commit makes both a shared Welcome and Welcomes per joiner"
        );
        let env = self.env();
        let roster = &self.records[&self.epoch].roster;
        let joiners: Vec<Joiner> = std::mem::take(&mut self.joiners)
            .into_iter()
            .filter(|j| roster.contains(&j.name))
            .collect();
        if !own.is_empty() {
            assert_eq!(
                own.len(),
                joiners.len(),
                "a commit makes Welcomes for {} of its {} joiners",
                own.len(),
                joiners.len()
            );
        }
        for joiner in joiners {
            let reference = key_package_ref(ops(), &joiner.key_package.key_package)
                .expect("a KeyPackage has a reference");
            let (message, leaf) = if own.is_empty() {
                let shared = shared
                    .unwrap_or_else(|| panic!("{}: added without a Welcome", show(&joiner.name)));
                (shared, None)
            } else {
                let mine = own
                    .iter()
                    .find(|w| w.key_package_ref == reference)
                    .unwrap_or_else(|| panic!("{}: no Welcome of its own", show(&joiner.name)));
                (&mine.welcome, Some(mine.leaf))
            };
            let MlsMessageBody::Welcome(welcome) = &message.body else {
                panic!("a commit's Welcome is {message:?}");
            };
            if leaf.is_some() {
                assert!(
                    welcome.secrets.len() == 1 && welcome.secrets[0].new_member == reference,
                    "{}: its own Welcome holds others' secrets",
                    show(&joiner.name)
                );
            }
            let joined = Group::join(
                &env,
                welcome,
                JoinInput {
                    key_package: &joiner.key_package.key_package,
                    private: &joiner.key_package.private,
                    ratchet_tree: tree,
                    policy: policy(),
                },
                psks(),
            )
            .unwrap_or_else(|e| {
                panic!("{}: cannot join from its Welcome: {e}", show(&joiner.name))
            });
            let mut m = Member {
                name: joiner.name,
                sig: joiner.sig,
                public: joiner.public,
                group: joined.group,
                store: BTreeMap::new(),
                inbox: Vec::new(),
                read: Vec::new(),
                joined: self.epoch,
                removed_in: None,
                reinit: false,
                outbox: None,
                echo: None,
                ended: BTreeMap::new(),
                skipped: Vec::new(),
            };
            m.persist(&joined.changes);
            if let Some(leaf) = leaf {
                assert_eq!(
                    m.group.state().own_leaf(),
                    Some(leaf),
                    "{}: joins at another leaf than its Welcome names",
                    show(&m.name)
                );
                self.coverage.welcomed_alone += 1;
            }
            self.members.push(m);
            self.coverage.welcomed += 1;
        }
    }

    /// Member `i` sends application data.
    fn send(&mut self, i: usize, drop_first: bool) {
        let env = self.env();
        let data = format!("{}:{}", self.members[i].name.escape_ascii(), self.sent).into_bytes();
        self.sent += 1;
        let m = &mut self.members[i];
        // RFC 9420 §12.4: a member holding proposals commits before it
        // sends data; and a reinitialized group sends nothing.
        let refuse = m.reinit || m.group.state().proposals().len() != 0;
        let unsigned = match m.group.frame_application(&env, data.clone(), Vec::new()) {
            Ok(unsigned) => {
                assert!(!refuse, "{}: frames data it must not send", show(&m.name));
                unsigned
            }
            Err(e) => {
                assert!(refuse, "{}: cannot frame data: {e}", show(&m.name));
                return;
            }
        };
        let signature = ops()
            .sign(&m.sig, &unsigned.request().content)
            .expect("signs");
        if drop_first {
            assert!(
                dropped!(m.group, |g| g.prepare_send(
                    &env,
                    &mut self.rng,
                    unsigned.clone(),
                    signature.clone(),
                    0
                )),
                "framed data does not prepare"
            );
        }
        let sent = m
            .group
            .send(&env, &mut self.rng, unsigned, signature, 0)
            .unwrap_or_else(|e| panic!("{}: cannot send framed data: {e}", show(&m.name)));
        m.persist(&sent.changes);
        let epoch = m.group.state().epoch();
        let kind = Kind::App {
            leaf: m.group.own_leaf(),
            generation: sent.generation.expect("a PrivateMessage has a generation"),
            data,
        };
        self.enqueue(Some(i), epoch, &Arc::new(sent.message), &kind);
    }

    /// Delivers to member `i` as `how` says.
    fn deliver_by(&mut self, i: usize, how: Delivery, drop_first: bool) {
        let m = &mut self.members[i];
        let apps: Vec<usize> = (0..m.inbox.len())
            .filter(|&k| matches!(m.inbox[k].kind, Kind::App { .. }))
            .collect();
        let nth = |k: u8, n: usize| (n > 0).then(|| usize::from(k) % n);
        match how {
            Delivery::Next if !m.inbox.is_empty() => {
                let envelope = m.inbox.remove(0);
                self.deliver(i, envelope, false, drop_first);
            }
            Delivery::Handshake => {
                if let Some(k) = m
                    .inbox
                    .iter()
                    .position(|e| !matches!(e.kind, Kind::App { .. }))
                {
                    let envelope = m.inbox.remove(k);
                    self.deliver(i, envelope, false, drop_first);
                }
            }
            Delivery::App(k) => {
                if let Some(k) = nth(k, apps.len()) {
                    let envelope = m.inbox.remove(apps[k]);
                    self.deliver(i, envelope, false, drop_first);
                }
            }
            Delivery::Duplicate(k) => {
                let Some(k) = nth(k, m.read.len()) else {
                    return;
                };
                let envelope = m.read[k].clone();
                if !matches!(envelope.kind, Kind::App { .. }) {
                    if envelope.epoch == m.group.state().epoch() {
                        // A proposal of the epoch again: whether a member
                        // reads it twice is its own business.
                        return;
                    }
                    // The DS's hub refuses a stale handshake too.
                    if let Some(hub) = &self.hub {
                        let before = hub.group.clone();
                        assert!(
                            hub.group
                                .validate(&self.env(), &envelope.message, None)
                                .is_err(),
                            "the hub takes a handshake of epoch {} again in epoch {}",
                            envelope.epoch,
                            self.epoch
                        );
                        assert!(hub.group == before, "validation changed the hub");
                    }
                }
                self.deliver(i, envelope, true, drop_first);
            }
            Delivery::Drop(k) => {
                if let Some(k) = nth(k, apps.len()) {
                    m.inbox.remove(apps[k]);
                }
            }
            Delivery::Next => {}
        }
    }

    /// Delivers `envelope` to member `i`, a duplicate of one it read if
    /// `again`, and checks the outcome against the model.
    fn deliver(&mut self, i: usize, envelope: Envelope, again: bool, drop_first: bool) {
        /// What the model expects of a delivery.
        #[derive(Debug, PartialEq, Eq)]
        enum Expect {
            /// Refused, without a change.
            Refused,
            /// Read as the application data sent.
            App,
            /// Cached as a proposal.
            Proposal,
            /// Applied as a commit.
            Commit,
            /// The commit that removes the member.
            Removed,
            /// Read as the application data sent, or refused because its
            /// epoch outlived [`PAST_EPOCH_AGE`]: the model knows the
            /// epoch's end only within the time between making a commit
            /// and following it.
            AppOrRefused,
        }
        let env = self.env();
        let m = &mut self.members[i];
        let current = m.group.state().epoch();
        let expect = match &envelope.kind {
            Kind::App { .. } if envelope.epoch > current => {
                // Not yet readable: the DS tries again later.
                m.inbox.push(envelope.clone());
                Expect::Refused
            }
            Kind::App { .. }
                if again
                    || current - envelope.epoch > u64::from(PAST_EPOCHS)
                    || m.skipped
                        .iter()
                        .any(|&(a, b)| (a..=b).contains(&envelope.epoch)) =>
            {
                Expect::Refused
            }
            Kind::App { .. } => {
                // RFC 9420 leaves the age bound to the application: a past
                // epoch that outlived it, and every one before it, is
                // refused (`Policy::past_epoch_max_age`).
                let now = self.now;
                let outlived = |t: u64| now.saturating_sub(t) > PAST_EPOCH_AGE;
                let ends = m.ended.range(envelope.epoch..current).map(|(_, t)| *t);
                if ends.clone().any(|(_, latest)| outlived(latest)) {
                    self.coverage.aged += 1;
                    Expect::Refused
                } else if ends.clone().any(|(earliest, _)| outlived(earliest)) {
                    Expect::AppOrRefused
                } else {
                    Expect::App
                }
            }
            _ if envelope.epoch > current => panic!(
                "{}: in epoch {current}, handed a handshake of epoch {}",
                show(&m.name),
                envelope.epoch
            ),
            // The committer merged before the echo: the epoch's
            // handshakes still queued are stale.
            _ if envelope.epoch < current => Expect::Refused,
            Kind::Proposal => Expect::Proposal,
            Kind::Commit if m.removed_in == Some(current) => Expect::Removed,
            Kind::Commit => Expect::Commit,
        };
        if drop_first {
            let prepared = dropped!(m.group, |g| g.prepare_process(
                &env,
                &envelope.message,
                psks()
            ));
            assert!(
                expect == Expect::AppOrRefused || prepared == (expect != Expect::Refused),
                "{}: preparing {:?} of epoch {} in epoch {current}",
                show(&m.name),
                envelope.kind,
                envelope.epoch
            );
        }
        let before = matches!(expect, Expect::Refused | Expect::AppOrRefused)
            .then(|| m.group.state().clone());
        let result = m.group.process(&env, &envelope.message, psks());
        let (received, changes) = match (result, &expect) {
            (Err(_), Expect::Refused | Expect::AppOrRefused) => {
                assert!(
                    before.is_some_and(|b| b == *m.group.state()),
                    "{}: a refused message changed the group",
                    show(&m.name)
                );
                self.coverage.refused += 1;
                return;
            }
            (Err(e), _) => panic!(
                "{}: in epoch {current}, refuses {:?} of epoch {}, expected {expect:?}: {e}",
                show(&m.name),
                envelope.kind,
                envelope.epoch
            ),
            (Ok((received, changes)), _) => (received, changes),
        };
        match (&expect, &received, &envelope.kind) {
            (
                Expect::App | Expect::AppOrRefused,
                Received::Application {
                    epoch,
                    sender,
                    generation,
                    data,
                    ..
                },
                Kind::App {
                    leaf,
                    generation: sent,
                    data: want,
                },
            ) => {
                assert_eq!(
                    (*epoch, *sender, *generation, data),
                    (envelope.epoch, *leaf, Some(*sent), want),
                    "{}: reads application data otherwise than it was sent",
                    show(&m.name)
                );
                if *epoch < current {
                    self.coverage.late += 1;
                }
                m.read.push(envelope.clone());
            }
            (Expect::Proposal, Received::Proposal { .. }, _) => m.read.push(envelope.clone()),
            (Expect::Commit, Received::Commit { epoch, reinit, .. }, _) => {
                assert_eq!(
                    *epoch,
                    current + 1,
                    "{}: a commit skips epochs",
                    show(&m.name)
                );
                m.reinit = reinit.is_some();
                m.read.push(envelope.clone());
                let mut earliest = self.now;
                if let Some((echo, made)) = m.echo.take()
                    && Arc::ptr_eq(&echo, &envelope.message)
                {
                    earliest = made;
                    self.coverage.echoes += 1;
                }
                m.ended.insert(current, (earliest, self.now));
            }
            (Expect::Removed, Received::Removed { .. }, _) => {
                // The removed member's transaction is the group's
                // deletion, bound to the version it was read at, so a
                // stale copy cannot delete a group rejoined since.
                assert!(
                    changes.replace
                        && changes.put.is_empty()
                        && changes.erase.is_empty()
                        && changes.base_version.is_some(),
                    "removal is not a versioned deletion"
                );
                self.members.remove(i);
                self.coverage.removed += 1;
                return;
            }
            _ => panic!(
                "{}: in epoch {current}, reads {:?} of epoch {} as {received:?}, expected {expect:?}",
                show(&m.name),
                envelope.kind,
                envelope.epoch
            ),
        }
        m.persist(&changes);
    }

    /// Delivers every queued message, in order, to every member.
    fn flush(&mut self) {
        let mut i = 0;
        while i < self.members.len() {
            let name = self.members[i].name.clone();
            while !self.members[i].inbox.is_empty() {
                let envelope = self.members[i].inbox.remove(0);
                self.deliver(i, envelope, false, false);
                if self.members.get(i).is_none_or(|m| m.name != name) {
                    break;
                }
            }
            if self.members.get(i).is_some_and(|m| m.name == name) {
                i += 1;
            }
        }
    }

    /// Restarts member `i`, or the hub for `i` one past the members, from
    /// its persisted parts.
    fn reload(&mut self, i: usize) {
        if let Some(m) = self.members.get_mut(i) {
            m.group = assert_reloads(&m.group, &m.store, &m.name);
            if let Some(outbox) = &mut m.outbox {
                outbox.staged = None;
            }
        } else if let Some(hub) = &mut self.hub {
            let rebuilt =
                HubGroup::from_parts(hub.store.iter().map(|(k, v)| (k, v.as_slice())), registry())
                    .unwrap_or_else(|e| panic!("the hub's parts do not load: {e}"));
            assert!(
                rebuilt == hub.group,
                "the hub rebuilt from its parts differs"
            );
            hub.group = rebuilt;
        }
    }

    /// A new client joins by external commit from member `by`'s GroupInfo,
    /// or the member `resync` names rejoins, replacing its leaf, and
    /// adopts its old group's past epochs if it says so. With
    /// `self_removes`, the commit includes the SelfRemoves the DS holds.
    fn external(&mut self, resync: Option<(usize, bool)>, by: usize, self_removes: bool) {
        let env = self.env();
        let signer = &self.members[by];
        let group_info: GroupInfo = drive(
            signer
                .group
                .frame_group_info(&env, emls::group::RatchetTreeExtension::Included)
                .expect("frames"),
            &env,
            &mut self.rng,
            &KeySigner {
                ops: ops(),
                key: &signer.sig,
            },
        )
        .expect("signs");
        let (name, sig, public, old) = match resync {
            Some((who, _)) => {
                let m = &self.members[who];
                if m.removed_in.is_some() {
                    return;
                }
                let Some(old) = leaf_of(signer.group.state().tree(), &m.name) else {
                    return;
                };
                (m.name.clone(), m.sig.clone(), m.public.clone(), Some(old))
            }
            None if self.members.len() + self.joiners.len() < MAX_MEMBERS => {
                let (name, sig, public) = self.client();
                (name, sig, public, None)
            }
            None => return,
        };
        let pending = if self_removes && group_info.group_context.epoch == self.epoch {
            self.self_removes.iter().map(|m| (**m).clone()).collect()
        } else {
            Vec::new()
        };
        let params = ExternalJoinParams {
            credential: credential(&name),
            signature_key: public.clone(),
            capabilities: capabilities(),
            leaf_extensions: Extensions::default(),
            resync: old,
            authenticated_data: Vec::new(),
            policy: policy(),
            pending,
            psks: Vec::new(),
            encryption_key_seed: None,
            first_path_secret: None,
            external_init: None,
            proposals: Vec::new(),
        };
        let Ok(step) = Group::join_external(&env, &mut self.rng, &group_info, None, params, psks())
        else {
            return;
        };
        let joined = drive(
            step,
            &env,
            &mut self.rng,
            &KeySigner {
                ops: ops(),
                key: &sig,
            },
        )
        .unwrap_or_else(|e| panic!("{}: an honest external join fails: {e}", show(&name)));
        let epoch = group_info.group_context.epoch;
        if !self.takes(epoch) {
            self.coverage.lost += 1;
            return;
        }
        if let Some(verdict) = self.hub_takes(&joined.message, None, false) {
            assert!(
                matches!(verdict, Verdict::Commit { epoch: e, .. } if e == epoch + 1),
                "the hub reads an external commit as {verdict:?}"
            );
        }
        let record = Record::of(&joined.group);
        assert!(
            record.roster.contains(&name),
            "{}: an external commit leaves the joiner out",
            show(&name)
        );
        let message = Arc::new(joined.message);
        self.advance(resync.map(|(who, _)| who), epoch, &message, record, false);
        self.coverage.external += 1;
        let mut member = Member {
            name,
            sig,
            public,
            group: joined.group,
            store: BTreeMap::new(),
            inbox: Vec::new(),
            read: Vec::new(),
            joined: self.epoch,
            removed_in: None,
            reinit: false,
            outbox: None,
            echo: None,
            ended: BTreeMap::new(),
            skipped: Vec::new(),
        };
        member.persist(&joined.changes);
        match resync {
            Some((who, true)) => {
                let old = std::mem::replace(&mut self.members[who], member);
                self.adopt(who, old);
            }
            Some((who, false)) => self.members[who] = member,
            None => self.members.push(member),
        }
        self.joiners.clear();
    }

    /// Has member `i`, just rejoined, adopt the past epochs of `old`, its
    /// member before, and keeps the application data queued for it in
    /// them.
    fn adopt(&mut self, i: usize, old: Member) {
        let env = self.env();
        let m = &mut self.members[i];
        let last = old.group.state().epoch();
        let changes = m
            .group
            .adopt_past_epochs(&env, old.group)
            .unwrap_or_else(|e| panic!("{}: cannot adopt its past epochs: {e}", show(&m.name)));
        m.persist(&changes);
        m.joined = old.joined;
        self.coverage.adopted += 1;
        m.ended = old.ended;
        m.ended.insert(last, (self.now, self.now));
        // The epochs between its old group's and the rejoin.
        let first_new = m.group.state().epoch();
        m.skipped = old.skipped;
        if last + 1 < first_new {
            m.skipped.push((last + 1, first_new - 1));
        }
        m.read = old.read;
        m.inbox = old
            .inbox
            .into_iter()
            .filter(|e| matches!(e.kind, Kind::App { .. }))
            .collect();
    }

    /// Checks that every member agrees with its epoch's record, and the
    /// hub with the DS's.
    fn check(&self) {
        for m in &self.members {
            let epoch = m.group.state().epoch();
            assert!(
                epoch <= self.epoch,
                "{}: in epoch {epoch}, past the DS's {}",
                show(&m.name),
                self.epoch
            );
            let record = self.records.get(&epoch).unwrap_or_else(|| {
                panic!("{}: in epoch {epoch}, which no commit began", show(&m.name))
            });
            let state = m.group.state();
            let who = show(&m.name);
            assert!(
                *state.context() == record.context,
                "{who}: the group context of epoch {epoch} differs"
            );
            assert!(
                *state.tree() == record.tree,
                "{who}: the tree of epoch {epoch} differs"
            );
            assert!(
                m.group.epoch_authenticator() == record.authenticator,
                "{who}: the epoch authenticator of epoch {epoch} differs"
            );
            assert!(
                export(&m.group) == record.export,
                "{who}: the exported secret of epoch {epoch} differs"
            );
            let own = state.tree().leaf(m.group.own_leaf()).map(identity);
            assert_eq!(
                own,
                Some(m.name.as_slice()),
                "{who}: its own leaf is another's"
            );
        }
        if let Some(hub) = &self.hub {
            let state = hub.group.state();
            let record = &self.records[&self.epoch];
            assert_eq!(
                state.epoch(),
                self.epoch,
                "the hub is not in the DS's epoch"
            );
            assert!(
                *state.context() == record.context,
                "the hub's group context differs"
            );
            assert!(*state.tree() == record.tree, "the hub's tree differs");
        }
    }

    /// Checks the end state, once every message is delivered: every
    /// member is in the DS's epoch, the group holds exactly the members,
    /// and everyone reloads from its parts.
    fn finish(&mut self) {
        self.check();
        let record = &self.records[&self.epoch];
        let names: BTreeSet<Vec<u8>> = self.members.iter().map(|m| m.name.clone()).collect();
        assert!(
            names == record.roster,
            "the members are {names:?}, the group's {:?}",
            record.roster
        );
        for i in 0..=self.members.len() {
            if let Some(m) = self.members.get(i) {
                assert_eq!(
                    m.group.state().epoch(),
                    self.epoch,
                    "{}: left behind",
                    show(&m.name)
                );
            }
            self.reload(i);
        }
        self.coverage.hub = self.hub.is_some();
    }
}

/// A second copy of `group`, rebuilt from its own parts; `Group` is not
/// `Clone`, since a copy that sends reuses the original's keys.
fn copy(env: &Env<'_>, group: &Group) -> Group {
    let parts = group.state().to_parts().expect("a group's state encodes");
    Group::from_parts(
        parts.put.iter().map(|(k, v)| (k, v.as_slice())),
        env.registry,
    )
    .expect("a group's own parts rebuild it")
}
