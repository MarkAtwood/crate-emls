# emls threat model

Status: written 2026-12-09 against commit `62c4c8a`, from the code and
tests at that commit, and kept current with the fixes since: it was last
checked as a whole on 2026-12-11. emls is pre-release and has not been audited. Where
this document says emls defends against something, it names the mechanism
and the file, and the test that enforces it where one exists. Paths are
relative to the repository root; test paths without a crate are under
`crates/emls/tests/`.

The structure follows RFC 9420 §16 (Security Considerations) where it
applies. RFC 9750 (the MLS architecture) is cited for the delivery and
authentication services.

## Contents

1. Scope and assets
2. Trust boundaries and the division of responsibility
3. Adversaries
4. Persistence-specific threats
5. Non-goals
6. Known limitations and open issues
7. Assurance evidence

## 1. Scope and assets

### 1.1 Crates in scope

| Crate | In scope because |
|---|---|
| `emls-codec` | Parses every byte that arrives from the network or the store |
| `emls-crypto` | Defines the traits through which all cryptography and randomness enter; holds the zeroizing secret types (`src/secret.rs`) |
| `emls-crypto-rustcrypto` | The one backend shipped: the seven RFC 9420 suites, 0x0001 to 0x0007 (0x0004 and 0x0006, X448 and Ed448, on RustCrypto prerelease crates, with the default `curve448` feature), and with the default `pq` feature the eleven suites of draft-ietf-mls-pq-ciphersuites-09 |
| `emls` | The protocol core: framing, ratchet tree, TreeKEM, key schedule, secret tree, the validation engine (`src/engine.rs`), the member (`Group`) and hub (`HubGroup`) roles |
| `emls-driver` | Optional; turns the core’s `Changes` into one atomic `Store::write` per operation and orders writes before sends |

Add-on crates are in scope only to the extent that they register handlers
that the core runs: `emls-extensions` (SelfRemove, safe AAD, exporter tree,
last-resort KeyPackages), `emls-semiprivate` (a wire format a hub can read),
`emls-targeted`, `emls-ratchet-tree-options`, `emls-x509` and
`emls-didwebvh` (credential handlers that call a caller-supplied verifier),
and `emls-tree-health` (read-only measures). `emls-didwebvh-verify` and
`emls-test-vectors` are not published. `bindings/uniffi` (Kotlin), `interop/`
and `bench/` are outside the scope of `SECURITY.md`; the bindings’ security
gaps are listed in §6.

### 1.2 Assets

| Asset | Where it lives | Who holds it |
|---|---|---|
| Epoch secrets: `init_secret` and `external_secret` (current epoch only), `sender_data_secret`, `membership_key`, `exporter_secret`, `resumption_psk`, `epoch_authenticator` | `EpochKeys`, `crates/emls/src/state.rs`; stored as the `Epoch(e)` part | emls in memory; the caller’s store at rest |
| The secret tree and sender ratchets, with kept out-of-order keys | `crates/emls/src/secret_tree.rs`; `SecretTreeNode(e, n)` and `Ratchet(e, leaf, kind)` parts | as above |
| HPKE private keys of the member’s leaf and direct path | `PrivateTree`, `crates/emls/src/treekem.rs`; `PrivatePath(n)` parts | as above |
| Signature private keys | The caller’s signer (`step::Signer`, `emls_driver::AsyncSigner`), an HSM or remote service | Never emls: the core returns a `SignRequest` and verifies what comes back (`crates/emls/src/step.rs`) |
| KeyPackage private keys (init key, leaf key) | Returned to the caller by `key_package` creation; passed back into `Group::join` | The caller’s store (design §5.4) |
| PSKs: external, resumption, application | External ones through the caller’s `PskStore`; resumption PSKs in the retained `EpochKeys` | Caller, and emls for resumption |
| Exported secrets | Derived on request (`Group::export`, `export_in`, `safe_export`) | The caller once returned |
| A staged commit’s path seed, and the key of an own encrypted commit | `UnmergedCommit` part (`state.rs`): `PathSeed` and `Echo::Key` | emls until the epoch ends |
| Group membership integrity | Ratchet tree, tree hash, parent hashes, transcript hashes, confirmation tag | Shared by all members |
| Message confidentiality and authenticity | PrivateMessage AEAD and signatures; PublicMessage membership tag and signatures | Shared by all members |

## 2. Trust boundaries and the division of responsibility

The core is sans-IO: it reads no clock, no environment and no global, does
no I/O, holds no locks and never persists (design §9). Everything it needs
crosses a boundary as an argument, so each argument is a trust assumption.

| Supplied by the caller | emls assumes | If it misbehaves |
|---|---|---|
| `CryptoProvider` / `SuiteOps` (`emls-crypto`) | Correct, side-channel-safe primitives for the suite | See §2.5: emls cannot detect a wrong primitive |
| `RandomSource` | Cryptographically secure bytes, never repeating | See §2.1 |
| `Env::now` | The real time, in seconds since the Unix epoch | See §2.4 |
| The store (whatever applies `Changes`; `emls_driver::Store`) | Applies each `Changes` atomically, deletes erased parts, and never serves an older state | See §2.2 and §4 |
| The signer | Signs with the private key of the member’s leaf | See §2.3 |
| Credential validation | Decides which identities may hold which keys | See §2.6 |
| Input size | Bounds the size of a message before it is decoded | §3.7 |

### 2.1 A broken random source

The core draws randomness only from the caller’s `RandomSource`; the
backend draws none of its own (`emls-crypto-rustcrypto/src/lib.rs`
module docs). `CryptoRngSource` adapts only a generator `rand_core`
marks cryptographic (`TryCryptoRng`), so a fast simulation generator
does not type-check; a seeded one still does. The draws are:

| Use | Where | Effect of predictable or repeated output |
|---|---|---|
| A commit’s leaf secret and first path secret | `treekem.rs` (`new_path`) | The commit secret, and so the new epoch, is known to the attacker: no PCS, no confidentiality for the epoch |
| HPKE encapsulation (path secrets, Welcome, external init) | `SuiteOps::hpke_seal` takes the `rng` | Path secrets and joiner secrets recoverable |
| The first epoch secret of a new group | `group/send.rs` (`create`) | The group’s first epoch is known |
| KeyPackage init and leaf key material | `key_package.rs` | The joiner’s Welcome is readable |
| PrivateMessage `reuse_guard` (RFC 9420 §6.3.1) | `protect.rs` | Loses the defence against nonce reuse after a state rollback (§4.2) |
| PSK nonces, GREASE values | `group/send.rs`, `grease.rs` | Minor |

A source that reports failure is propagated as `CryptoError::Randomness` and
the operation has no effect (`emls-crypto-rustcrypto` test
`failing_randomness_is_reported`). A source that returns bad bytes without
failing cannot be detected, and destroys confidentiality and PCS for every
epoch it contributes to. Signing takes no `rng` (`SuiteOps::sign`), so a bad
source does not leak signature keys through emls; what the caller’s own
signer does is outside emls.

### 2.2 A store that loses, reorders or rolls back writes

The design assumes a store that applies each `Changes` as one transaction
(`emls_driver::Store` docs, `crates/emls-driver/src/lib.rs`):

- **Two-phase operations.** Every operation that receives or sends a
  message has a `prepare_*` form returning a `Transaction` (`state.rs`
  module docs): persist `changes()`, then `apply()`, infallibly; dropping it
  leaves the group unchanged. Tests: `transactions.rs`
  (`member_transactions_apply_or_leave_the_group_unchanged`,
  `hub_transactions_apply_or_leave_the_group_unchanged`).
- **Nothing is written for a refused message.** `minimal_writes.rs`
  (`refused_message_writes_nothing`).
- **The driver writes before it releases a message**, and leaves the group
  in memory unchanged if the write fails (`driver.rs`,
  `driver_persists_each_operation_once`, with a fault-injecting store).
- **Erases are mandatory.** `Changes` is `#[must_use]` and documented as
  required for forward secrecy; a whole-state `Changes` (create, join)
  sets `replace` so parts of an earlier membership are deleted in the same
  transaction (`docs/audit/ordering-emls.md` #3).

What emls cannot defend against:

- **A store that is not atomic** can persist a used ratchet without the
  application’s record of the message, or the reverse. The UniFFI writer
  contract adds an `event` to each write for this reason
  (`bindings/uniffi/README.md`, Persistence contract).
  `emls_driver::Store::write` gets an `Event` for the same purpose. A
  store that ignores it delivers each message at most once: a crash
  between the driver's write and the application's loses the message.
- **Concurrent operations on one group.** Two overlapping operations
  both start from the same state, and the second write would undo the
  first: a used ratchet key comes back as unused, and the next message
  reuses its key and nonce (RFC 9420 §9.1). Every write names the
  version it was made over (`Changes::base_version`) and writes the next
  one (`PartKey::Version`); a store written by more than one task must
  refuse a write over another version in the same transaction, and the
  stale operation then fails before its message is released
  (`emls-driver/src/lib.rs`, “One task per group”;
  `docs/audit/ordering-emls.md` #6). `MemoryStore` checks it. A store
  that skips the check is safe only if the caller runs one task per
  group; emls cannot observe which.
- **A store that does not delete erased parts** keeps secrets that forward
  secrecy requires gone. emls cannot observe this.
- **Rollback**: §4.2.

### 2.3 A signer with the wrong key

Signing is a step (`step.rs`): an operation returns
`Step::NeedSignature(SignRequest, pending)` and resumes with the signature.
Every signature the caller returns is verified, with the check receivers
will make and the key they will use, before anything it signed takes
effect (`step::verify_own`). A failure is `Error::Signer` (`error.rs`),
distinct from `Check` errors about peers’ data, and the group is unchanged.
There is no opt-out (design §4).

| Signed object | Key checked against | Test (`own_signatures.rs` unless noted) |
|---|---|---|
| Commit FramedContent and its GroupInfo | The committer’s leaf key | `commit_signatures_are_verified`, `commit_signed_by_the_wrong_key_is_refused` |
| A published GroupInfo, `frame_group_info` | The signer’s leaf key | `published_group_info_signature_is_verified` |
| Application data, proposals, Update proposals (`prepare_send`) | The member’s leaf key, over the exact bytes signed | `sent_message_signatures_are_verified`, `refuses_wrong_send` |
| A new leaf (Update, commit path, creator’s leaf) | The key the leaf carries | `update_leaf_signature_is_verified`, `creator_leaf_signature_is_verified` |
| KeyPackages | The key the leaf carries | `key_package_signatures_are_verified`; `key_package.rs` `bad_signer_is_caught` |
| External commits | The joiner’s new leaf key | `external_join_signatures_are_verified` |
| A hub’s external proposal | The key `external_senders` lists | `hub_proposal_signature_is_verified` |

Without this, a signer holding the wrong key (an HSM mid-rotation, a
misconfigured remote signer) yields a commit every receiver refuses, and a
committer that merges it forks from the group.

For application messages only, a signer that reports its public key gets
a cheaper check: emls compares that key with the leaf's signature key
instead of verifying the signature. The trade-off: it still catches a
signer holding the wrong key, but not one that returns an invalid
signature under the right key. Such a message is refused by every
receiver but cannot fork the group. Update proposals, commits, GroupInfos,
KeyPackages and leaf nodes are always fully verified, also for an
in-process signer, which guards against a faulty signature leaving the
process.

### 2.4 A lying clock

`Env::now` is used for two things in the core. It checks the `lifetime`
of KeyPackage-sourced leaves under `LifetimePolicy::Enforce`
(`tree/validate.rs` `verify_leaf_node`; `engine.rs` for proposals and
commits; `key_package.rs` for KeyPackages); the bound on a leaf's total
lifetime, `Policy::max_leaf_lifetime`, does not depend on the clock. And
it records when each past epoch ended, for `Policy::past_epoch_max_age`.
By default retention is counted in epochs and generations, not time
(§3.5), so the clock does not affect forward secrecy; with an age bound
set, a clock that is behind keeps past epochs longer than meant.

- A clock that is behind accepts expired leaves; one that is ahead refuses
  valid ones. Members whose clocks disagree may disagree about a commit;
  the one that refuses it stays in the old epoch and must rejoin.
- `LifetimePolicy::Skip` turns the check off.
- emls does not check the lifetimes of the tree it joins (RFC 9420 §7.3
  makes this RECOMMENDED, not required; recorded in `interop/README.md`).
- Credential checks get the same time: `ExtensionHandler::validate_leaf`
  and `validate_successor`, `emls_x509::ChainVerifier` and
  `emls_extensions::multi::BindingValidator` receive a `LeafCheck` with
  the caller’s `Env::now` and why the leaf is checked (`LeafOrigin`), so
  a certificate’s expiry needs no clock in the verifier, and members that
  check one leaf at different times may disagree about it as about a
  lifetime. Epoch checks (`ExtensionHandler::validate_epoch`, given an
  `EpochCheck`) get the same time, so `emls_didwebvh::LogVerifier::verify_at`
  is given it on every path; the bundled did:webvh verifier has no rule
  about time.

### 2.5 A backend bug

The core trusts `SuiteOps` completely: a `verify` that accepts everything
removes all authentication, and an AEAD or HPKE bug removes
confidentiality. emls cannot detect this. Mitigations are evidence, not
mechanism: the MLS working group’s `crypto-basics.json` and the protocol
vectors run against the backend (§7.1); the post-quantum KEMs and
signatures are checked against NIST ACVP vectors
(`emls-crypto-rustcrypto/src/acvp.rs`) and draft-ietf-hpke-pq vectors
(`src/pq_vectors.rs`); and interop with seven implementations would expose
most functional deviations. The backend’s primitives are RustCrypto crates
and `hpke`, whose own correctness and side-channel behaviour emls inherits.

### 2.6 Credential validation and identity

Identity is the application’s job (RFC 9420 §5.3.1; RFC 9750). The core
checks that a leaf’s credential type is listed in its capabilities and
supported by every member, and that signatures verify with the leaf’s key
(`tree/validate.rs`). It does not decide whether a credential names who it
claims to. Hooks, on `registry::ExtensionHandler`, registered per
credential type with `Registry::register_credential_handler`:

- `validate_leaf`: every leaf the member or hub validates, with a
  `LeafCheck`: the caller’s time and the leaf’s origin (a KeyPackage on
  its own, an Add, an Update, a member’s or an external commit, a tree
  joined or observed, a new group);
- `validate_successor`: a leaf replacing another, by Update, commit
  path, or the path of an external commit that removes the old leaf
  (RFC 9420 §5.3.1, §12.4.3.2), with the new leaf’s `LeafCheck`;
- `validate_epoch`: each settled epoch, with where it came from
  (`EpochSource`): created, received as it is by a joiner or an
  observing hub, or produced by a commit, with the commit and so the
  previous epoch’s extensions.

A `did_webvh` credential authenticates only its log's SCID. The DID's
domain and path are the controller's claim: verification is offline,
with no fetch from the domain, so anyone can make a log naming any domain.
An application must match the SCID against one it trusts for the user
before showing the DID (`VerifiedLog::did`) as the user's name.

`emls-x509` implements them over a caller-supplied `ChainVerifier`
(`verify`, `successor`), and `emls-didwebvh` over a `LogVerifier`. With no
handler registered, every `basic` credential is accepted, and so is any
credential type no handler is registered for: the application must then
authenticate members some other way. One identity rule holds without a
handler: `Registry::new` refuses a successor whose `basic` identity
differs from the old leaf’s, or whose credential type differs unless a
handler vouches for the change (`accepts_credential_type_change`), with
`Check::IdentityChanged`; same-type changes of other credential types are
left to their handlers. `Registry::allow_identity_changes` lifts the rule
for applications that let members rename themselves (§3.3). All members must reach the same
verdicts, or a commit one accepts and another refuses splits the group
(`emls-x509` crate docs). A compromised authentication service can bind any
key to any identity (RFC 9420 §16.10); emls offers no transparency
mechanism.

## 3. Adversaries

### 3.1 Network attacker and malicious delivery service

MLS protects confidentiality and integrity against the delivery service
(DS), but not availability or agreement (RFC 9420 §16.9, RFC 9750 §5).

| Attack | What emls does | Mechanism and test |
|---|---|---|
| Modify a message | Refused, no effect | AEAD, membership tag and signature; MAC tags compared with `subtle` (`protect.rs`, `welcome.rs`). `corruption.rs` property test: any changed byte of a valid message is refused and the member is unchanged |
| Replay an application message | Refused | A used generation’s key is erased: `SecretTreeError::GenerationConsumed`. `secret_tree.rs` `lookup_is_transactional_and_keys_are_single_use`; `late_messages.rs` `late_application_message_is_decrypted_once` |
| Feed a member a message that names its own leaf | Reported as the member’s own copy, no effect | Its key was consumed when it was sent, so nothing is decrypted or verified and the group does not change: `Received::OwnMessage`. Every member of the epoch can read and write the sender data, so this is not evidence of what the member sent. `own_message.rs` |
| Replay a proposal in its epoch | Idempotent | Cached by reference; cache cleared every epoch (`ordering-emls.md`) |
| Replay a commit, or a handshake from another epoch | Refused and classified | `Check::FutureEpoch`, `PastEpoch`, `DuplicateCommit`, `ConflictingCommit`; `epoch_order.rs` `messages_from_other_epochs_are_classified`; `late_messages.rs` `late_handshake_is_refused` |
| Replay a Welcome | The driver refuses to overwrite a stored group (`DriverError::AlreadyExists`, `driver.rs`); with the core alone the caller must check | The KeyPackage was deleted after the first join (§3.3) |
| Reorder application messages | Tolerated within `RatchetConfig::out_of_order_tolerance` (default 5) and `maximum_forward_distance` (default 1000) | `secret_tree.rs` `out_of_order_window` |
| Delay messages past an epoch change | Opened while the epoch is retained (`Policy::past_epochs`, default 2), verified with the sender’s key in that epoch | `late_messages.rs` `late_message_is_verified_against_its_epoch`, `message_beyond_retention_is_refused` |
| Deliver a commit before its proposals | The commit is refused naming the missing references (`Group::missing_proposals`) | `epoch_order.rs` `a_commit_can_overtake_its_proposals` |
| Send different commits to different members (fork, split view) | Not prevented. A member that later sees the other commit gets `Check::ConflictingCommit`, authenticated with the past epoch’s keys; members can compare `epoch_authenticator` out of band | `epoch_order.rs` |
| Withhold commits or messages, or block a member | Not prevented. Each application message reports its sender's generation (`Received::Application`), from which an application can see gaps; noticing loss and acting on it is the application’s | RFC 9420 §16.9 |
| Starve a committer (always pick another commit) | Not prevented | RFC 9420 §14 |
| Suppress a compromised member’s healing commits | Not prevented; defeats PCS when combined with a state compromise | RFC 9420 §16.9 |

### 3.2 Malicious insider member

A member holds the group’s secrets and can read and send anything in the
epochs it belongs to. emls limits what it can do beyond that:

- **Invalid commits** are refused by every rule of RFC 9420 §12.2 and
  §12.4.2 in one engine (`engine.rs`), with named `Check` variants. Tree
  integrity (parent hashes, unmerged leaves, key uniqueness, §7.9.2,
  §16.7) is checked by `PublicTree::validate` (`tree/validate.rs`); tests
  in `ratchet_tree_checks.rs` (`tampered_parent_hash_is_rejected`,
  `duplicate_signature_key_is_rejected`, `duplicate_encryption_key_is_rejected`,
  `bad_unmerged_leaves_are_rejected`).
- **Fragmentation** (§16.12): a member that encrypts wrong path secrets
  to part of the tree. Members that decrypt a mismatched secret refuse the
  commit (`Check::PathKeyMismatch` and the treekem checks); members who
  cannot see the fault accept it. MLS has no built-in acknowledgement;
  emls adds none.
- **Resource exhaustion**: a generation far ahead is refused beyond
  `maximum_forward_distance` (§15.3); cached proposals per epoch are capped
  by `Policy::max_cached_proposals` (default 256; `proposal_admission.rs`
  `the_cache_is_bounded`, `hub.rs` `the_hub_bounds_its_proposal_cache`);
  ratchet arithmetic is checked.
- **Sending its own message twice under one generation** is refused by
  receivers as consumed.
- **Authorization** (who may add or remove whom) is application policy
  (§16.11). emls enforces none of its own, but runs the application's
  `CommitPolicy` (`Registry::set_commit_policy`) on every proposal with
  its sender and on every commit with its committer, at members and
  hubs, and refuses what it refuses (`Check::CommitPolicy`). Every member
  must hold the same policy: one that refuses a commit others accept
  splits the group.
- **Leaf impersonation across epochs**: late messages are verified with
  the sender’s key in their own epoch, so a member given a departed
  member’s leaf index cannot pass as it (`late_messages.rs`;
  `ordering-emls.md` #7).

### 3.3 Malicious external joiner

- **Who can join.** Anyone holding a current GroupInfo with
  `external_pub` and a credential the registered handlers accept can join
  by external commit (§12.4.3.2). GroupInfo distribution is the first
  access control; the application's `CommitPolicy` also sees external
  commits, with the joiner as committer, and can refuse them, under the
  same rule that every member must hold the same policy.
- **Resync eviction**: an external commit may carry one Remove, by
  which the joiner removes an old leaf of its own. RFC 9420 §12.4.3.2
  requires the joiner’s new leaf to meet the criteria of an Update for
  the removed leaf. Members and hubs (`engine::process_commit_public`)
  and the joiner before sending (`join_external`) run
  `engine::check_resync_leaf`: the new leaf’s encryption key must differ
  from the removed leaf’s, and `Registry::validate_successor` must accept
  the new leaf as the removed one’s successor. So a joiner can remove
  only a member whose identity it may succeed: by default
  (`Registry::new`), one whose `basic` identity it presents, and
  otherwise whatever the handlers accept (`member_round_trip.rs`
  `a_resync_must_succeed_the_removed_leaf`; `identity_rule.rs`; engine
  test `rule_resync_leaf`). The joiner must still hold a credential the
  group accepts under that identity, so the authentication service
  bounds what remains.
- **Same-type credentials of other kinds**: the default identity rule
  compares `basic` identities and refuses a change of credential type,
  but leaves two credentials of one non-basic type to the handlers. The
  `x509`, `did_webvh` and multi-credential add-ons each judge successors
  (multi-credentials: `emls-extensions/tests/multi.rs`
  `a_multi_credential_is_replaced_only_by_its_successor`). A credential
  type an application adds must come with a handler whose
  `validate_successor` does the same, or anyone holding an acceptable
  credential of that type can resync into any holder's leaf.
- **Eviction without a rule**: an application that calls
  `Registry::allow_identity_changes` and registers no handler judging
  successors lets any joiner remove any member: anyone with a current
  GroupInfo and a credential the group accepts can resync as that
  member, whatever identity the joiner’s credential names. Such an
  application must keep GroupInfo from untrusted parties or register its
  own successor rule.
- **Self-signed Add proposals** (`new_member_proposal`) are refused unless
  `Policy::new_member_proposals` is set (default off, §12.1.8;
  `proposal_admission.rs` `new_member_proposals_need_the_policy`).
- **Forged GroupInfo or Welcome**: the joiner checks the GroupInfo
  signature with the signer’s leaf key, the tree hash, the tree
  (`PublicTree::validate`) and the confirmation tag
  (`welcome.rs`; `own_signatures.rs`; `passive_client.rs` vectors). A
  failed join does not consume the KeyPackage
  (`passive_client.rs` `failed_join_does_not_consume_the_key_package`).
- **KeyPackage reuse** (§16.8): `Joined::consumed` names the KeyPackage
  only after a successful join, and the caller deletes it; last-resort
  KeyPackages are recognized only by the exact component
  (`last_resort.rs`).

### 3.4 Removed member

After the commit that removes it, a removed member does not learn the new
epoch’s secrets: the commit’s path is encrypted to the tree without it
(§16.2). Its own processing returns `Received::Removed` and changes nothing
(`group.rs`); the driver deletes its stored parts (`emls-driver`
`process`). It still checks the commit’s PSKs before believing it is
removed (`application_psk.rs` `a_removed_member_checks_the_psks`). It keeps,
until it deletes its state, the secrets of epochs it was in, as every MLS
member does. If a removed member’s state is not deleted (the core alone,
without the driver), the caller must delete it.

### 3.5 Compromised member device

An attacker who reads a member’s memory or store learns everything that
member could decrypt while the compromised state is current (§16.6).

**Forward secrecy** depends on what is deleted:

| Knob | Default | What it keeps alive |
|---|---|---|
| `Policy::past_epochs` (`state.rs`) | 2 | For each kept past epoch: its `EpochKeys` (sender data, membership, exporter, resumption PSK, epoch authenticator), its unconsumed secret-tree nodes and ratchets, and its exporter tree. So the last two epochs’ unread messages and exported secrets remain recoverable |
| `Policy::past_epoch_max_age` (`state.rs`) | None | When set, a past epoch is erased once it ended longer ago than this, by `Env::now`, at the next commit or `Group::expire_past_epochs`, and its late messages are refused. An idle group keeps its past epochs until one of those runs |
| `RatchetConfig::out_of_order_tolerance` (`secret_tree.rs`) | 5 | Up to 5 skipped keys per sender per kept epoch |
| `RatchetConfig::maximum_forward_distance` | 1000 | Not retention: bounds work per message |

A member that rejoins by external commit may keep its former group's
past epochs with `Group::adopt_past_epochs`, under the same two bounds,
counted from the new group's epoch. The former current epoch is kept as
a past one, without its `init_secret`, its `external_secret` or the
member's private keys. Only
the member's own former group is accepted: the same group ID and suite,
earlier epochs, and the old leaf gone from the new tree.

A member that is leaving can bring forward secrecy forward to the
moment the leave is agreed rather than the moment it is committed:
`Group::forget_later_epochs` erases the current epoch's `init_secret`
and `external_secret` and every private key the member holds (its
leaf's, its direct path's, and the leaf keys of Updates it has
proposed). The epoch's message secrets stay, so the member still reads
and writes the epoch it is in and can still check the membership tag of
the PublicMessage commit that removes it, which emls reports as
`Received::Removed` without deriving the next epoch. Without those two
secrets and those keys, no commit — with a path, without one, or
external — yields the next epoch's `joiner_secret` (§8, §12.4,
§8.3). It cannot be undone: a group rebuilt from the written parts has
forgotten too (`forget_later_epochs.rs`), and every operation that
would reach another epoch then fails with `Error::Forgotten`. A
compromise after the call therefore learns nothing about the epochs the
group goes on to.

The current epoch’s `init_secret` is kept only for the current epoch
(`EpochKeys::init_secret`), and so is its `external_secret`: with a past
epoch's, the ExternalInit of the commit that ended it would give the next
epoch's init secret, and so every key of that epoch, again. Used keys are erased at once (§9.2): a sent
or received generation is removed from the ratchet part
(`secret_tree.rs` `lookup_is_transactional_and_keys_are_single_use`). Two
bounded exceptions keep a used key: a member’s own PrivateMessage commit
keeps its handshake key and nonce (`Echo::Key` in `UnmergedCommit`) so
that it can read the delivery service’s echo, and a staged commit keeps its
`PathSeed`; both are erased when the epoch ends or a competing commit wins
(`restart.rs` `competing_commit_erases_the_record`). Retention by age is
off by default: unless `Policy::past_epoch_max_age` is set, an idle group
keeps its last epochs until the next commit or a call to
`Group::expire_past_epochs`. In-memory zeroization is partial: §5.1.

**Post-compromise security** comes from a new commit with a path by the
compromised member, or an Update of its leaf that someone commits (§16.6).
emls supports both (`update_proposals.rs`), and either can also rotate
the member's signature key (`LeafChange::signature_key`,
`key_rotation.rs`). Until the member rotates, a stolen signature key lets
the attacker keep impersonating it, or resync it out by external commit
under the same identity (§16.5).

### 3.6 Malicious hub or server role

A `HubGroup` holds no secret keys (`hub.rs`). It validates PublicMessage
handshakes with the members’ engine and checks signatures, but it cannot
check membership tags or confirmation tags, and PrivateMessages are opaque
to it (module docs; fuzz target `hub`). Consequences:

- A hub is a delivery service with more knowledge: it sees the tree,
  credentials and every handshake sent as a PublicMessage. emls sends
  commits as PublicMessages by default so that a hub can follow them; that
  exposes membership changes to the DS (§16.4.3). `emls-semiprivate`
  gives the hub handshake contents by design.
- A hub listed in `external_senders` can propose Adds, Removes and
  GroupContextExtensions; members verify its signature with the listed key
  (`hub_proposal_signature_is_verified`). Who is listed is the group’s
  decision.
- An `x509` external sender is validated when it is introduced, by the
  group’s creator or by a commit that adds it to the list
  (`LeafOrigin::ExternalSender`), and again by each client that joins
  and hub that observes the group (`LeafOrigin::ReceivedExternalSender`);
  it is not checked again while it stays listed. A verifier may accept
  an expired certificate at a join, as the Kotlin bindings' built-in
  rules do, so that a group stays joinable. So a sender whose
  certificate expires, or whose key is retired or compromised, can still
  sign proposals that members accept until a commit removes it from the
  list: emls checks no revocation, and removing it is the group’s job.
- A commit with a wrong confirmation tag passes a hub but not members; the
  hub moves to an epoch the members never reach. A hub given the
  committer’s GroupInfo catches it (`corruption.rs`
  `hub_catches_a_changed_confirmation_tag_with_the_group_info`). Otherwise
  the DS must rebuild the hub from a member’s GroupInfo.
- A hub never learns message contents or epoch secrets.

### 3.7 Malformed input

- **Codec** (`emls-codec`): minimal-length varints (§2.1.2), and decoding
  never allocates more than the input’s size: a vector’s length is checked
  against the remaining input before its elements are decoded, and an
  element that consumes no bytes is refused (`emls-codec/src/lib.rs`).
  `decode_exact` refuses trailing bytes (`codec_properties.rs`
  `trailing_bytes_are_refused`). The caller must bound input size: there is
  no fixed maximum message size.
- **Tree size**: `TreeSize::MAX_LEAVES` = 2^20 (`tree/math.rs`); blank
  nodes are two words, so memory is proportional to the message
  (`ratchet_tree_checks.rs` `blank_nodes_are_small`).
- **No unsafe code**: `unsafe_code = "forbid"` in the workspace lints
  (`Cargo.toml`).
- **No panics on external input** (design §8): seven cargo-fuzz targets
  in `fuzz/fuzz_targets/` assert this. `decode` (any bytes, with canonical
  re-encoding and tree validation, and the add-ons' types), `parts`
  (loading a group from arbitrary stored parts), `process` (a member
  processing a corrupted message), `hub` (a hub validating one),
  `welcome` (joining from a corrupted Welcome), `group` (random
  multi-member histories, checked for agreement) and `didwebvh`
  (verifying a did:webvh credential's log and witnesses).
- **Unknown code points** decode and re-encode byte for byte (open
  registries), as do unknown extensions; a proposal, credential or wire
  format body of a type with no registered parser is refused as
  `Unsupported`, since it has no length prefix to skip it by.
  Signatures and hashes over received structures use the bytes as
  received (`Retained`, `emls-codec/src/retained.rs`).

## 4. Persistence-specific threats

### 4.1 Crash between stage and merge

A commit is made, staged (persisted), sent, and merged only after the DS
accepts it (§14: “The generation of Commit messages MUST NOT modify a
client’s state”). `stage` records an `UnmergedCommit` with the path seed,
and for a PrivateMessage commit consumes its handshake key, so a crash
after sending leaves a member that can follow its own commit from the echo
and never reuses the key. Every commit staged in the epoch is kept, matched
by confirmation tag, so a retry does not strand the member. Tests:
`restart.rs` (`staged_commit_survives_restart`,
`a_staged_private_commit_consumes_its_handshake_key`,
`a_retried_commit_does_not_hide_the_first`,
`unstaged_own_commit_is_refused`); `ordering-emls.md` #1 and #2. The
Welcome must be held until the commit is accepted, and stored before the
commit is sent, since after a crash the echo still completes the commit
and nothing makes the Welcome again (`CommitOutput::welcome` docs). External joins are the same shape: nothing is stored until
`ExternalJoined::changes` is written after acceptance.

### 4.2 Storage rollback

An attacker (or a careless backup restore; the UniFFI binding offers
`Group.parts()` for backups) who replaces a member’s store with an older
copy:

- **Within an epoch**: the restored ratchet reissues generations the
  member already used. RFC 9420’s `reuse_guard` XORs four random bytes
  into each PrivateMessage nonce (`protect.rs`), so with a working random
  source the probability that two messages share a nonce is about 2^-32
  per reused generation pair; with a broken one, the key and nonce repeat,
  which for AES-GCM and ChaCha20-Poly1305 reveals the XOR of the plaintexts
  and allows forgery. Receivers already consumed those generations and
  refuse the new messages, so the visible effect is lost messages.
- **Across epochs**: the member returns to an epoch the group has left;
  its commits and handshakes are refused as `PastEpoch`, and it must
  rejoin. The restored copy also holds secrets that forward secrecy had
  deleted: whoever holds the old copy already had them.
- **KeyPackages**: restoring the caller’s KeyPackage store revives a
  consumed KeyPackage’s private key, allowing a replayed Welcome to be
  joined again.

emls cannot detect a rollback: it has no monotonic counter and reads
nothing outside its arguments. Rollback protection (a monotonic counter in
trusted storage, or refusing to restore backups of live groups) is the
caller’s job.

### 4.3 What is at rest

Every part is in emls’s own versioned TLS-style encoding (`state.rs`, part
formats), not encrypted. Secret parts: `Epoch(e)`, `SecretTreeNode`,
`Ratchet`, `PrivatePath`, `ExportNode`, `UnmergedCommit` (path seed, own
commit key), `PendingUpdate` (the private leaf keys of sent Update
proposals). `Core`, `TreeNode`, `Proposal` and `GroupInfo` hold public
group data, which is still membership metadata. KeyPackage private keys and
external PSKs live in the caller’s own stores.

Encryption and integrity at rest are the caller’s job. emls treats stored
parts as trusted input: it refuses parts that do not decode or do not fit
together (fuzz target `parts`; `corruption.rs`
`store_with_an_ill_fitting_tree_is_refused`), but a store attacker who can
write well-formed parts can set any state. The encoded parts in `Changes`
are plain `Vec<u8>`, not zeroized (§5.1).

### 4.4 A migrated member’s old OpenMLS state

emls does not import OpenMLS state (`docs/design/openmls-import.md`). A
member moves by rejoining with fresh keys through a resync external
commit, which removes its old leaf (`docs/migrating-from-openmls.md`). So
the emls client and the old client share no ratchet, and no AEAD key and
nonce can be used by both. What remains:

- The old OpenMLS state still holds that client’s past epoch secrets,
  ratchets and keys. It must be deleted once the rejoin is accepted, or it
  stays as recoverable as any undeleted state (§3.5).
- If the old client keeps running, it sends in an epoch the group has
  left (refused as `PastEpoch`) or, before the resync is accepted, under
  its old leaf; neither reuses the new client’s keys.
- An import, had it been offered, would have let two clients use one
  ratchet and repeat key and nonce pairs; that is one reason it is not.
- The resync is checked as a successor of the old leaf (§3.3), so only
  a client presenting the same `basic` identity, or one the registered
  successor rules accept, can replace it; with
  `Registry::allow_identity_changes` and no rule, the safety of a
  migration rests on the GroupInfo reaching only the right client.

## 5. Non-goals

### 5.1 Constant time and zeroization

This is a deliberate project decision: emls does no work on constant-time
behaviour or zeroization beyond what its dependencies provide for free. What
that gives:

- `Secret`, `HpkePrivateKey` and `SignaturePrivateKey`
  (`emls-crypto/src/secret.rs`) are zeroized on drop (`zeroize`), compare
  in constant time (`subtle`), and do not print in `Debug`.
- `Changes`, whose encoded parts include secrets, and a Welcome's
  `GroupSecrets` and `PathSecret` print lengths, not values, in `Debug`
  (`emls/tests/debug_redaction.rs`).
- Membership tags, confirmation tags and the Welcome’s confirmation tag
  are compared with `subtle::ConstantTimeEq` (`protect.rs`, `welcome.rs`).

What it does not give: `GroupSecrets` in a Welcome (`joiner_secret`,
`path_secret`) are plain `Vec<u8>` (`messages/group_info.rs`); encoded parts
in `Changes`, decrypted plaintexts and intermediate buffers are not
zeroized; `Vec` reallocation may leave copies; and nothing prevents the
compiler or the OS (swap, core dumps) from keeping copies. Constant-time
behaviour of the primitives is that of the backend’s crates.

### 5.2 Side channels

Timing, cache, power and fault attacks on the core or the backend are out
of scope. Branches on secret data are not audited.

### 5.3 Metadata privacy beyond PrivateMessage

RFC 9420 §16.4 lists what MLS leaves visible: KeyPackages, GroupInfos, the
unencrypted part of a Welcome, PublicMessage handshakes, PrivateMessage
headers (group ID, epoch, content type) and message lengths. emls adds
nothing to hide them. Its default of PublicMessage commits (so a hub can
validate) exposes membership changes to the DS; a member can choose
PrivateMessage handshakes at the cost of hub validation. Padding is the
sender’s choice (`padding` argument of `send`, `CommitOptions::padding`):
none by default, a byte count, or a scheme that hides all but a coarse
length (`Padding::StepFunction`, `Padding::Padme`).

### 5.4 Traffic analysis

Timing, sizes and frequency of messages are out of scope (§16.4.1).

### 5.5 Delivery service availability

A DS can drop, delay and block (§3.1). emls gives no availability or
delivery guarantee and no fairness among committers.

### 5.6 Identity verification

The application’s job (§2.6). emls provides hooks and two credential
add-ons whose verifiers the caller supplies.

### 5.7 Post-quantum security

`emls-crypto-rustcrypto` with the default `pq` feature implements the
eleven suites of draft-ietf-mls-pq-ciphersuites-09: 0x0010 to 0x0017 and
0x0020 to 0x0022 (X-Wing, ML-KEM, ML-KEM/ECDH hybrids, and ML-DSA-44, -65
and -87 signatures). They follow an Internet-Draft, not an RFC, but the
two halves of that are no longer equally unsettled. Checked 2026-12-25.

The code points are settled. IANA review reached “IANA OK - Actions
Needed” on 2026-12-23, with expert review OK; the eleven values are
identical in -08 and -09 and all marked recommended; OpenMLS 0.10 and
mls-rs already ship them, and `interop/openmls010` checks them against
emls’s. The draft is at “IESG Evaluation - Defer”, on the 2027-01-07
telechat, with one DISCUSS open (Mohamed Boucadair, 2026-12-14, asking
for an Operational Considerations section). Code points are not
reassigned at that stage.

The key derivation is the live risk, and this draft does not define it.
`DeriveKeyPair` does not appear in -09; its section 2 defers the KEMs to
draft-ietf-hpke-pq. That is a normative reference, so it gates both the
bytes on the wire and the date this draft can become an RFC. It is at
-05 (6 July 2026), a plain hpke working-group document: no shepherd, no
responsible AD, no ballot, IESG state “I-D Exists”, expiring
2027-01-07. Its seed length already moved from 32 to 64 bytes between
-03 and -05, and labelled versus unlabelled SHAKE256 is the difference
that split emls from OpenMLS 0.9.2’s hpke-rs 0.7 (openmls#2282);
ts-mls 2.0.0 still derives the older way, so it cannot share a PQ group
with emls (`interop/README.md`). Treat a PQ group’s wire bytes as
subject to change until draft-ietf-hpke-pq settles.

The hybrid and pure ML-KEM suites with classical signatures protect
confidentiality against a future quantum adversary but not authentication.
The underlying crates (`ml-kem`, `ml-dsa`, `x-wing`) are young releases.
No PQ security claim beyond the draft’s is made.

## 6. Known limitations and open issues

### 6.1 Found while writing this document

- **An external commit’s Remove was not checked as a successor**
  (fixed). `engine.rs` ran `Registry::validate_successor` only when the
  committer was a member, so any holder of a current GroupInfo and of
  some valid credential could remove any member while joining, against
  RFC 9420 §12.4.3.2. Members, hubs and joiners now check the new leaf
  against the removed one (§3.3).
- **With no successor rule, identities could change** (fixed). RFC 9420
  §5.3.1 leaves the successor rule to the application, and with no
  handler registered emls accepted any replacement credential, so any
  member could rename itself and any holder of a GroupInfo and an
  accepted credential could evict any member by resync. `Registry::new`
  now keeps a `basic` identity and a credential’s type unless the
  application opts out (§2.6, §3.3).
- **Receivers were not told an application message’s generation**
  (fixed). `Received::Application` now carries it, the only in-protocol
  loss signal (§16.9), and `Sent` reports the sender's side.

### 6.2 Open work relevant to security

| Topic | Effect |
|---|---|
| UniFFI bindings | The Kotlin bindings register no credential verifier: `X509` credentials are carried but never chain-verified, and identity checks are left to the app after the fact (`bindings/uniffi/README.md`, Phase 2) |
| Signature encodings | A signature two members judge differently, or encode differently, partitions the group; see below |
| External security audit | Not yet done |

RFC 9420 covers a commit's signature in `ConfirmedTranscriptHashInput`
(§8.2) and hashes a proposal's into its `ProposalRef` (§5.2), so members
have to agree not only that a signature is valid but on its bytes. Three
ways they may not, each demonstrated by a test. None of them forks a
group into two live states: the member that was given the other bytes
refuses what it is sent and stays where it was. What they cost is
availability, and they differ in what it takes to recover:

- **ECDSA re-encoding.** `(r, s)` and `(r, n - s)` both satisfy the
  verification equation, and emls accepts either, as every verifier it
  interoperates with does. The effect is narrower than it looks, and
  `emls/tests/signature_reencoding.rs` fixes it: a member handed the
  re-encoded copy of a commit does not apply it and diverge, it
  **refuses** the commit. For a member's own PublicMessage the membership
  tag covers the signature and catches the change first
  (`Check::MembershipTag`); an external commit has no membership tag, so
  the signature check passes and the confirmation tag catches it
  (`Check::ConfirmationTag`), the receiver having derived a different
  epoch than the committer confirmed. So a relay holding no key material
  can partition a group — the member it fed the copy is stuck at its old
  epoch, cannot tell a mangled signature from a bad commit, and needs the
  bytes that were signed or a resync — but it cannot fork the group into
  two live states. emls normalizes what it signs to the low `s`, so it
  does not produce the second encoding itself; that does not stop anyone
  else. Refusing a high `s` is a verifier rule RFC 9420 does not state,
  and emls cannot adopt it: the working group's own vectors are not
  signed with the low `s`. Making the backend's ECDSA verification
  refuse a high `s` and running the suite fails seven tests, over
  `crypto-basics`, `message-protection`, `welcome`, `tree-validation`
  and both `passive-client` files. 567 of the 1203 distinct ECDSA
  signatures in the vectors carry the high `s`, which
  [`docs/evidence.md`](evidence.md) counts and says how.
  `emls-crypto-rustcrypto/tests/ecdsa_low_s.rs` keeps a check that the
  constraint still binds, so regenerated vectors would be noticed.
- **Ed25519 verification rules.** RFC 8032 §5.1.7 permits the cofactored
  equation or the cofactorless one. emls is cofactorless
  (`verify_strict`); Bouncy Castle is cofactored and accepts signatures
  emls refuses, which `interop/bcmls` demonstrates. A member can
  therefore sign one commit that some of a mixed group applies and the
  rest refuse. Re-delivery cannot fix this one: the signature is the one
  the signer meant, so the refusing members stay behind until somebody
  whose signatures they accept commits again.

  The exposure needs a cofactored verifier in the group, and those are
  rare. The same signature was put to all eight implementations the
  interop suite drives: OpenMLS 0.9.2 and 0.10, mls-rs, MLSpp, tmc/mls,
  ts-mls and mls-kmp all refuse it, as emls does, and Bouncy Castle
  alone accepts it (`interop/README.md` tabulates the survey). So this
  is one implementation against the field rather than a split field,
  and emls's rule is the common one, not the strict outlier.
- **A re-encoded proposal, which neither tag covers.** A proposal from a
  `new_member_proposal` or `external` sender has no membership tag (its
  sender is not a member) and no confirmation tag (it is not a commit),
  so nothing but the signature covers it, and `ProposalRef` is a hash
  over the signed content (§5.2). Two members given the two encodings
  cache one proposal under two references, which
  `emls/tests/signature_reencoding.rs` shows. The member that cached the
  other encoding cannot resolve the reference a committer names, refuses
  the commit (`Check::UnknownProposal`, which §12.4.2 requires of it),
  and is not helped by that commit arriving again: it needs the proposal
  as the committer saw it. So a relay with no key material can keep a
  chosen member out of every commit naming a proposal it re-encoded, as
  often as it likes. This is the stickiest of the three and the only one
  no tag catches; it still partitions rather than forks, and the member
  catches up exactly once given the committer's bytes. Both senders are
  tested. The `new_member_proposal` one needs a group to turn on emls's
  `new_member_proposals` policy, which is off by default; the `external`
  one needs no policy at all, only an `external_senders` extension in
  the group context, which is the ordinary deployment for a delivery
  service that proposes on an application's behalf (§12.1.8). So the
  unflagged case is the likelier one.

The ML-DSA suites of `draft-ietf-mls-pq-ciphersuites` have no fourth
case. The place a signature there could carry a second encoding is its
hint, and FIPS 204 Algorithm 21 closes it: the cuts must rise, the
indices within a cut must rise strictly, and the bytes past the last cut
must be zero. `ml-dsa` 0.1.3 makes all three checks, which
`emls-crypto-rustcrypto/tests/mldsa_hint_encoding.rs` holds it to by
re-encoding a real signature's hint without changing the hint it decodes
to and requiring each form to be refused. The rest of the signature has
no slack to find: the commitment hash is compared as bytes, and `z`'s
bit packing is a bijection on its range, 2*gamma1 being exactly 2^18 or
2^20.

None of the three is a deviation from RFC 9420, which names no rule for
any of them. They are under discussion on the MLS list as "Signature
verification can split an MLS group" (Ronald Peters, from 2026-11-24),
without consensus as of 2026-12-24. What emls should do about them is
tracked as `emls-ksa4.133`.

### 6.3 Status

- **Unaudited.** No external review of the code or the design has taken
  place.
- **Early releases.** Releases are 0.x: the API and the encodings of
  stored parts may change between minor versions.
- **AI-assisted development.** Most of the code, tests and documentation
  were written by AI coding agents working under the direction of the
  maintainer, who makes the design decisions. The development process
  includes the tests and evidence in §7 but no independent human review of
  every line.
- **No continuous integration** is configured in the repository; the
  quality gate `scripts/check.sh` and `scripts/fuzz.sh` are run by hand.

## 7. Assurance evidence

### 7.1 Test vectors

All sixteen files of the MLS working group’s test vectors
(`testdata/mls-implementations/test-vectors/`) run in `cargo test`:
`crypto-basics`, `deserialization`, `key-schedule`, `message-protection`,
`messages`, `passive-client-handling-commit`, `passive-client-random`,
`passive-client-welcome`, `psk_secret`, `secret-tree`, `transcript-hashes`,
`treekem`, `tree-math`, `tree-operations`, `tree-validation` and
`welcome`, in all seven RFC 9420 suites. The backend also runs NIST ACVP
vectors for ML-KEM (FIPS 203) and ML-DSA (FIPS 204), draft-ietf-hpke-pq
vectors (`hpke-pq.json`), and RFC 9180's vectors for DHKEM(X448,
HKDF-SHA512) (`hpke-x448.json`).

### 7.2 Property tests

`proptest` checks: that any changed byte of a valid message is refused
without effect (`corruption.rs`); that proposals and extension lists
round-trip exactly (`codec_properties.rs`); that, after any sequence of
operations, a store built from the reported diffs rebuilds the state
(`crates/emls/src/state/tests.rs`, `diffs_reproduce_the_state`); and
varint and primitive encodings (`emls-codec`).

### 7.3 Fuzzing

Seven cargo-fuzz targets (§3.7), run by `scripts/fuzz.sh` for a bounded
time (60 seconds each by default). Their first runs found three defects,
fixed with regression tests in `corruption.rs`: an unchecked protocol
version, a stored tree size trusted before allocation (up to 2^31 node
slots), and a wrong expectation about hub confirmation tags. Run durations
and coverage are not recorded; the campaigns so far have been short.

### 7.4 Interop oracles

emls is tested in-process against OpenMLS 0.9.2, mls-rs 0.58, Bouncy
Castle’s MLS 1.87, ts-mls 2.0.0, MLSpp, tmc/mls and mls-kmp 1.6.0, and in
the working group’s gRPC interop framework against mls-rs and OpenMLS
(`interop/README.md`, `interop/grpc/README.md`). Each side creates groups
the other joins, commits, and checks the same epoch authenticator and
exporter output after every step. No implementation is treated as the
reference: disagreements are judged against the RFC text. The interop
work found emls bugs (an external commit by reference accepted; a reinit
PSK nonce sized for the old suite; a removed member skipping the PSK
check), all fixed.

### 7.5 Findings in other implementations

Recorded in `interop/README.md`, `docs/audit/ordering-openmls.md` and
`docs/audit/openmls-issues.md`. Reported upstream: bcgit/bc-java#2596
(unresolved proposal references skipped), bcgit/bc-java#2597 and
cisco/mlspp#482 (a Remove naming the receiving member refused). Others,
including §9.2 key-retention departures in MLSpp and mls-kmp, are recorded
with tests (some `#[ignore]`d because they assert the RFC behaviour the
other implementation lacks) but not filed. The OpenMLS ordering findings
were reproduced against 0.9.2 and upstream `main`; two of them were also
emls bugs, now fixed (`ordering-openmls.md`).

### 7.6 Regression tests

Security fixes land with a regression test named for the behaviour: for
example `own_signatures.rs` (wrong-key signers), `restart.rs` (key reuse
after a staged private commit), `late_messages.rs` (leaf reuse across
epochs), `proposal_admission.rs` (unbounded proposal cache),
`last_resort.rs`, `extension_placement.rs`, `key_package.rs`. Each fix
is mutation-checked by hand: the fix is reverted to confirm that its test
fails; every row of `docs/conformance.md` the core enforces was checked
this way. No mutation-testing tool has been run.
