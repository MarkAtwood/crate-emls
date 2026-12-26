# Changelog

All notable changes to emls are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crates
follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.3.0] - 2026-12-25

Every crate moves to 0.3.0 together: the release breaks
`CommitOptions`, `ExternalJoinParams`, `Reader`'s `const fn`s, the
`pk_run` round types and the name of cipher suite 0x0022.

### Added

- `GroupState::proposals_in_arrival_order` (also
  `proposals_by_arrival`): the cached proposals in arrival order, ties
  broken by reference, so a backend can commit them in the order they
  arrived rather than in ProposalRef order.
- `CommitOptions::cached_proposal_mode` with
  `CachedProposalMode::AllOrError`, and the `Group::commit_all_cached`
  convenience: every cached proposal is committed by reference in
  arrival order and the whole list is validated, so one invalid,
  conflicting or malformed cached proposal fails the Commit instead of
  being silently left out. This matches MIMID's all-or-fail contract
  (decision mimid-1wgh.4.65). The default,
  `CachedProposalMode::BestEffort`, keeps the existing reference-order,
  largest-valid-subset behaviour and its `CommitOutput::skipped` report.
- `ExternalJoinParams::proposals`: proposals an external joiner includes
  by value, in the order given, after the ExternalInit, resynchronizing
  Remove and PSKs and before the proposals it names by reference. Each is
  checked as one this client sends and the whole list as a receiving
  member checks an external commit, so an add-on type such as
  AppDataUpdate (draft-ietf-mls-extensions §4.7) can be carried by an
  open join, while a by-reference-only type such as SelfRemove is
  refused.
- `emls-codec`'s optional `tls-codec` feature: a strict, bounded
  `std::io::Read` boundary for MIMI-style tls_codec 0.5 structures that
  embed an MLS value with fields following it. `read::decode_from_read`
  decodes one value and leaves the rest of the stream; `tls_codec::TlsValue`
  is a `tls_codec::Deserialize` field that does the same with a
  compile-time byte bound. Both re-encode and reject a value whose
  encoding differs, and neither uses `DeserializeBytes`, which tls_codec
  0.5.0 can panic on in debug builds (mimid bug mimid-1wgh.33).
- `pk_run::Quorum` and `pk_run::Round` in `emls-zero-trust`: a profile
  now says how many of a round's participants close it, not just what
  kind of round it is. `Round::all(kind)` keeps the old behaviour, every
  participant; `Round::of(kind, k)` closes the round on k bodies, which
  is what a threshold construction needs to survive a participant that
  stops. The component rejects a quorum of zero, or one above the
  participant count, when the commit would open the round.
- `run::RunExtension`, carried by `RunState` and `PkRunState`: values a
  later document may define without a new component ID. A member refuses
  an open that carries an extension type it does not support, rather than
  ignoring it, so that members never apply different rules to one run.
  No extension type is defined, so every extension is refused today.
- `PkRound::opened`, the epoch the round was appended in, so that a later
  version can state a deadline per round rather than one for a whole run.

### Changed

- `emls-crypto-rustcrypto` normalizes every ECDSA signature it makes to
  the lower of the two `s` values that satisfy the verification
  equation, so one signature has one encoding. RustCrypto leaves `s` as
  RFC 6979 produced it for the NIST curves, so about half of the
  backend's P-256, P-384 and P-521 signatures previously carried the
  high one. The signatures a verifier accepts are unchanged, and the new
  ones verify everywhere the old ones did. This does not stop a relay
  from replacing `s` with `n - s` in a signature it carries, which
  still verifies; since RFC 9420 §8.2 covers the signature in
  `ConfirmedTranscriptHashInput`, two members given different encodings
  of one commit confirm different transcripts. Closing that needs a rule
  on the verifying side, which RFC 9420 does not state and the MLS
  working group has not agreed. See `interop/README.md`.
- **Breaking:** `CommitOptions` gains the `cached_proposal_mode` field;
  existing struct literals add
  `cached_proposal_mode: CachedProposalMode::BestEffort`. The default
  behaviour is unchanged.
- **Breaking:** `ExternalJoinParams` gains the `proposals` field; existing
  struct literals add `proposals: Vec::new()`.
- **Breaking:** `Reader::rest`, `Reader::remaining`, `Reader::is_empty`
  and `Reader::finish` are no longer `const fn`. They now record whether a
  Read-boundary decode depends on the end of its input, so that the
  boundary does not mistake the end of the bytes read so far for the end
  of a value. Slice decoding is unchanged.
- **Breaking:** `pk_run::Profile::open` returns `Round` instead of
  `RoundKind`, and `pk_run::Next::Round` carries a `Round`. A profile
  that kept its rounds unanimous wraps its kind in `Round::all`.
- **Breaking:** `RunState`, `PkRunState`, `RunOpen` and `PkOpen` gain an
  `extensions` field, and `PkRound` gains `opened` and `quorum`. This
  changes the components' wire format in the group context; the two
  components are at private-use code points, and the draft they
  implement is at -00.
- **Breaking:** `CipherSuite::MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87`
  is renamed `CipherSuite::MLS_192_MLKEM1024_AES256GCM_SHA384_MLDSA87`.
  draft-ietf-mls-pq-ciphersuites-09 §2.11 renamed code point 0x0022 and
  now gives its security level as 192 bits, answering a ballot comment on
  -08 that questioned the 256-bit claim for ML-KEM-1024 with ML-DSA-87.
  The code point, KEM, KDF, AEAD, hash and signature scheme are all
  unchanged, so no encoding, test vector or interop result moves; all
  eleven PQ names now match -09 Table 1. RFC 9420's own 0x0007 keeps its
  name, which -09 §2.5 notes is mislabelled for the same reason but which
  the RFC fixes.
- `PkRound::is_closed` is now the round's quorum of bodies rather than
  every slot, and a sealed round seals at its quorum of commitments. A
  commitment made once a round is sealed is refused, which with
  unanimity could not arise.
- `emls-didwebvh-verify` refuses a did:webvh `updateKeys` element whose
  multicodec is `sha2-256`, or `ed25519-pub` over other than 32 bytes:
  a code point it already parses refutes the entry. Both previously
  passed, the check being one of a multikey's shape alone. A wrong
  length under another key codec still passes, no length being known
  for a key the crate does not parse, and no list of key codecs is
  imposed, since one would refuse a key type it lacks. Such an entry was
  inert — only `ed25519-pub` can sign, and `nextKeyHashes` commits to an
  update key's text — so what changes is agreement with other resolvers:
  the logs now refused are the ones a conforming resolver already
  refused.

## [0.2.0] - 2026-12-13

Every crate moves to 0.2.0 together: the release breaks `EpochCheck`.

### Added

- `LeafOrigin::ReceivedExternalSender`, for a credential in the
  `external_senders` of a group whose state is received as it is (see
  Changed), and `EpochSource`, which says where an `EpochCheck`'s epoch
  comes from.
- `registry::external_senders`, which walks an `external_senders`
  extension into its entries without decoding their credentials, and
  `EpochCheck::external_senders_to_check` and
  `EpochCheck::external_sender_check`, which give a credential handler
  the entries to check (not those a commit keeps) and the `LeafCheck` to
  check them with.
- Credential checks in the Kotlin bindings: `CredentialRules`, either
  `x509(trustAnchors, expiryGraceSecs)`, a built-in X.509 chain verifier,
  or `withVerifier(verifier)`, a `CredentialVerifier` in Kotlin, which
  gets each credential with a `LeafCheck` (`LeafOrigin` and the time), or
  `unverified()`. A verifier is asked about external senders too: at a
  join as `RECEIVED_EXTERNAL_SENDER`, and as `EXTERNAL_SENDER` when a
  commit adds one; a sender a commit keeps is not asked about again. The
  built-in rules accept an expired certificate only in a tree or sender
  list a client joins.
- `bindings/webmls`, a polyfill of Firefox's experimental `window.MLS`
  on emls compiled to WebAssembly, persisting in IndexedDB. Not
  published to npm.

### Changed

- **Breaking:** `EpochCheck`'s `previous` and `commit` fields are
  replaced by `source: EpochSource`: `Created`, `Received` (a group
  state taken as it is, by a client joining or a hub observing) or
  `Commit(CommitCheck)`. The previous epoch's extensions are the
  commit's `context.extensions`. A handler can now tell a group being
  created, which introduces its extensions, from one received, which
  both had `previous: None`. `EpochCheck`, `EpochSource`,
  `CommitCheck` and `ProposalCheck` are `#[non_exhaustive]`, so later
  additions will not break handlers and policies. Code outside emls can
  no longer build them: a handler's tests reach `validate_epoch` by
  driving a group with the handler registered, as emls-x509's do.
- **Breaking, in behaviour:** emls-x509 gives `LeafOrigin::ExternalSender`
  only to an `external_senders` credential being introduced, by the
  group's creator or by a commit, and the new
  `LeafOrigin::ReceivedExternalSender` to one in a group joined or
  observed, so a verifier can accept a sender whose certificate has
  expired since it was introduced, as it can a tree's leaves, while still
  refusing an expired one being introduced. Migration: a `ChainVerifier`
  that matches on `ExternalSender` now sees joins under the new origin,
  which a catch-all arm would judge by its default rule, possibly a
  looser one, with no error; give the new origin the rule you meant for
  senders at a join.
- emls-x509 checks, in a commit that changes `external_senders`, only
  the entries it adds, not those the list already had octet for octet:
  they were checked when introduced, and one whose certificate had since
  expired made every change to the list fail.
- **Breaking, Kotlin bindings:** `createKeyPackage`, `createGroup`,
  `joinGroup`, `joinGroupExternal` and `loadGroup` take a required
  `CredentialRules`. Pass `CredentialRules.unverified()` for 0.1.0's
  behaviour, which checked no credential beyond emls's identity rule.

## [0.1.0] - 2026-12-12

The first release, published from commit 2a1307c. It has not been
audited. What follows is what it contains.

### The protocol

- RFC 9420 in full for a group member (`Group`): creating groups,
  KeyPackages, joining by Welcome, application messages, every proposal
  type, commits with and without an UpdatePath, PSKs (external,
  resumption, ReInit, branch, and in external commits), external commits
  and resyncs, external proposals, publishing GroupInfo, the exporter,
  GREASE, and out-of-order and late messages within limits you set.
- A server role (`HubGroup`) for a delivery service or MIMI hub that
  relays a group without being in it. It validates and applies
  PublicMessage handshakes with the same rules a member uses, tracks the
  tree and proposals, checks a GroupInfo sent with a commit, and sends
  external proposals.
- Signature-key rotation, in an Update or in a member's own commit
  (RFC 9420 §7.3). `SignRequest::public_key` names the key each signature
  needs, and `step::Keyring` answers each request from a set of signers.
- A group branched from another is checked against the members the other
  group had in the epoch its branch PSK comes from (RFC 9420 §11.3),
  which each kept past epoch now records.
- A reinit or branch PSK is refused in an external commit, even into a
  new group's epoch 0, where nobody would check the link to the old
  group (RFC 9420 §11.2, §11.3).
- A receiver checks a commit path's leaf key, as well as its parent
  keys, against the keys already in the tree (RFC 9420 §12.4.2).
- Errors name the rule that failed. `Error::Check` carries the specific
  RFC 9420 check, and out-of-order messages get their own variants
  (`FutureEpoch`, `PastEpoch`, `DuplicateCommit`, `ConflictingCommit`).

### How it fits into an application

- The core does no I/O. It never touches the network, a disk, the clock or
  a global, holds no locks, starts no threads and does no logging. It is
  `no_std` with `alloc`, and builds for microcontrollers and WebAssembly.
  Time, randomness and cryptography are arguments.
- Types that will grow are `#[non_exhaustive]`, so adding a case or a
  field is not a breaking change: the error and result enums and the
  struct variants of `Received` and `Verdict` (match them with `..`), the
  open-ended message enums (`Proposal`, `Credential`, `MlsMessageBody`),
  `PartKey`, `DriverError`, and the operations' output structs
  (`Joined`, `Created`, `Sent`, `CommitOutput`, `ExternalJoined`,
  `CachedProposal`). Configuration structs with a `Default`, such as
  `Policy` and `CommitOptions`, are built with `..Default::default()`.
- emls-x509's API no longer exposes x509-cert types by default:
  `der()`, the new `end_entity_der()`, `uris()`, `identifiers()` and
  `check_binding()` are the stable surface, and `certificates()`,
  `end_entity()`, `subject_alt_names()` and the `x509_cert` re-export
  need the `x509-cert-03` feature. Decoding, `check_binding()` and the
  accessors fail with one `X509Error`, which holds no `der` type and
  converts into the `Refusal` a registry handler returns.
- `#[derive(Encode, Decode)]` (the new `emls-codec-derive`, re-exported
  by `emls-codec`) replaces `codec_struct!`, and also takes tuple, unit
  and generic structs. `code_point!` values may be any constant
  expression.
- Add-on handlers, `CommitPolicy` and app-supplied verifiers (the
  did:webvh `LogVerifier`, emls-x509's `ChainVerifier`, multi-credential
  validators, app-data components) refuse with an `emls::error::Refusal`
  instead of a `&'static str`: a fixed reason, or an error of the
  caller's own type, which comes back in `Check::AddOnRule`,
  `Check::CommitPolicy` or `TreeError::Rejected` for the application to
  downcast. `Check` is no longer `Copy`.
- Component IDs are `ComponentId`, a code point like the others, and
  KeyPackage and proposal references are `KeyPackageRef` and
  `ProposalRef`, so that one cannot be passed for another. The add-ons'
  `ComponentId` is the core's, and their component constants keep their
  names.
- `CryptoError::SignerUnavailable` lets a synchronous signer say that a
  failure is transient. An `AsyncSigner` has its own `Error` type, which
  the driver returns unchanged in `DriverError::Sign`, so a remote or
  hardware signer can say why it failed; `DriverError` and
  `DriverResult` take it as a second type parameter, by default
  `Infallible` for operations that sign nothing; `DriverError::widen`
  turns one of those into a signing operation's error type.
- No more bare `bool` arguments: `Group::frame_group_info` and
  `frame_group_info_with` take a `RatchetTreeExtension` (`Included` or
  `Omitted`), as do `PartialGroupInfo::from_group_info` and
  `reconstruct` for the previous epoch (and `RatchetTreePresence::new`
  is private); `MultiCredential::to_credential` takes, and
  `from_credential` returns, a `MultiKind` (`Multi` or `WeakMulti`).
- `emls_targeted::seal`, `open` and `open_revision` take `LeafIndex` for
  the sender and recipient, and `Opened::sender_leaf_index` is one.
  Likewise `emls_extensions::content::MessageRange::sender`, and the
  senders `AppAck::from_received` and `AppAck::covers` take.
- Each crate re-exports the crates whose types are in its API: `emls`
  re-exports `emls_codec` and `emls_crypto`, and every add-on `emls`
  (and `emls_extensions` or `emls_didwebvh` where it uses them), so one
  dependency gives matching versions.
- `emls_crypto_rustcrypto::CryptoRngSource` adapts a `rand_core`
  cryptographic generator (`TryCryptoRng`), such as `getrandom::SysRng`,
  into a `RandomSource`; the crate re-exports `rand_core`. The examples
  use it, and `openmls_migration` runs again: its leaf lifetimes had
  ended in 1971.
- Error messages are words: `Check` and `DecodeErrorKind` implement
  `Display` (and `Error`), and `Error::Check` and `DecodeError` print
  that instead of the `Debug` form.
- `MediaTypeList` keeps its list private: `MediaTypeList::new` refuses
  an empty one, which every receiver refuses, and `media_types` reads it.
- `SuiteOps::sign` and `SuiteOps::signature_key_pair` are optional: their
  defaults return `CryptoError::Unsupported`, so a backend whose signing
  keys stay in an HSM implements neither.
- The protocol machinery is not API. `engine`, `schedule` and `treekem`
  are hidden modules, kept public only for the RFC 9420 test vectors,
  and `vec_map` is private; `Committer` and `CommittedProposal` are
  re-exported from `registry` and `group`. `GroupState::proposals`
  returns an iterator, and `GroupState::proposal` looks one up by
  reference.
- Signing is a step. An operation that needs a signature hands back a
  `SignRequest` and resumes when you return the signature, so the key can
  be in an HSM or behind an async call. Every signature your signer
  returns is checked before it takes effect (`Error::Signer`).
- Storage is yours. Each operation returns the `Changes` it made to a set
  of small stored records; reading or sending a message changes one
  39-byte record. The `prepare_*` forms return a `Transaction` you persist
  and then apply, so nothing is stored before it has been checked.
- Commits follow RFC 9420 §14: made without changing the group, staged
  before sending, merged once the delivery service accepts them. A member
  recognises its own commit when it comes back, also after a restart.
- `emls-driver`, optional, keeps groups in an async `Store` you supply,
  with one atomic write per operation and an async signer. Each write
  gets the operation's output as an `Event` (the received message, the
  message to send, the commit's Welcome, the exported secret), so a store
  that keeps it in the same transaction delivers it exactly once.
- The driver joins by external commit too, storing the group only once
  the commit is accepted, and refuses a group ID it already holds unless
  the join is a resync of the member's own leaf (RFC 9420 §12.4.3.1).

### Safer defaults

- A write from a stale copy of a group is refused. Each `Changes` names
  the version it was made over (`base_version`) and writes the next one
  (`PartKey::Version`); a store written by more than one task refuses a
  write over another version, so two overlapping operations on one group
  no longer make it reuse a key and nonce. `MemoryStore` checks it and
  reports `StaleWrite`.
- `Group` is not `Clone`: a copy that sent would reuse the original's
  ratchet keys and nonces. `Joined`, `Created` and `ExternalJoined`,
  which hold one, are not `Clone` either; `HubGroup` still is.
- A member's identity can't change unless you allow it. A leaf that
  replaces a member's leaf, whether by Update, by a commit's own path, or
  by a resync, is refused if its basic identity or credential type
  changes (`Check::IdentityChanged`); `Registry::allow_identity_changes`
  opts out. Without this, anyone with a GroupInfo and an acceptable
  credential could evict a member by resyncing into their leaf.
- Proposals are checked when they are framed and when they arrive, not
  only when committed, and an invalid one changes nothing.
- A leaf's total lifetime is bounded (RFC 9420 §7.2):
  `Policy::max_leaf_lifetime`, 366 days by default, which admits the
  default KeyPackages of OpenMLS and mls-rs and refuses unbounded ones.
- Past epochs can expire by age as well as by count
  (`Policy::past_epoch_max_age`, off by default), measured by the time you
  pass in.
- When cached proposals conflict, a default commit follows the RFC's
  preferences: a SelfRemove over a Remove of the same leaf, a Remove over
  an Update, the newest Update of a leaf, anything over a ReInit.
- GREASE values appear only where RFC 9420 §13.5 allows them; emls won't
  send them inside `required_capabilities` or as a credential type.
- Ed25519 verification is strict, and Ed448 verification refuses
  small-order and non-canonical keys and signature points.
- A staged commit, or a message a hub validated, is refused by any other
  group, even one at the same epoch (`Check::GroupId`).
- A commit made as a PrivateMessage is refused at staging or merging if
  the group used one of its keys since `commit()`, by sending or
  receiving in between (`Check::KeysUsed`). Staging it anyway would roll
  the sender's ratchets back and reuse keys and nonces.
- A hub refuses proposals and commits after a ReInit, as members do.
- A multi-credential can be replaced, by Update, commit or resync, only
  by one binding a successor to each of its bindings; by default a bound
  credential succeeds only itself (`BindingValidator::successor`).

### Things applications asked for

- Registries no longer leak. Handlers, commit policies, components and
  the verifiers of the x509, did:webvh and multi-credential add-ons, and
  the provider the multi-credential rules check bindings with, are held
  as `Arc`s, so a registry built per tenant, per configuration or
  per test frees them when dropped, and a verifier can hold state of
  its own. `CommitPolicies` holds a `Vec`.
- `emls_extensions::register` takes every component in one call and
  panics if called again for the same registry, instead of silently
  replacing the components an earlier call (such as
  `emls_didwebvh::register`'s) registered.
- Message generations: sent and received messages report their ratchet
  generation, so a gap in one sender's numbers shows that messages were
  lost or withheld (RFC 9420 §16.9).
- A commit can make one Welcome per added member
  (`CommitOptions::welcome_per_joiner`), so that no joiner sees who else
  is added or receives the others' secrets.
- `Group::next_application_generation` tells a sender, before it frames
  a message, the generation the message will use, so that it can put the
  generation into the authenticated data as a defence against forgery by
  other members.
- A commit reports the cached proposals it left out, with their senders
  (`Received::Commit::uncommitted`).
- A commit also reports who made it, whether it was an external commit,
  its authenticated data and every proposal it applied with its sender,
  and a removed member learns who removed it (`Received::Commit`,
  `Received::Removed`, the hub's `Verdict::Commit`).
- Each proposal a commit included by reference carries its reference
  (`CommittedProposal::reference`), in the commit's report and in what a
  `CommitPolicy` sees, so a policy can match a vote to the proposal it
  names.
- A PrivateMessage can be padded by a scheme that hides its exact length,
  mls-rs's step function or Padmé (`Padding`), as well as by a byte count.
- A group can cap its number of members (`Policy::max_members`), so that
  a direct conversation never quietly becomes a group.
- An application can refuse proposals and commits by who sent them, with
  a `CommitPolicy` set on the `Registry` that sees every proposal's sender
  and the committer, and can refuse a commit but never change it.
- Several commit policies can be set together (`CommitPolicies`): all
  must accept, and the first to refuse gives the reason.
- A handler checking an epoch a commit produced also sees that commit
  (`EpochCheck::commit`), so it can check who changed group state
  against the old state and the result against the new in one place.
- Commit policies and epoch checks are given the group's cipher suite
  operations (`ops`), so a policy that checks a vote's hash or signature
  needs no crypto provider of its own.
- An `emls-extensions` component can check each settled epoch with its
  own state (`Component::validate_epoch`), for invariants its updates
  alone cannot see, such as every member having a role.
- A component whose new state depends on the group before the commit,
  such as one that records a member's signature key, implements
  `Component::update_in`, which also receives that epoch's context and
  ratchet tree (`Before`), and need not implement `Component::update`,
  whose default refuses.
- Credential checks get the time and the reason: `validate_leaf`,
  `validate_successor`, `emls-x509`'s `ChainVerifier` and the
  multi-credential `BindingValidator` receive a `LeafCheck` with your
  `Env::now` and the leaf's `LeafOrigin`, so a verifier can check
  certificate expiry without a clock and treat, say, a member being added
  differently from one already in a tree.
- Epoch checks get your time as well (`EpochCheck::now`), so a did:webvh
  `LogVerifier` receives it wherever a log is verified
  (`LogVerifier::verify_at`).
- A component's safe-export secret can be taken from a past epoch the
  group still keeps (`Group::safe_export_in`), once, as from the current
  one.
- A member that rejoins by external commit can keep its old past epochs
  (`Group::adopt_past_epochs`), so late messages from before the rejoin
  still open.
- Several clients can act in a group as one, as the emulators of a
  virtual client do (draft-ietf-mls-virtual-clients): KeyPackages,
  Updates, commits and external commits can take their keys and path
  secrets from seeds you derive instead of the RNG (`emls::seed`), a
  client holding the same seeds follows the others' commits and external
  commits as their committer (`Group::follow_own_commit`,
  `Group::follow_external_commit`), and a PrivateMessage's reuse guard
  can be computed from its nonce (`ReuseGuard`) and read back by the
  receiver.
- A member can keep transferable evidence of what another member sent:
  `Received::Application` carries the sender's signature,
  `Group::application_evidence` packages it with the signed content, and
  anyone with the sender's key and the epoch's group context can check
  it with `protect::verify_application_evidence`, outside the group.
- `CommitOutput::has_receivers` says when a commit has nobody to go to.
- `PreSharedKeyId::with_fresh_nonce`, extensions on the GroupInfos emls
  builds (`CommitOptions::group_info_extensions`,
  `Group::frame_group_info_with`), and the epoch a staged commit would
  make (`StagedCommit::context`, `StagedCommit::tree`).

### Crates

- `emls`, the protocol; `emls-codec`, the TLS presentation codec;
  `emls-crypto`, the traits a crypto backend implements.
- `emls-crypto-rustcrypto`: all seven RFC 9420 cipher suites and the
  post-quantum suites of draft-ietf-mls-pq-ciphersuites-08. Suites
  0x0004 and 0x0006 use RustCrypto's prerelease `x448` and
  `ed448-goldilocks`, pinned exactly, until stable releases ship; they
  are behind the default `curve448` feature, so turning it off keeps
  those prereleases out of your dependency tree. DHKEM(X448), which `hpke` lacks, is built per RFC 9180 and checked
  against its test vectors.
- Add-ons: `emls-extensions` (draft-ietf-mls-extensions-11),
  `emls-semiprivate`, `emls-targeted`, `emls-ratchet-tree-options`,
  `emls-x509`, `emls-didwebvh` and `emls-tree-health`.
- `emls_semiprivate::component`, passed to `emls_extensions::register`,
  lets members replace a group's external receivers by an AppDataUpdate,
  to add a hub or revoke one whose key leaked, and refuses a group or
  commit whose receivers list does not decode.
- `emls-zero-trust` (experimental, draft-atwood-mls-zero-trust-services):
  the commit-reveal component, with which group members fix their inputs
  before any is seen and derive random output that no member controls,
  and blame those who hold a run up; and the public key run component,
  rounds of signed contributions that every member checks, with its
  profiles over ristretto255: secure sum, which totals members' private
  numbers; boardroom ballot and anonymous veto, self-tallying votes; and
  shuffle and deal, mental poker. Uniform integers and shuffles derived
  from a commit-reveal run (draft-atwood-mls-zt-randomness). Every
  signature and commitment in a run binds the epoch the run opened in, so
  none can be replayed into a later run that reuses its ID. JSON test
  vectors are in its `tests/vectors`.
- Kotlin bindings for the member role, through UniFFI, in
  `bindings/uniffi`. A store refuses a `ChangeSet` marked `create` when the group
  is already stored (`AlreadyExists`), so a Welcome reusing the ID of a
  group the member is in cannot replace it.

### Size

- Small collections are sorted vectors (`VecMap`) instead of B-trees, and
  rarely used parts are boxed. A two-member group holds about 2.5 kB of
  memory and a 1,000-member group about 450 kB.
- A tree keeps the hashes of its upper nodes between epochs, so a commit
  rehashes only the path it changes rather than the whole tree.

### Testing

- The MLS working group's test vectors, in all seven suites.
- Interop tests against OpenMLS, mls-rs, MLSpp, ts-mls, Bouncy Castle,
  tmc/mls and mls-kmp, plus the working group's gRPC interop harness.
- The gRPC interop harness runs against mls-rs in all seven RFC 9420
  suites.
- Targeted messages are checked against the test vectors of
  draft-ietf-mls-targeted-messages-02 and against OpenMLS 0.10, in both
  directions.
- Fuzzing of decoding, message processing, Welcome joins, the hub, stored
  records, and random multi-member group histories checked for agreement
  after every step.
- The core's tests also run under WebAssembly (WASI) in the quality gate.
- Every RFC 9420 and extensions-draft requirement the core enforces was
  checked by mutation: with its check removed or weakened, on each path
  that runs it, a test must fail (`docs/conformance.md`).
- Benchmarks against OpenMLS and mls-rs, in time, CPU instructions,
  memory and storage.

[Unreleased]: https://github.com/MarkAtwood/crate-emls/compare/v0.3.0...main
[0.3.0]: https://github.com/MarkAtwood/crate-emls/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/MarkAtwood/crate-emls/compare/2a1307c...v0.2.0
[0.1.0]: https://github.com/MarkAtwood/crate-emls/commit/2a1307c
