# emls in the MLS WG interop framework

`emls-interop-client` serves the `MLSClient` gRPC service of
`mlswg/mls-implementations` (`interop/proto/mls_client.proto`, at the commit
`scripts/fetch-test-vectors.sh` pins, 2034fe7), so that the framework's Go
test runner can drive emls through its script configs
(`interop/configs/*.json`) alone or together with other implementations'
clients.

```sh
cargo test                  # emls against itself, every config (needs go, protoc)
./run.sh [--clean] [emls|emls+mls-rs|emls+openmls ...]   # the full matrix
```

This directory is its own cargo workspace, like the other `interop/*`
directories, so `scripts/interop.sh` runs its fmt, clippy and tests.

## Pieces

| File | Role |
|------|------|
| `src/main.rs` | the binary: `--host ADDR` (default 127.0.0.1), `--port PORT` (default 0, a free port); prints `listening on ADDR:PORT` once bound |
| `src/service.rs` | the tonic service; one task owns the state and runs the RPCs' operations in order, so no lock guards it |
| `src/handles.rs` | the state behind the runner's handles and the emls operations of each RPC |
| `src/bin/interop-tool.rs` | `split` a config into one config per script; `summary` of `run.sh`'s results |
| `build.rs` | compiles the proto from the fetched clone with `protox` (no `protoc` needed for the Rust build) |
| `build-runner.sh` | builds the Go test runner into `target/go` from a copy of the fetched clone (stubs generated with `protoc` and the pinned `protoc-gen-go` v1.33.0 / `protoc-gen-go-grpc` v1.3.0); every Go cache lives under `target/go`, so `cargo clean` removes it |
| `run.sh` | builds everything, clones the peers at pinned commits into `peers/` (git-ignored), runs every script of every config per pairing with freshly started clients, and summarizes to `results/summary.txt` |
| `tests/runner.rs` | `cargo test`: emls against itself through the runner, every config, every suite (`deep_random`: suite 1), both handshake wire formats |
| `tests/emls_findings.rs` | end-to-end checks of emls bugs found here |

Peers, pinned in `run.sh`:

| Peer | Repository | Commit | Client |
|------|------------|--------|--------|
| mls-rs | awslabs/mls-rs | 67fc7e2 (tag 0.58.0) | `mls-rs/test_harness_integration` (`harness_client`, OpenSSL backend) |
| OpenMLS | openmls/openmls | 8a8f83b (tag v0.9.2) | `interop_client` (its `mls_interop_proto` comes from mls-implementations' main branch, pinned by OpenMLS's Cargo.lock) |

## How the client uses emls

- **State.** A group is kept only as the parts emls reports in its
  `Changes`, in an in-memory map. Every RPC rebuilds the `Group` with
  `Group::from_parts`, acts, applies the changes and checks that the parts
  rebuild exactly the group the operation returned (an INTERNAL error
  otherwise). Every script step therefore also tests emls's change
  reporting. Handles (group states, transactions, reinits, external
  signers) share one numbering from 1.
- **Signing.** Every step machine is driven with `emls::step::drive` and a
  `KeySigner`; single messages are framed, signed and passed to
  `Group::send`.
- **Proposals by reference.** The runner hands a proposal only to the
  committer (`Commit.by_reference`) and to the members
  (`HandleCommit.proposal`). Each processes them first, except the ones it
  sent itself, which emls cached when sending. emls commits every cached
  proposal (`CommitOptions::include_cached`, minus the committer's own
  Updates, RFC 9420 §12.2); the client checks that this is exactly the
  list the runner asked for and returns UNIMPLEMENTED otherwise (it never
  happens in the configs).
- **Commits** are staged with `Group::stage` and merged by
  `HandlePendingCommit`. Handshake messages are PrivateMessages when the
  group was created or joined with `encrypt_handshake`.
- **Reinit** (§11.2): after the ReInit commit the member makes a KeyPackage
  in the new suite with a new signature key; the welcomer creates the new
  group, commits Adds and a `reinit` resumption PSK with the old group as
  the PSK store (emls then checks the new group against the old,
  §12.4.3.1), and the others join with the old group as their PSK store.
  **Branch** (§11.3) is the same with a `branch` PSK, the same suite and
  the member's existing signature key.
- **External senders** (§12.1.8.1): `ExternalSignerProposal` follows the
  group from its GroupInfo as an emls `HubGroup` and frames the proposal
  with `HubGroup::frame_proposal`. The runner leaves `signer_index` at 0;
  the client finds its index by its key in `external_senders`.
  `NewMemberAddProposal` frames a `new_member_proposal` Add and protects it
  with `protect::protect_public`; groups accept such proposals
  (`Policy::new_member_proposals`), as the scripts need.
- **Policy and time.** Leaves are valid from 0 to 2^64 - 1. Peers stamp
  lifetimes from their clocks, which this client never reads, so groups
  skip lifetime checks (`LifetimePolicy::Skip`) and `Env::now` is 0. Eight
  past epochs are kept for resumption PSKs and late application data.
- **Suites.** The client offers all seven RFC 9420 suites, 1 to 7, which
  the RustCrypto backend implements. The post-quantum suites are left out;
  their code points are provisional and no peer shares them.
- **No clock, no sleeps.** The client reports its address once its listener
  is bound; the test and `run.sh` read that line, and the runner's dial
  blocks until a peer accepts. Accepted connections set `TCP_NODELAY`
  (without it each RPC waited about 40 ms for a delayed acknowledgement).

## RPCs

All 35 RPCs are implemented. One case answers UNIMPLEMENTED:
`Commit`/`ReInitCommit` whose by-reference list differs from emls's
proposal cache (see above). Not reached by any config.

`ExternalJoin` with `psks` puts each PSK in the external commit as a
PreSharedKey proposal by value (`ExternalJoinParams::psks`, RFC 9420
§12.4.3.2) with a fresh nonce, and keeps it in the member's store.

`StateAuth` returns the epoch authenticator (§8.7); `Export` is
`MLS-Exporter` (§8.5). `Free` of an unknown handle succeeds: the runner
frees handles the client has retired (a removed member, a member moved into
a reinit).

## Results

`run.sh` on 2026-12-10, emls at 4a245d8, mls-implementations 2034fe7,
with the client offering all seven RFC 9420 suites. Each cell counts the
runs, over the suites emls offers that the peer also offers and both
handshake wire formats, in which emls and the peer both act (for `emls`
alone, every run: 7 suites x 2 formats per script). `deep_random` pairs
take one random assignment of clients per suite and format (`-random`),
since every assignment of two clients to its actors is out of reach. The
mls-rs harness offers suites 1 to 7, so every suite is crossed with it;
OpenMLS 0.9.2's interop client offers only 1, 2 and 3.

| Config / script | emls | emls+mls-rs | emls+openmls |
|-----------------|------|-------------|--------------|
| welcome_join (all 4) | 14/14 each | 28/28 each | 12/12 each |
| application (all 3) | 14/14 each | 28/28 each | 12/12 each |
| commit/add | 14/14 | 3360/3360 | 1440/1440 |
| commit/all_together_{alice,bob}_proposes | 14/14 | 840/840 | 192/360 (b) |
| commit/empty, external_psk, update | 14/14 | 28/28 | 12/12 |
| commit/group_context_extensions | 14/14 | 28/28 | 0/12 (b) |
| commit/remove | 14/14 | 420/420 | 180/180 |
| commit/resumption_psk | 14/14 | 28/28 | 0/12 (c) |
| external_join/normal, removing_prior, with_external_tree | 14/14 | 28/28 | 12/12 |
| external_join/with_more_members | 14/14 | 420/420 | 180/180 |
| external_join/with_psk | 14/14 (a) | 28/28 (a) | 12/12 (a) |
| external_proposals (all 8) | 14/14 each | all pass (196, 28 or 420 each) | 24/84 in external_add and group_context_extensions, 0 in the rest (d) |
| reinit (all 6) | 14/14 each | 420/420 each | 0/180 (b) |
| branch/base, external_tree, force_path | 14/14 each | 420/420 each | 0/180 (b) |
| branch/with_extensions | 14/14 | 196/420 (e) | 0/180 (b) |
| deep_random | 14/14 | 14/14 | 6/6 |

Suites 4 (X448, AES-256-GCM, Ed448), 5 (P-521) and 6 (X448,
ChaCha20-Poly1305, Ed448), first offered in this run, pass against
mls-rs in every script that passes in suites 1, 2, 3 and 7, with the
same counts in each suite; the one failing script, (e), fails alike in
all seven. Neither other peer offers them, so mls-rs 0.58's OpenSSL
backend is the only other implementation they are crossed with here.

(a) With emls as the joiner, its external commit carries the PSKs (see
RPCs), and mls-rs and OpenMLS members accept it. The mls-rs harness
stores the PSKs but never proposes them, so its runs as the joiner pass
without exercising PSKs.
(b) OpenMLS's interop client does not implement GroupContextExtensions
proposals, ReInit or branching (UNIMPLEMENTED, or `todo!()`, which resets
the stream). (c) An OpenMLS harness bug, see Findings. (d) OpenMLS's
interop client has `todo!()` for `CreateExternalSigner`,
`AddExternalSigner`, `ExternalSignerProposal` and `NewMemberAddProposal`.
The panic poisons its state lock, so every later run of the same script
fails too, and which runs pass depends on the order the runner takes
them: here the runs with emls as both the group creator and the external
signer pass in `external_add` and `group_context_extensions`. In an
earlier run (2026-12-09), the 24 `resumption_psk` runs with emls as the
external signer reached OpenMLS, which refused the proposal (see
Findings); in this one the lock was already poisoned.
(e) When emls branches with new group context extensions and an mls-rs
member joins the branch, mls-rs refuses the Welcome with
`ReInitExtensionsMismatch`. A peer departure, not an emls one; see
Findings. The other runs, with mls-rs creating the branch, pass because
the mls-rs harness ignores the extensions it is asked to set. The
2026-12-09 run counted 240/240 here with the same pins; its results
were not kept, so why it passed then is not established.

`cargo test` runs the `emls` column, except `deep_random` in suite 1 only
(the seven suites take about 45 minutes on a loaded machine; `run.sh`
runs them), and asserts the exact counts.

## Findings

Disagreements are adjudicated against RFC 9420; no implementation is
taken as the reference.

### emls bug found here, fixed

- **Reinit PSK nonce length.** `Group::resumption_psk_id` drew the nonce
  with the hash length of the group it was called on. A `reinit` PSK is
  injected into the new group, and RFC 9420 §8.4 wants KDF.Nh of that
  group's suite (§12.1.4 makes another length invalid). After a ReInit
  from suite 1 (SHA-256) to suite 7 (SHA-384), the new group's first
  commit therefore failed with `Check(PskNonce)`. emls now sizes the nonce
  for the ReInit's suite. `tests/emls_findings.rs` keeps the end-to-end
  reproduction, which now passes.

### emls gap, closed

- **PSKs in external commits.** §12.4.3.2 allows an external commit to
  carry PreSharedKey proposals by value (it discusses a `reinit` PSK there
  for resynchronizing members). `ExternalJoinParams` had no way to add
  them, so `ExternalJoin` with `psks` returned UNIMPLEMENTED; it now
  carries them (`ExternalJoinParams::psks`), and mls-rs and OpenMLS
  members accept emls's commit. Neither peer's harness visibly puts the
  PSKs in its own external commit (mls-rs's does not; OpenMLS's calls
  `load_psks` without proposing any), so emls's processing of such a
  commit from a peer is not exercised here; `crates/emls/tests/external_psk.rs`
  covers it between emls members.

### Other implementations

- **OpenMLS 0.9.2 refuses PreSharedKey (and ReInit) proposals from
  external senders.** `MlsGroup::process_external_message`
  (`openmls/src/group/mls_group/processing.rs`) accepts only Add, Remove
  and GroupContextExtensions proposals from an external sender and
  returns `UnsupportedProposalType` ("The proposal is invalid for the
  Sender of type External") for the rest, under a `TODO #151/#106`.
  §12.1.8 lists add, remove, psk, reinit and group_context_extensions as
  the types an external sender may send, and the registry's "Ext" column
  (§17.4) marks psk and reinit Y. Seen in `external_proposals/resumption_psk`
  when emls is the external signer: the commit by reference of the
  proposal fails at OpenMLS. emls and mls-rs accept it.
- **OpenMLS interop client: resumption PSK proposals.**
  `resumption_psk_proposal` does not record the proposal in
  `messages_out` (the external PSK and other proposal RPCs do), so when
  the commit comes back `HandleCommit` processes the client's own
  proposal, gets `OwnPrivateMessage` (or an error for a PublicMessage) and
  hits `unreachable!()`. The panic poisons the client's state mutex, after
  which every RPC panics too. A harness bug, not a protocol one; it fails
  `commit/resumption_psk` with OpenMLS. `run.sh` restarts every client for
  each script so that it spoils only that script.
- **The test runner's suite matrix.** `ClientPool.ScriptMatrix`
  (`interop/test-runner/main.go`) builds combinations over
  `p.suiteSupport[suite]`, the indices of the clients that support the
  suite, but then assigns actors `p.clients[combo[i]]` instead of
  `p.clients[clients[combo[i]]]`. In a suite only the second client
  offers, every actor goes to the first, which fails (with emls first,
  `createGroup` got `UnsupportedCipherSuite` in suites 4, 5 and 6 while
  emls's client offered only 1, 2, 3 and 7 and mls-rs all seven). Now
  that emls's client, which `run.sh` lists first, offers every suite
  either peer offers, the indices coincide in every suite and the bug no
  longer bites; the summary still counts only suites emls offers.
- **mls-rs 0.58 refuses a branch with new group context extensions.**
  `Group::join_subgroup` builds its expectations from the old group's
  context, extensions included, and refuses the Welcome with
  `ReInitExtensionsMismatch` when the new group's extensions differ
  (`mls-rs/src/group/resumption.rs`, `ResumptionGroupBuilder::join`,
  shared with ReInit, where comparing with the ReInit proposal's
  extensions is right). RFC 9420 §11.3 lists what a member joining a
  branch MUST check: the version and cipher suite equal the old group's,
  the epoch is 1, and each leaf matches a leaf of the old group. The
  extensions are not among them; only the section's opening sentence
  ("using the same parameters as the old group") could be read to
  require it, and the WG's own `branch/with_extensions` script branches
  with new extensions. emls checks what §11.3 lists and accepts such a
  branch. mls-rs's harness also ignores `CreateBranchRequest.extensions`
  (`branch_or_reinit` takes no extensions), so when mls-rs creates the
  branch the script passes without the extensions being set. Seen in
  `branch/with_extensions` whenever emls creates the branch and an mls-rs
  client joins it, in all seven suites (224 runs). Not filed upstream.
- **mls-rs harness 0.58.0.** `StateAuth` and `Export` return empty values
  (marked TODO), so for mls-rs the runner's state checks rest on the epoch
  authenticators returned by commits and joins; `ExternalJoin` stores its
  PSKs but never proposes them (above).

Apart from the branch extensions with mls-rs and the external-sender PSK
with OpenMLS above, no protocol disagreement was found between emls and
either peer in any script both implement, in any suite both offer. Every
emls-vs-emls run passes, in all seven suites.
