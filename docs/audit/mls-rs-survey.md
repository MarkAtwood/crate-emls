# What mls-rs has, and where emls stands

Surveyed 2026-12-09. mls-rs 0.58.0 (`mls-rs-core` 0.27.0, `mls-rs-codec`
0.7.1, `mls-rs-crypto-rustcrypto` 0.24.0, `mls-rs-identity-x509` 0.23.0)
was read from the cargo registry; the crates not published there
(`mls-rs-uniffi`, `mls-rs-ffi`, `mls-rs-crypto-awslc`, the fuzz targets,
the CI workflows) and the issues were read from github.com/awslabs/mls-rs
with `gh`, at `main` on the survey date. Each claim below was checked in
the source, not inferred from a name.

Paths: `mls-rs/` is `mls-rs-0.58.0/`, `core/` is `mls-rs-core-0.27.0/`,
`x509/` is `mls-rs-identity-x509-0.23.0/`, all under
`~/.cargo/registry/src/index.crates.io-*/`; `gh:` paths are on GitHub.
emls paths are at `b026b43`. Other changes to `crates/emls/src`, `fuzz/`
and the interop crates were in progress, so lines there may have moved.

Verdicts: **HAS IT**, **LACKS**, **PARTIAL**, **WON'T** (a deliberate
non-goal, see "Do not copy"). Value: H, M, L. Size: S under a day or two,
M a week, L more.

## Features, extensions and APIs

| # | Item | mls-rs evidence | emls | emls evidence | Value | Size |
|---:|---|---|---|---|---|---|
| 1 | Application policy over a commit's whole proposal list, with each proposal's sender and the committer (`MlsRules::filter_proposals`, run on send and on receipt) | `mls-rs/src/group/mls_rules.rs:141-177` | HAS IT | Added after this survey: `EpochSource::Commit` (`CommitCheck`, `crates/emls/src/registry.rs`) gives extension handlers the whole proposal list with each sender and the committer, on send and on receipt; `crates/emls/tests/commit_policy.rs` | H | M |
| 2 | Commit report: committer, external or not, authenticated data, the applied proposals, and who removed us (`CommitMessageDescription`, `NewEpoch.applied_proposals`, `CommitEffect::Removed { remover }`) | `mls-rs/src/group/message_processor.rs:78-83`, `:119-126`, `:276-286` | PARTIAL | `Received::Commit` has epoch, added, removed, reinit, uncommitted (`crates/emls/src/group.rs:202-228`); `Received::Removed` carries nothing (`:230`) | H | S |
| 3 | Signature-key rotation by commit (`CommitBuilder::set_new_signing_identity`) and by Update (`propose_update_with_identity`) | `mls-rs/src/group/commit.rs:313-323`; `mls-rs/src/group/mod.rs:1028` | HAS IT | Added after this survey: `LeafChange::signature_key` rotates the key by commit or by Update (`crates/emls/src/group/send.rs`); `crates/emls/tests/key_rotation.rs` | H | S-M |
| 4 | Padding policies: step function (default) and Padmé, chosen per message by `encryption_options` | `mls-rs/src/group/padding.rs:8-60`; `mls_rules.rs:114-127` | PARTIAL | a raw byte count, default 0 (`send.rs:186-187`, `:219`); no policy, so PrivateMessages leak exact lengths unless every caller pads | M | S |
| 5 | Credential validation given the time and the context (`IdentityProvider::validate_member(.., timestamp, MemberValidationContext)`; X.509 chains checked at a given time) | `core/src/identity/provider.rs:14-24`, `:49-53`; `x509/src/provider.rs:47-51` | PARTIAL | `ExtensionHandler::validate_leaf(leaf, group)` gets no time and no context (`registry.rs:169-173`); `ChainVerifier::verify(credential)` neither (`crates/emls-x509/src/lib.rs:273`), so expiry needs a clock in the verifier, against the no-clock tenet. mls-rs's own users want more context still (issue #363) | M | M |
| 6 | Extensions in the GroupInfo of a Welcome and of a published GroupInfo (`set_group_info_ext`, `group_info_message_internal`) | `mls-rs/src/group/commit.rs:201`; `mls-rs/src/group/mod.rs:1755-1830` | LACKS | `frame_group_info` writes only `external_pub` (and the tree) (`crates/emls/src/group/external.rs:309-320`); `CommitOptions` has no GroupInfo extensions (`send.rs:170-191`) | M | S |
| 7 | Peek the next application generation before signing, so it can go in authenticated data (defence against in-group forgery, eprint 2025/554) | `mls-rs/src/group/mod.rs:1950-1974` (feature `export_key_generation`) | LACKS | `Sent::generation` is known only after `send` (`send.rs:135-165`), but the AAD is fixed at `frame_application` | M | S |
| 8 | One Welcome per joiner (`single_welcome_message = false`), so joiners do not see each other's KeyPackage refs and the DS sends each joiner only its own secrets | `mls-rs/src/group/mls_rules.rs:49`; `commit.rs:841` | LACKS | one `welcome: Option<MlsMessage>` (`send.rs:290`); a caller can split it with `welcome::build_welcome` pieces only by hand | L-M | S |
| 9 | Custom proposals with a path rule and app-chosen validity | `mls_rules.rs:211`; `mls-rs/src/group/mod.rs:1255` | HAS IT | `ProposalHandler` with `requires_path`, `validate`, `apply` (`registry.rs:39-128`) | | |
| 10 | External senders and a server role (`ExternalGroup`: validate, cache proposals, propose Add/Remove/PSK/ReInit/GCE/custom) | `mls-rs/src/external_client/group.rs:191-524` | HAS IT | `HubGroup` (`crates/emls/src/hub.rs:129-438`); external senders checked (`engine.rs:877`) | | |
| 11 | Out-of-order keys: fixed `MAX_RATCHET_BACK_HISTORY = 1024` forward, skipped keys kept until used, no cap | `mls-rs/src/group/secret_tree.rs:21`, `:530-561`; issue #142 asks for both knobs | HAS IT (better) | `RatchetConfig { out_of_order_tolerance, maximum_forward_distance }`, persisted (`crates/emls/src/secret_tree.rs:31-51`) | | |
| 12 | Prior-epoch retention (`prior_epoch`, limit set on the storage provider, default 3) | `mls-rs/src/storage_provider/in_memory/group_state_storage.rs:33`, `:90-103` | HAS IT | `Policy::past_epochs`, `past_epoch_max_age` (`crates/emls/src/state.rs:343-359`) | | |
| 13 | Detached ("stateless") pending commits: `build_detached` returns `CommitSecrets`, `apply_detached_commit` | `commit.rs:375-397`; `mls-rs/src/group/mod.rs:1540-1559` | HAS IT | `CommitOutput.staged` is a value; `stage`/`merge` (`send.rs:283-298`, `:1158-1222`) | | |
| 14 | PSK storage and resumption/branch/ReInit | `core/src/psk.rs:116-128`; `commit.rs:229-271` | HAS IT | `PskStore` (`crates/emls/src/group.rs:53`); PSK in an external commit came later (`ExternalJoinParams::psks`) | | |
| 15 | By-reference proposals, `commit_required` before sending data | `mls-rs/src/group/mod.rs:1596-1600`, `:1425-1440` | HAS IT | `Check::CommitRequired` (`send.rs:691-696`) | | |
| 16 | Ratchet tree in or out of band (`ratchet_tree_extension`, `always_out_of_band_ratchet_tree`) | `mls_rules.rs:45-54` | HAS IT | `ratchet_tree_in_welcome` (`send.rs:182`), `frame_group_info(include_tree)` | | |
| 17 | Inspect a Welcome before joining (`examine_welcome_message`) | `mls-rs/src/client.rs:609` | HAS IT | `welcome::decrypt_group_secrets`, `decrypt_group_info` (`crates/emls/src/welcome.rs:117`, `:149`) | | |
| 18 | `tree_index`: maps from signature key, HPKE key and application identity to leaf, kept with the state; duplicate keys refused in O(log n); `member_with_identity` | `mls-rs/src/tree_kem/tree_index.rs:45-52`, `:147-175`; `mls-rs/src/group/mod.rs:1726` | PARTIAL | duplicates are checked per validation, not indexed; no lookup by identity. Not measured as a cost (see the OpenMLS survey on #2224) | L | S |
| 19 | GREASE, last-resort KeyPackages, SelfRemove | features `grease`, `last_resort_key_package_ext`, `self_remove_proposal` (`mls-rs/Cargo.toml`) | HAS IT | `crates/emls/src/grease.rs`; `emls-extensions`. mls-rs's SelfRemove uses 0xF003, so the two do not interoperate on it (`interop/README.md`) | | |
| 20 | Safe-extension HPKE to a member (`safe_encrypt_with_context_to_recipient`) | `mls-rs/src/group/mod.rs:594-640` | HAS IT | `emls-extensions` Safe Application Interface; `emls-targeted` | | |
| 21 | Delete the exporter secret after use (`delete_exporter`) | `mls-rs/src/group/mod.rs:1865` | LACKS | `export`/`export_in` keep the exporter for the epoch (`crates/emls/src/group.rs:382-437`) | L | S |
| 22 | Post-quantum suites | `core/src/crypto/cipher_suite.rs:71-79`: private-use 65001-65003, 65100 | HAS IT | draft-08 code points 0x0010-0x0022 (`emls-crypto-rustcrypto`, `pq`); the two do not share a PQ code point, so no PQ interop is possible | | |
| 23 | X.509 identity crate: chain validation, identity extraction, warnings, CSR writing (`X509RequestWriter`) | `x509/src/traits.rs:58-90`; `x509/src/provider.rs` | PARTIAL | `emls-x509` validates through `ChainVerifier` and checks the key binding; no CSR writing (out of scope) and no time (row 5) | L | — |
| 24 | Parallelism (`rayon`, default on): Welcome secrets per joiner, path HPKE, tree and KeyPackage validation | `commit.rs:797-812`; `mls-rs/src/tree_kem/kem.rs:211-228`; `mls-rs/src/group/proposal_filter/filtering_common.rs:321-340` | WON'T (in the core) | the core spawns no threads (`docs/design/core-api.md` §9). A caller-supplied "map in parallel" hook would keep that tenet; not proposed until a large-group benchmark shows the need | L | M |

## Storage, bindings, platforms

| # | Item | mls-rs evidence | emls | emls evidence | Value | Size |
|---:|---|---|---|---|---|---|
| 25 | `GroupStateStorage`: whole current state per write, prior epochs as lazily loaded `EpochRecord`s | `core/src/group/group_state.rs:66-108` | WON'T | keyed parts, one write per changed part (`state.rs:73-235`); mls-rs plans to drop the trait (issues #211, #212, #256) | | |
| 26 | Lazy loading of prior epochs (`GroupStateStorage::epoch`) | `core/src/group/group_state.rs:72-76` | LACKS | `Group::from_parts` loads every part. Past epochs keep only secrets and signature keys, default 2, so the gain is small | L | M |
| 27 | SQLite / SQLCipher storage provider | `mls-rs-provider-sqlite` (features `sqlite`, `sqlcipher` in `mls-rs/Cargo.toml`) | PARTIAL | `emls-driver` `Store` trait and `MemoryStore` (`crates/emls-driver/src/lib.rs:78`, `:554`); no SQL store. Firefox's MLS uses its own fork of mls-rs's SQLite provider (see "Users") | L | M |
| 28 | UniFFI bindings: Python and Kotlin tests, sync and async variants, storage callbacks | `gh:mls-rs-uniffi/src/lib.rs` (941 lines), `gh:mls-rs-uniffi/tests/*.py`, `*.kts` | PARTIAL | `bindings/uniffi`: Kotlin only, but with an external signer, `ChangeWriter`, generations and policy (`bindings/uniffi/README.md`); Swift/JS deferred; Python not planned | L | S |
| 29 | `mls-rs-ffi` | `gh:mls-rs-ffi/src/lib.rs`: only type aliases for an OpenSSL+SQLite+X.509 config | WON'T | nothing to take | | |
| 30 | WASM: CI runs the library, integration tests, RustCrypto, X.509 and WebCrypto crates under `wasm-pack test --headless --chrome` | `gh:.github/workflows/wasm_build.yml`; `mls-rs/webdriver.json` | LACKS | README says the core serves WebAssembly, but `scripts/check.sh:8-16` builds only `thumbv7em-none-eabi`; nothing builds or tests `wasm32` | M | S |
| 31 | Browser crypto backends (WebCrypto, CryptoKit) | `gh:mls-rs-crypto-webcrypto`, `gh:mls-rs-crypto-cryptokit` | LACKS | RustCrypto only (an aws-lc-rs FIPS 140-3 backend is deferred) | L | M |
| 32 | `cargo hack --each-feature` in CI | `gh:.github/workflows/features.yml` | LACKS | emls has few features; `clippy --all-features` only (`check.sh:13`) | L | S |

## Test infrastructure, benchmarks, docs

| # | Item | mls-rs evidence | emls | emls evidence | Value | Size |
|---:|---|---|---|---|---|---|
| 33 | WG test vectors and passive-client vectors | `mls-rs/src/group/interop_test_vectors/`, `mls-rs/src/tree_kem/interop_test_vectors.rs` | HAS IT | `emls-test-vectors`; `crates/emls/tests/passive_client.rs` | | |
| 34 | gRPC interop harness | `gh:mls-rs/test_harness_integration` | HAS IT | `interop/grpc` runs against it | | |
| 35 | Fuzz targets: `application_data`, `cipher_text`, `deserialize`, `export_secret`, `mls_message`, `process_bytes`, run in CI | `gh:mls-rs/fuzz/fuzz_targets/`; `gh:.github/workflows/fuzz.yml` | HAS IT | `fuzz/fuzz_targets/` (decode, group, hub, parts, process, welcome), the `group` target a group-evolution fuzzer | | |
| 36 | Benchmarks (criterion: add, application, commit, receive commit, serialize) tracked on every merge with `github-action-benchmark` | `mls-rs/benches/`; `gh:.github/workflows/benchmarks_merge.yml` | PARTIAL | `bench/` compares with OpenMLS, run by hand (`bench/run.sh`); mls-rs is not a comparison point, no history | M | M |
| 37 | Client-level scenario tests: removal while a commit is pending, external commit while a commit is pending, a joiner processing a sibling's update, a "weird tree" of mass removes then adds | `mls-rs/tests/client_tests.rs:754`, `:793`, `:864`, `:884` | PARTIAL | covered within emls (`tests/restart.rs`, `tests/concurrent_proposals.rs`, `tests/treekem.rs`) but not across implementations; see the interop list | M | S |
| 38 | Examples: basic, server, custom extensions and proposals, x509, large group commit sizes | `mls-rs/examples/` (`large_group.rs:17` sizes 2-129) | PARTIAL | `crates/emls/examples/quickstart.rs` only | L | S |
| 39 | Codec derive macros (`MlsSize`, `MlsEncode`, `MlsDecode`) | `mls-rs-codec-derive-0.2.0/src/lib.rs` | HAS IT | `emls-codec-derive`: `#[derive(Encode, Decode)]` for structs; enums keep hand-written tags (`docs/design/core-api.md` §2) | | |

## Do not copy

- **Proposal filters that rewrite the list** (`filter_proposals` may
  modify the `ProposalBundle`, `mls_rules.rs:159-163`). Rewriting on the
  receive side makes group agreement depend on every member running the
  same application code, invisibly. emls should take row 1 as a
  validate-only hook: refuse, never rewrite.
- **Storage owned by the library** (`GroupStateStorage`,
  `KeyPackageStorage`, `PreSharedKeyStorage` held by the `Client`,
  `core/src/key_package.rs:59`, `core/src/psk.rs:116`), whole-state
  snapshots per write, and epoch retention as a property of the storage
  provider. mls-rs's 1.x plan (#211, #212, #219, #256) moves toward what
  emls already does; issue #233 is a bug caused by it.
- **Sync and async from one source with `maybe_async` and
  `--cfg mls_build_async`.** Every public function carries both
  attributes; issue #325 reports the async build broken in 0.51. The
  sans-IO core plus the async driver avoids the duplication.
- **Signing keys handed to the library** (`set_new_signing_identity`
  takes a `SignatureSecretKey`, `commit.rs:313-316`). Key rotation in emls
  should stay a `SignRequest` naming the key.
- **Clock reads as a fallback**: `MlsTime::now()` when no time is given
  (`mls-rs/src/group/commit.rs:521`, `mls-rs/src/group/message_processor.rs:1027`,
  `mls-rs/src/client_builder.rs:692`).
- **Features that weaken RFC 9420, behind flags**: raw message keys
  (`secret_tree_access`, `mls-rs/src/group/mod.rs:1976-2005`; use the
  exporter), HPKE to a member without MLS domain separation
  (`non_domain_separated_hpke_encrypt_decrypt`, `mod.rs:544-580`),
  membership keys kept for past epochs so PublicMessages from them verify
  (`prior_epoch_membership_key`, `mod.rs:1270-1307`, documented by
  mls-rs as reducing RFC 9420's guarantees), groups starting at an epoch
  other than 0 (`custom_start_epoch`, `mls-rs/src/group/builder.rs:130-140`,
  documented as not compliant), and a custom-proposal encoding special-
  cased for one profile (`gsma_rcs_e2ee_feature`,
  `mls-rs/src/group/proposal.rs:324-340`). emls would put any such need in
  an add-on crate, never in the core.
- **Threads in the core** (`rayon` on by default, row 24).
- **Out-of-order history without a cap** (row 11 and the finding below).
- **Private-use PQ code points** (row 22): emls follows the draft's.

## Interop gaps: what emls and mls-rs do not yet exercise together

`interop/mls-rs` now exercises, in-process and exchanging only encoded
messages, with every member checking the epoch authenticator and an
exporter value after every step (`interop/README.md` lists the scenarios
by file):

- Suites 1, 2, 3 and 7 on mls-rs's RustCrypto backend, and 1, 2, 3, 5
  and 7 on its stable AWS-LC backend (`mls-rs-crypto-awslc` 0.28, behind
  the crate's `awslc` feature; aws-lc-sys 0.47 builds with `cc` and a C
  compiler).
- PrivateMessage handshakes from mls-rs (`encrypt_control_messages`);
  padding both ways (mls-rs's default step function only: its
  `PaddingMode` cannot be named outside the crate); out-of-order and late
  application data, within an epoch beyond emls's default tolerance of 5
  and across epoch changes.
- External and resumption PSKs, by value and by reference both ways, one
  needed by a joiner from its Welcome; branching both ways; ReInit both
  ways with a suite change from 1 to 7.
- External proposals from mls-rs's `ExternalGroup` to emls and from emls's
  `HubGroup` to mls-rs, each server role validating the other side's
  commits; Add, Remove, PreSharedKey, GroupContextExtensions and Update by
  reference both ways; leaf extension changes in each side's commits;
  signature-key rotation both ways.
- GroupContextExtensions with a private-use extension type and
  `required_capabilities` requiring it; a custom proposal type both
  register, with and without a path.
- A 51-member mixed group with mass removes then adds, blanks, unmerged
  leaves and truncation; commits (a commit, an external commit, a removal)
  arriving while the receiver's own commit is pending, both ways; resync
  by external commit both ways; one Welcome per joiner and trees out of
  band both ways.
- GREASE: mls-rs's `grease` feature is on by default in the crate, so
  every mls-rs test runs greased, and emls members add GREASE values to
  their capabilities, leaves and KeyPackages.
- X.509 credentials: `mls-rs-identity-x509` with RustCrypto's validator
  against `emls-x509`, from one Ed25519 test CA.

No disagreement on RFC 9420 was found. Two mls-rs API defects were
(`interop/README.md`, Findings): `Group::branch` and
`ReinitClient::commit` ignore their timestamp when checking the added
KeyPackages' lifetimes and use the system clock, which the tests work
around; and `PaddingMode` is not exported.

Still not exercised:

1. **Suites 4 and 6.** No mls-rs backend this harness builds implements
   them (RustCrypto has 1, 2, 3 and 7, AWS-LC adds 5); mls-rs's OpenSSL
   harness offers 1-7, so offering 4 and 6 in the gRPC client
   (`interop/grpc/src/handles.rs:48-56`) is the cheap way (mind the
   runner's suite-matrix bug noted there).
2. **Padme and unpadded PrivateMessages from mls-rs**, until mls-rs
   exports `PaddingMode`.
3. **mls-rs's retention of past epochs**, which it trims only when the
   group is written to storage; the tests never write, so its bound on
   late messages is not exercised.
4. **Branch extensions** (issue #386, below): the subgroups share their
   parent's (empty) extensions, so mls-rs's equality check is not hit.
5. **SelfRemove and the post-quantum suites**, which cannot interoperate:
   mls-rs 0.58 numbers SelfRemove 0xF003 (emls 0x000a, the draft's) and
   its PQ suites with private-use points 0xFDE9-0xFDEB and 0xFE4C.

## Conformance findings in mls-rs

1. **No maximum total lifetime for LeafNodes.** RFC 9420 §7.2:
   "Applications MUST define a maximum total lifetime that is acceptable
   for a LeafNode, and reject any LeafNode where the total lifetime is
   longer than this duration." mls-rs checks only that the current time
   lies within `[not_before, not_after]`
   (`mls-rs/src/tree_kem/leaf_node_validator.rs:73-83`,
   `mls-rs/src/tree_kem/lifetime.rs:61-63`); its configured lifetime is
   used only to stamp its own KeyPackages
   (`mls-rs/src/client_builder.rs:846-850`). No code compares
   `not_after - not_before` with a bound on receipt, and
   `IdentityProvider` gets no lifetime to do it in. A KeyPackage valid
   from 0 to 2^64 − 1 is accepted. emls enforces
   `Policy::max_leaf_lifetime`.
2. **No limit on how many skipped keys are kept** (a SHOULD, not a MUST).
   RFC 9420 §15.3: "Applications SHOULD define a policy on how long to
   keep unused nonce and key pairs for a sender, and the maximum number to
   keep." mls-rs bounds each jump at 1024 generations but keeps every
   skipped key until it is used (`mls-rs/src/group/secret_tree.rs:530-561`),
   and offers the application no setting, so a member that jumps 1024
   generations per message makes every receiver store and persist keys
   without bound for the epoch. Acknowledged upstream in issue #142.

Unsure: **branch extensions** (issue #386). mls-rs requires a subgroup's
GroupContext extensions to equal its parent's
(`mls-rs/src/group/resumption.rs:53`, `:328-329`). §11.3 says a subgroup
uses "the same parameters as the old group" and lists the checks a
joiner makes (version, suite, epoch 1, matching leaves), which do not
include extensions. Whether "parameters" covers extensions is not clear,
so this is not counted.

No other disagreement was found; mls-rs refuses non-zero PrivateMessage
padding (§6.3.1, `framing.rs:250-258`) and checks PSK nonce lengths
(§8.4, `mls-rs/src/group/proposal_filter/filtering_common.rs:407-435`).

## Users

Sourced only; nothing below is inferred.

- **Firefox** builds an MLS component, `security/mls/mls_gk` in
  mozilla-firefox/firefox, which depends on `mozilla/mls-platform-api`
  0.42.1; that crate depends on `mls-rs` 0.56 with an NSS crypto provider
  and a SQLite provider of its own
  (github.com/mozilla/mls-platform-api, `mls-platform-api/Cargo.toml`).
  Firefox gates it behind the pref `dom.origin-trials.mls.state`
  (`modules/libpref/init/StaticPrefList.yaml`), an origin trial.
- **AOSP** vendors `mls-rs`, `mls-rs-core` and `mls-rs-codec` in
  `external/rust/android-crates-io` (mirror:
  github.com/msft-mirror-aosp/platform.external.rust.android-crates-io,
  `crates/mls-rs/Android.bp`: `libmls_rs`, available to the platform and
  any APEX, min SDK 29). What in Android uses it was not found.
- **AGNTCY SLIM** ("Secure Low-Latency Interactive Messaging",
  github.com/agntcy/slim) depends on `mls-rs` with the AWS-LC
  post-quantum provider natively and WebCrypto on wasm32
  (`crates/mls/Cargo.toml`). Whether it is in production was not found.
- **AWS Wickr**: no public source was found that says whether it uses
  mls-rs. The project's earliest commits use wickr.com addresses (below),
  which shows where the code was written, not what ships it.
- crates.io reports 490,077 downloads, 171,159 in the last 90 days.

## Project health

From `gh` against awslabs/mls-rs and the crates.io API, 2026-12-09.

- **History.** First commit 2021-02-06; the repository was created on
  GitHub 2023-11-06; the first crates.io release was mls-rs 0.34.0 on
  2023-11-08 (the crate was created then; 50 versions since). 957
  commits on `main`, from 28 GitHub accounts.
- **Commits, last 24 months** (since 2024-12-09): 135 on `main`, 0-11 a
  month; none in 2025-11, 2025-12 or 2026-05.
- **Releases, last 24 months:** 26 mls-rs versions, 0.43.2 (2024-12-23)
  to 0.58.0 (2026-11-18), one yanked (0.55.3); a gap from 0.51.0
  (2025-09-04) to 0.52.0 (2026-01-26), otherwise a release every 2-8
  weeks. Every minor release is breaking under 0.x.
- **Issues and PRs:** 33 issues open, 50 closed; 10 PRs open, 303
  merged, 30 closed unmerged. Since 2024-12-09: 36 issues and 167 PRs
  opened, 142 PRs merged.
- **Who merges.** Of the 142 PRs merged in 24 months, 104 were merged by
  `mulmarta`, 37 by `tomleavy`, 1 by `chinmayeebandal`; of the 58 merged
  in the last 12 months, 57 by `mulmarta` and 1 by `chinmayeebandal`.
- **Response time.** "Maintainer" here means the three accounts that
  merged PRs in the period (GitHub's author-association field is
  unreliable for them: their org membership is not public). For the 24
  issues opened since 2025-12-09 by others, 4 had a maintainer comment,
  median 86.6 days after opening; 20 had none. For the 41 PRs opened by
  others in that period (bots included), 27 had a maintainer comment or
  review, median 1.4 days; 14 had none.
- **Roadmap signals.** Eight open issues titled `[1.x]` (#207 to #256)
  describe moving storage out of the library; open issues #370 and #376
  ask for a mobile, persistence and audit roadmap. The README states that
  mls-rs "has not yet received a full security audit by a 3rd party".

### Main contributors

Commit counts are over all of `main`. The domain is that of the commit
author email, which shows the affiliation the contributor used for those
commits, nothing more. "Profile" quotes the contributor's own GitHub
profile on the survey date.

| Name (as committed) | Login | Commits | Active | Commit email domains | Profile |
|---|---|---:|---|---|---|
| Tom Leavy | `tomleavy` | 320 | 2021-07 to 2025-10 | amazon.com | "Chief Technologist @ DBGorilla" (github.com/tomleavy) |
| (unlinked to a login) Tom Leavy, Alberto Rosado | — | 71 | 2021-02 to 2022-03 | wickr.com (70), icloud.com (1) | — |
| Marta Mularczyk | `mulmarta` | 278 | 2022-04 to 2026-12 | GitHub noreply (250), amazon.ch (24, from 2026-06), amazon.com (4) | none stated |
| Stephane Raux | `stefunctional` | 154 | 2021-12 to 2024-10 | GitHub noreply (106), amazon.com (48, to 2022-04) | none stated |
| Martin Geisler | `mgeisler` | 50 | 2024-01 to 2025-06 | google.com (48), geisler.net (2) | company "@ProtonMail" (github.com/mgeisler) |
| Alberto Rosado | `albe-rosado` | 21 | 2022-04 to 2023-02 | amazon.com | company "AWS" (github.com/albe-rosado) |
| Ellen Arteca | `emarteca` | 16 | 2025-02 to 2026-06 | gmail.com | "Android security engineer at Google" (github.com/emarteca) |
| Jakob Melendez | `jakobmel` | 12 | 2022-06 to 2022-08 | GitHub noreply | — |

Twenty further accounts have five commits or fewer, with domains
including cloudflare.com, ieee.org and glandium.org.

Not included: career histories before and after the project, papers and
patents. They are not needed to judge the project's health, and
collecting them into one document would be a profile of each person,
not of the project.
