# emls vs OpenMLS and mls-rs benchmarks

Time, instruction counts and memory of emls (through the core `Group` API
and through `Driver<MemoryStore>`), of OpenMLS and of mls-rs, on the same
operations, group sizes and cipher suite.

This directory is its own cargo workspace, like `interop/*`, so OpenMLS,
mls-rs, criterion and their dependencies stay out of the main workspace
and its `cargo deny` check. emls is used by path (`../crates/*`), through its public
API only.

## Running

```sh
./run.sh                      # everything; writes results/summary.md
BENCH_SIZES=2,10 ./run.sh     # fewer sizes
BENCH_CPU= ./run.sh           # no CPU pinning (default: taskset -c 2)
CRITERION_ARGS="--warm-up-time 1 --measurement-time 3" ./run.sh   # the default
BENCH_INSTRUCTIONS=0 ./run.sh # no instruction counts

cargo bench --bench time -- encrypt          # one criterion group
cargo run --release --bin memory             # memory tables only
./instructions.sh                            # instruction counts only
cargo clean                                  # build output is large
```

`run.sh` builds in release mode, runs the memory binary
(`results/memory.md`, `results/memory.tsv`), then criterion
(`results/time.log`, `target/criterion/`), then, if valgrind is
installed, `instructions.sh` (`results/instructions.tsv`), then `summary`
writes `results/summary.md`. A full run at 2, 10, 100 and 1000 members
takes about 11 minutes of memory and criterion on the machine below,
and the instruction counts about 15 minutes more on 8 parallel jobs.

## What is measured

Each implementation builds a group of `n` members with **one commit that
adds `n - 1` members** (with an UpdatePath). Two members are live: A
(leaf 0) commits and sends, B (leaf 1) receives. The other `n - 2` leaves
belong to KeyPackages whose owners never join. Every message crosses
between members as encoded bytes, and the receiver's decoding is measured.

| op | measured | unmeasured, to keep A and B in step |
|---|---|---|
| `encrypt` | A encrypts 100 B of application data and encodes it | B decrypts it |
| `decrypt` | B decodes and decrypts it | A encrypts |
| `commit` | A commits with an UpdatePath and no proposals, and merges | B processes it |
| `process_commit` | B decodes, processes and merges that commit | A commits |
| `add_member` | A decodes (and, for OpenMLS, validates) a KeyPackage, commits an Add with an UpdatePath and merges | fresh KeyPackage; B processes; A removes the new member; B processes |
| `join_welcome` | the new member decodes the Welcome (ratchet tree included) and joins | KeyPackage; A adds; B processes; A removes; B processes |

Removing the added member truncates the tree again, so every iteration of
every operation runs at the same group size.

The calls per implementation:

| op | emls core | emls driver | OpenMLS | mls-rs |
|---|---|---|---|---|
| encrypt | `frame_application`, sign, `send` | `Driver::send_application` | `create_message` | `encrypt_application_message` + `write_to_storage` |
| decrypt, process | `Group::process` | `Driver::process` | `process_message` (+ `merge_staged_commit`) | `process_incoming_message_with_time` + `write_to_storage` |
| commit, add | `commit` + `drive` + `stage` + `merge` | `Driver::commit` + `Driver::merge` | `self_update` / `add_members` + `merge_pending_commit` | `commit_builder()` (+ `add_member`) `.build()` + `apply_pending_commit` + `write_to_storage` |
| join | `Group::join` | `Driver::join` | `StagedWelcome::new_from_welcome` + `into_group` | `Client::join_group` + `write_to_storage` |

The emls core variant drops the `Changes` each call returns; it still
stages a commit before merging, as a persisting caller must. The emls
driver writes every change to a `MemoryStore` (one store per member)
before the group in memory moves on. OpenMLS always writes through its
storage provider, here `openmls_memory_storage::MemoryStorage` inside
`OpenMlsRustCrypto`. mls-rs keeps changes in memory until the caller
calls `Group::write_to_storage`, which writes a snapshot of the whole
group state (tree, secret tree, ratchets) plus any new prior-epoch
record; the mls-rs side calls it inside every measured operation, as a
persisting client must before acting on the result, into a
`GroupStateStorage` of its own (`CountingStore` in
`src/mls_rs_side.rs`, a `BTreeMap` that counts the bytes written, like
`MemoryStore`). mls-rs applies a received commit as it processes it; it
has no separate merge step.

### Time (`benches/time.rs`)

criterion 0.8, `iter_custom`: only the measured column above is inside the
clock reads. 30 samples at n < 100; 10 flat samples at n >= 100. Run with
`--warm-up-time 1 --measurement-time 3`. Tables report criterion's median.

### Memory (`src/bin/memory.rs`)

A counting `#[global_allocator]` wrapping `System`; no clock. Per
operation, after one unmeasured warm-up round, the mean over 10 rounds
(n <= 10), 5 (n = 100) or 3 (n = 1000) of:

- **bytes allocated**: every allocation's size; a `realloc` counts as a new
  block of its new size;
- **peak live heap** above the live heap at the start of the operation;
- **bytes written**: for emls, `MemoryStore::bytes_written()` (value bytes
  of every `put`), and for mls-rs, the same count kept by its
  `CountingStore`; for all, the value bytes new or changed between
  snapshots of the acting member's store before and after the operation.
  The snapshot figure is a lower bound: a value rewritten with the same
  bytes, or written and erased within the operation, is not seen. OpenMLS's
  `MemoryStorage` keeps no counter, so only the snapshot figure exists for
  it.

At rest, for B: the **heap** of its group as loaded from storage
(`Driver::load`, `MlsGroup::load`) or, for emls core, as a clone; and the
**persisted size**, keys plus values of every entry in B's store. The
signature key pair is never stored on either side; anything else in B's
OpenMLS store (11 entries) is counted. For mls-rs it is the group-state
store only (one state snapshot plus up to two prior-epoch records); its
KeyPackage store is separate and empty once B has joined.

mls-rs with AWS-LC is timed and counted but not in the memory tables:
AWS-LC allocates through C's `malloc`, which the counting allocator does
not see.

### Instruction counts (`src/bin/instructions.rs`, `instructions.sh`)

Wall-clock time on a shared machine moves by tens of percent between
runs; the number of instructions an operation retires does not.
`instructions.sh` runs the `instructions` binary under valgrind's
callgrind, once per side, operation and size, collecting only inside the
measured operation (the same calls as the time benchmark, the unmeasured
keep-in-step work excluded), and divides by the rounds: 10 at n <= 10,
3 at n = 100, 1 at n = 1000, after one unmeasured warm-up round.
Instruction counts are not time: they ignore cache misses, and a SIMD
instruction does more work than a scalar one, so a backend that uses
AVX2 or SHA extensions (AWS-LC more than RustCrypto) looks cheaper by
count than by time, and the comparisons between the RustCrypto sides
are the like-for-like ones.

## Settings and fairness

| setting | emls | OpenMLS | mls-rs |
|---|---|---|---|
| suite | 1, `MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519` | same | same (`CURVE25519_AES128`) |
| crypto | `emls-crypto-rustcrypto` (RustCrypto) | `openmls_rust_crypto` 0.6.0 (RustCrypto) | `mls-rs-crypto-rustcrypto` 0.24.0 (RustCrypto); separately, `mls-rs-crypto-awslc` 0.28.0 (AWS-LC), labelled `mls-rs-awslc` |
| features | default | default | `std`, `rfc_compliant`, `tree_index`, `fast_serialize`: the defaults without `rayon` |
| threads | one | rayon (OpenMLS 0.9 always encrypts path secrets with `par_iter`, `treesync/treekem.rs:75`); one CPU under `run.sh`; one thread, the measured one, in the instruction counts | one (`rayon` off; with it, mls-rs parallelises path encryption, Welcome secrets and validation) |
| randomness | ChaCha20 (`rand_chacha`), fixed seed | ChaCha20 (`rand_chacha`), seeded from the OS | the backend's OS generator (`getrandom`; AWS-LC's own DRBG) |
| handshake wire format | `PRIVATE_MESSAGE` for every commit | `PURE_CIPHERTEXT_WIRE_FORMAT_POLICY` (OpenMLS default) | `EncryptionOptions { encrypt_control_messages: true }` |
| UpdatePath | `force_path: true` on every commit | `self_update`, `add_members` and `remove_members` always send one | `CommitOptions::path_required` |
| cached proposals in commits | `include_cached: false` (none exist) | none pending | none pending |
| ratchet tree in Welcome | `ratchet_tree_in_welcome: true` | `use_ratchet_tree_extension(true)` | `CommitOptions::ratchet_tree_extension` (default) |
| out-of-order tolerance / max forward distance | 5 / 1000 (default) | 5 / 1000 (default, set explicitly) | fixed in mls-rs (`out_of_order` feature): skipped keys kept, at most 1024 generations ahead |
| past epochs kept | `past_epochs: 2` (default): secret tree, exporter tree, context and signature keys of each, plus its resumption secret | `max_past_epochs(2)` (default 0), `number_of_resumption_psks(3)` (default 0) | 2 prior-epoch records (`prior_epoch` feature; the bench store trims to 2, mls-rs's in-memory store keeps 3) |
| padding, authenticated data | 0, empty | 0, empty | `PaddingMode::None`, empty |
| lifetimes | checked (`LifetimePolicy::Enforce`, fixed `now`); KeyPackages valid 0..u64::MAX | checked against OpenMLS's clock; default KeyPackage lifetime | checked against a fixed time (`commit_time`, `process_incoming_message_with_time`); default KeyPackage lifetime |
| credentials | Basic | Basic | Basic |

Caveats:

- **Primitive versions differ.** Three backends are RustCrypto, but at
  different releases: emls uses `aes-gcm` 0.11, `ed25519-dalek` 3, `hpke`
  0.15; `openmls_rust_crypto` 0.6.0 uses `aes-gcm` 0.10, `ed25519-dalek`
  2.2, `hpke-rs` 0.7; `mls-rs-crypto-rustcrypto` 0.24.0 uses the same
  `aes-gcm` 0.11 and `ed25519-dalek` 3 as emls, `x25519-dalek` 3, and
  mls-rs's own HPKE (`mls-rs-crypto-hpke` 0.22). Small
  per-primitive differences add up in the `n`-proportional operations.
  AWS-LC is C and assembly, with AES-NI, AVX2 and SHA extensions where
  the CPU has them.
- **mls-rs writes snapshots.** Every `write_to_storage` writes the whole
  group state, so its bytes written per operation grow with the group,
  where the emls driver writes only the parts that changed. Writing is
  inside the measured window on every mls-rs operation, as it is for the
  emls driver and OpenMLS; the emls core figures are the only ones
  without persistence.
- **Retention is similar, not identical.** emls keeps more per past epoch
  (exporter tree, group context, every member's signature key) than OpenMLS
  keeps for `max_past_epochs` (message secrets and leaves). Setting
  OpenMLS's retention to 2 past epochs makes its storage larger than its
  default would.
- **Tree shape.** The group is built in one commit, so all parent nodes
  except those on A's (and later B's) direct path are blank. Every
  UpdatePath therefore encrypts to about `n - 1` leaves, the worst case,
  and is the same for both implementations. A group whose members have all
  committed would be cheaper on both sides.
- **The driver's store is in memory.** `MemoryStore` copies bytes into a
  `BTreeMap`; a real store adds I/O that this does not measure. Likewise
  OpenMLS's `MemoryStorage` serializes to JSON into a `HashMap` behind a
  `RwLock`.
- **OpenMLS validates KeyPackages explicitly** (`KeyPackageIn::validate`),
  and that call is inside the `add_member` measurement; emls validates the
  KeyPackage inside `commit`. Both pay for it.
- **Threads.** OpenMLS (always) and mls-rs (with its default `rayon`
  feature) spread a large commit's HPKE encryptions over threads; emls
  runs on the caller's thread only. `run.sh` pins the process to one CPU,
  so the timings here compare single-core work. Unpinned, on a multi-core
  machine, wall-clock comparisons favour the multi-threaded libraries on
  large commits, adds and joins, while the total work (the instruction
  counts) stays the same. The instruction counter gives OpenMLS a
  one-thread rayon pool on the measuring thread
  (`ThreadPoolBuilder::use_current_thread`): callgrind's
  `--toggle-collect` counts only the thread inside the measured function,
  and with rayon's own workers it missed OpenMLS's path encryption (19 M
  instead of 127 M instructions for a commit at n = 100).
- **Timing noise.** The machine was shared with other heavy jobs during the
  run (see the load average in the results); the process was pinned to one
  performance core. Treat differences under about 15% at n <= 10 as noise.
  The memory figures are deterministic up to allocator-independent
  variation (a few bytes from RNG-dependent encodings).

## Results

The time table is one run of `run.sh` on 2026-12-10, emls's crates at
`8ebb40a`. The instruction counts, the memory and storage tables and
the work counts are from 2026-12-09 (`instructions.sh` and the memory
binary), emls's crates with the tree hash cache and
the X25519 `Encap`, every side rerun. OpenMLS 0.9.2 (`openmls_rust_crypto` 0.6.0,
`openmls_memory_storage` 0.6.0, `openmls_basic_credential` 0.6.0);
mls-rs 0.58.0 (`mls-rs-core` 0.27.0, `mls-rs-crypto-rustcrypto` 0.24.0,
`mls-rs-crypto-awslc` 0.28.0). rustc 1.100.0, criterion 0.8.2,
`--warm-up-time 1 --measurement-time 3`, valgrind's callgrind for the
instruction counts.

Machine: Intel(R) Core(TM) Ultra 5 125H, 18 logical CPUs (4 P-cores with
2 threads each, 8 E-cores, 2 LP E-cores), the time benchmark pinned to
CPU 2. Other heavy jobs shared it: load average about 90 when the run
started, 3.5 at its end. The timings moved by up to 2x between
neighbouring rows (the emls driver's commit at n = 2 took 940 µs against
the core's 362 µs, though the two retire the same instructions), so read
the instruction counts for CPU cost and the time table only for gross
differences. Earlier runs, comparing emls before and after its two-phase
operations, are in this file's history.

#### Time (median)

| op | n | emls core | emls driver | OpenMLS | mls-rs | mls-rs (AWS-LC) | driver / OpenMLS | driver / mls-rs |
|---|---|---|---|---|---|---|---|---|
| encrypt | 2 | 39.0 µs | 64.9 µs | 78.6 µs | 39.4 µs | 19.4 µs | 0.83 | 1.64 |
| encrypt | 10 | 42.9 µs | 48.0 µs | 99.8 µs | 98.2 µs | 91.0 µs | 0.48 | 0.49 |
| encrypt | 100 | 52.3 µs | 51.6 µs | 59.7 µs | 391.3 µs | 322.7 µs | 0.86 | 0.13 |
| encrypt | 1000 | 36.2 µs | 37.9 µs | 46.2 µs | 958.8 µs | 947.8 µs | 0.82 | 0.04 |
| decrypt | 2 | 54.0 µs | 80.8 µs | 135.5 µs | 54.9 µs | 66.0 µs | 0.60 | 1.47 |
| decrypt | 10 | 46.1 µs | 42.4 µs | 137.0 µs | 155.0 µs | 79.5 µs | 0.31 | 0.27 |
| decrypt | 100 | 121.7 µs | 48.0 µs | 57.5 µs | 411.3 µs | 199.6 µs | 0.83 | 0.12 |
| decrypt | 1000 | 37.0 µs | 44.1 µs | 48.3 µs | 1.13 ms | 923.7 µs | 0.91 | 0.04 |
| commit | 2 | 362.1 µs | 940.4 µs | 432.0 µs | 223.2 µs | 250.1 µs | 2.18 | 4.21 |
| commit | 10 | 1.08 ms | 1.23 ms | 2.56 ms | 2.74 ms | 846.6 µs | 0.48 | 0.45 |
| commit | 100 | 23.69 ms | 10.03 ms | 9.66 ms | 19.92 ms | 5.38 ms | 1.04 | 0.50 |
| commit | 1000 | 72.75 ms | 90.79 ms | 62.14 ms | 80.73 ms | 34.02 ms | 1.46 | 1.12 |
| process_commit | 2 | 273.4 µs | 403.3 µs | 260.7 µs | 202.4 µs | 165.7 µs | 1.55 | 1.99 |
| process_commit | 10 | 337.1 µs | 330.2 µs | 1.16 ms | 791.1 µs | 561.4 µs | 0.28 | 0.42 |
| process_commit | 100 | 986.8 µs | 1.01 ms | 1.89 ms | 798.8 µs | 582.2 µs | 0.54 | 1.27 |
| process_commit | 1000 | 4.44 ms | 5.34 ms | 8.71 ms | 3.25 ms | 2.62 ms | 0.61 | 1.64 |
| add_member | 2 | 1.25 ms | 879.9 µs | 559.4 µs | 504.5 µs | 335.8 µs | 1.57 | 1.74 |
| add_member | 10 | 1.86 ms | 1.31 ms | 2.74 ms | 3.11 ms | 1.62 ms | 0.48 | 0.42 |
| add_member | 100 | 12.98 ms | 9.00 ms | 11.75 ms | 13.23 ms | 4.15 ms | 0.77 | 0.68 |
| add_member | 1000 | 76.82 ms | 76.32 ms | 80.04 ms | 67.81 ms | 33.88 ms | 0.95 | 1.13 |
| join_welcome | 2 | 330.7 µs | 345.9 µs | 356.4 µs | 356.0 µs | 229.9 µs | 0.97 | 0.97 |
| join_welcome | 10 | 734.4 µs | 1.76 ms | 756.6 µs | 1.70 ms | 1.42 ms | 2.32 | 1.04 |
| join_welcome | 100 | 6.40 ms | 6.19 ms | 12.54 ms | 7.81 ms | 3.86 ms | 0.49 | 0.79 |
| join_welcome | 1000 | 43.66 ms | 48.81 ms | 64.24 ms | 36.44 ms | 36.49 ms | 0.76 | 1.34 |

#### Instructions per operation (callgrind, millions)

| op | n | emls core | emls driver | OpenMLS | mls-rs | mls-rs (AWS-LC) | driver / OpenMLS | driver / mls-rs |
|---|---|---|---|---|---|---|---|---|
| encrypt | 2 | 0.58 M | 0.59 M | 0.62 M | 0.62 M | 0.23 M | 0.95 | 0.94 |
| encrypt | 10 | 0.58 M | 0.59 M | 0.63 M | 0.72 M | 0.32 M | 0.93 | 0.81 |
| encrypt | 100 | 0.58 M | 0.59 M | 0.65 M | 1.75 M | 1.36 M | 0.91 | 0.33 |
| encrypt | 1000 | 0.58 M | 0.59 M | 0.79 M | 12 M | 12 M | 0.75 | 0.05 |
| decrypt | 2 | 0.50 M | 0.51 M | 0.58 M | 0.53 M | 0.60 M | 0.87 | 0.96 |
| decrypt | 10 | 0.51 M | 0.51 M | 0.59 M | 0.63 M | 0.70 M | 0.86 | 0.81 |
| decrypt | 100 | 0.51 M | 0.51 M | 0.62 M | 1.66 M | 1.74 M | 0.83 | 0.31 |
| decrypt | 1000 | 0.50 M | 0.51 M | 0.76 M | 12 M | 12 M | 0.67 | 0.04 |
| commit | 2 | 4.33 M | 4.35 M | 4.42 M | 3.86 M | 1.81 M | 0.98 | 1.13 |
| commit | 10 | 14 M | 14 M | 16 M | 14 M | 7.39 M | 0.91 | 1.02 |
| commit | 100 | 112 M | 112 M | 127 M | 115 M | 64 M | 0.88 | 0.98 |
| commit | 1000 | 1078 M | 1079 M | 1228 M | 1109 M | 617 M | 0.88 | 0.97 |
| process_commit | 2 | 2.67 M | 2.68 M | 3.26 M | 2.53 M | 2.06 M | 0.82 | 1.06 |
| process_commit | 10 | 4.08 M | 4.10 M | 5.69 M | 3.93 M | 2.95 M | 0.72 | 1.04 |
| process_commit | 100 | 7.77 M | 7.79 M | 19 M | 8.54 M | 6.56 M | 0.41 | 0.91 |
| process_commit | 1000 | 36 M | 36 M | 139 M | 44 M | 39 M | 0.26 | 0.82 |
| add_member | 2 | 8.05 M | 8.07 M | 7.71 M | 6.29 M | 3.74 M | 1.05 | 1.28 |
| add_member | 10 | 18 M | 18 M | 19 M | 16 M | 9.16 M | 0.97 | 1.13 |
| add_member | 100 | 121 M | 121 M | 134 M | 118 M | 66 M | 0.90 | 1.03 |
| add_member | 1000 | 1137 M | 1137 M | 1272 M | 1123 M | 627 M | 0.89 | 1.01 |
| join_welcome | 2 | 4.22 M | 4.23 M | 4.09 M | 3.21 M | 2.96 M | 1.04 | 1.32 |
| join_welcome | 10 | 8.75 M | 8.76 M | 8.89 M | 7.33 M | 7.63 M | 0.99 | 1.20 |
| join_welcome | 100 | 58 M | 58 M | 61 M | 55 M | 61 M | 0.95 | 1.07 |
| join_welcome | 1000 | 546 M | 548 M | 614 M | 534 M | 597 M | 0.89 | 1.02 |

#### Work per operation

What each side computes in one operation at n = 1000, counted as calls
in a callgrind run that zeroes its counters on entering the measured
operation and dumps them before the next one (`--zero-before`,
`--dump-before`). "emls before" is emls at `d191a6c`, before the
tree hash cache and the X25519 `Encap`; mls-rs's commit and add are what is left of a
round after subtracting its processing, which it inlines into the round
where callgrind cannot separate it. Each HPKE seal is one variable-base
X25519 Diffie-Hellman and one ephemeral key pair (a fixed-base
multiplication); key derivations for the path nodes add one fixed-base
multiplication each. OpenMLS's ed25519-dalek 2 signs under names these
counts do not match.

| work at n = 1000 | commit: emls before | after | mls-rs | OpenMLS | process_commit: emls before | after | mls-rs | OpenMLS | add_member: emls before | after | mls-rs | OpenMLS |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| HPKE seals | 999 | 999 | 999 | 999 | 0 | 0 | 0 | 0 | 1000 | 1000 | 999 | 1000 |
| HPKE opens | 0 | 0 | 0 | 0 | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 |
| X25519 DH, variable base | 999 | 999 | 999 | 999 | 1 | 1 | 1 | 1 | 1000 | 1000 | 1000 | 1000 |
| fixed-base scalar multiplications | 2009 | 1010 | 1010 | 1011 | 11 | 11 | 10 | 11 | 2011 | 1011 | 1011 | 1012 |
| Ed25519 verifications | 2 | 2 | 0 | 0 | 2 | 2 | 2 | 2 | 5 | 5 | 4 | 2 |
| Ed25519 signatures | 2 | 2 | 3 | n/a | 0 | 0 | 0 | n/a | 3 | 3 | 3 | n/a |
| tree-hash node hashes | 6130 | 19 | 33 | 6130 | 4083 | 19 | 33 | 6130 | 6130 | 33 | 77 | 6130 |
| parent hashes | 10 | 10 | 10 | 10 | 10 | 10 | 10 | 10 | 10 | 10 | 10 | 10 |
| HKDF-Expand calls | 5091 | 5091 | 4067 | 5066 | 74 | 74 | 72 | 72 | 5099 | 5099 | 4071 | 5073 |
| SHA-256 compression calls | 58614 | 48461 | 41406 | 70231 | 8519 | 439 | 471 | 15307 | 58685 | 48556 | 41537 | 70302 |

Before, emls did two kinds of work the others did not:

- `hpke` 0.15's `Encap` computes the ephemeral public key twice, so each
  seal cost two fixed-base multiplications (2009 for 999 seals). emls's
  backend now runs `Encap` for DHKEM(X25519) itself, computing it once
  (`emls-crypto-rustcrypto/src/dhkem_x25519.rs`).
- Every commit hashed the whole tree: once, subtree by subtree, for the
  new path's parent hashes and again for the provisional group context,
  and the committer a third time for the commit it frames; 6130 node
  hashes at n = 1000, each re-encoding a leaf. A tree now keeps the hashes
  of its parent nodes at level 2 and above, marking a node's ancestors
  stale when the node changes, so an operation hashes its path and a few
  nodes below the kept levels. RFC 9420 requires the hashes, not their
  recomputation: the received path's parent hashes, the new leaf's
  signature, the tree hash (through the confirmation tag) are all still
  checked. The cache is derived data, never persisted: a group loaded
  from its parts hashes its whole tree once, on its first commit.

emls still expands about one more HKDF label per seal than mls-rs
(`hpke`'s key schedule against mls-rs's own HPKE), and verifies the
signatures its signer returns (below).

#### Bytes allocated per operation

| op | n | emls core | emls driver | OpenMLS | mls-rs |
|---|---|---|---|---|---|
| encrypt | 2 | 4.0 kB | 4.2 kB | 14.5 kB | 8.7 kB |
| encrypt | 10 | 4.0 kB | 4.2 kB | 15.2 kB | 26.7 kB |
| encrypt | 100 | 4.0 kB | 4.2 kB | 26.1 kB | 197.0 kB |
| encrypt | 1000 | 4.0 kB | 4.2 kB | 93.6 kB | 1.95 MB |
| decrypt | 2 | 3.0 kB | 3.2 kB | 8.7 kB | 9.5 kB |
| decrypt | 10 | 3.0 kB | 3.2 kB | 13.5 kB | 27.5 kB |
| decrypt | 100 | 3.0 kB | 3.2 kB | 24.4 kB | 197.8 kB |
| decrypt | 1000 | 3.0 kB | 3.2 kB | 91.9 kB | 1.95 MB |
| commit | 2 | 38.3 kB | 40.4 kB | 127.5 kB | 43.2 kB |
| commit | 10 | 87.6 kB | 90.4 kB | 281.1 kB | 176.9 kB |
| commit | 100 | 477.0 kB | 480.0 kB | 1.83 MB | 1.39 MB |
| commit | 1000 | 3.91 MB | 3.92 MB | 15.82 MB | 13.46 MB |
| process_commit | 2 | 25.0 kB | 26.6 kB | 97.2 kB | 28.4 kB |
| process_commit | 10 | 62.8 kB | 65.0 kB | 221.4 kB | 81.4 kB |
| process_commit | 100 | 320.3 kB | 323.0 kB | 1.54 MB | 552.2 kB |
| process_commit | 1000 | 2.64 MB | 2.65 MB | 13.65 MB | 5.38 MB |
| add_member | 2 | 80.3 kB | 82.8 kB | 200.4 kB | 74.8 kB |
| add_member | 10 | 165.7 kB | 168.5 kB | 370.8 kB | 216.1 kB |
| add_member | 100 | 953.7 kB | 956.9 kB | 2.20 MB | 1.58 MB |
| add_member | 1000 | 7.79 MB | 7.79 MB | 19.37 MB | 15.19 MB |
| join_welcome | 2 | 30.7 kB | 33.1 kB | 71.5 kB | 29.9 kB |
| join_welcome | 10 | 83.4 kB | 89.1 kB | 164.0 kB | 93.1 kB |
| join_welcome | 100 | 600.7 kB | 630.7 kB | 1.20 MB | 754.1 kB |
| join_welcome | 1000 | 5.45 MB | 5.72 MB | 10.75 MB | 7.31 MB |

#### Peak live heap above the start of the operation

| op | n | emls core | emls driver | OpenMLS | mls-rs |
|---|---|---|---|---|---|
| encrypt | 2 | 1.3 kB | 1.5 kB | 8.1 kB | 6.3 kB |
| encrypt | 10 | 1.3 kB | 1.5 kB | 8.8 kB | 23.5 kB |
| encrypt | 100 | 1.3 kB | 1.5 kB | 15.6 kB | 184.9 kB |
| encrypt | 1000 | 1.3 kB | 1.5 kB | 58.5 kB | 1.80 MB |
| decrypt | 2 | 1.2 kB | 1.3 kB | 4.5 kB | 6.3 kB |
| decrypt | 10 | 1.2 kB | 1.3 kB | 7.2 kB | 23.5 kB |
| decrypt | 100 | 1.2 kB | 1.3 kB | 14.0 kB | 185.1 kB |
| decrypt | 1000 | 1.2 kB | 1.3 kB | 56.9 kB | 1.80 MB |
| commit | 2 | 10.2 kB | 10.3 kB | 31.1 kB | 10.8 kB |
| commit | 10 | 29.4 kB | 29.5 kB | 60.4 kB | 45.4 kB |
| commit | 100 | 207.1 kB | 207.2 kB | 355.4 kB | 337.2 kB |
| commit | 1000 | 1.89 MB | 1.89 MB | 3.02 MB | 3.06 MB |
| process_commit | 2 | 7.1 kB | 7.2 kB | 22.2 kB | 11.0 kB |
| process_commit | 10 | 22.8 kB | 22.9 kB | 41.6 kB | 38.7 kB |
| process_commit | 100 | 187.4 kB | 187.6 kB | 255.5 kB | 304.4 kB |
| process_commit | 1000 | 1.75 MB | 1.75 MB | 2.10 MB | 3.02 MB |
| add_member | 2 | 18.7 kB | 18.8 kB | 41.0 kB | 18.1 kB |
| add_member | 10 | 42.3 kB | 42.4 kB | 70.2 kB | 51.6 kB |
| add_member | 100 | 274.3 kB | 274.4 kB | 384.8 kB | 384.3 kB |
| add_member | 1000 | 2.42 MB | 2.42 MB | 3.19 MB | 3.80 MB |
| join_welcome | 2 | 9.2 kB | 9.4 kB | 17.0 kB | 14.1 kB |
| join_welcome | 10 | 23.8 kB | 23.9 kB | 47.8 kB | 40.7 kB |
| join_welcome | 100 | 188.8 kB | 189.0 kB | 390.3 kB | 309.7 kB |
| join_welcome | 1000 | 1.76 MB | 1.76 MB | 3.52 MB | 2.95 MB |

#### Bytes written to storage per operation

The store's own count of value bytes put (emls `MemoryStore`, the mls-rs side's counting store), and the value bytes new or changed between snapshots before and after the operation (every store; a lower bound on what was written).

| op | n | emls driver, counted | emls driver, changed | OpenMLS, changed | mls-rs, counted | mls-rs, changed |
|---|---|---|---|---|---|---|
| encrypt | 2 | 39 B | 39 B | 3.3 kB | 1.4 kB | 1.4 kB |
| encrypt | 10 | 39 B | 39 B | 4.0 kB | 4.8 kB | 4.8 kB |
| encrypt | 100 | 39 B | 39 B | 6.7 kB | 37.0 kB | 37.0 kB |
| encrypt | 1000 | 39 B | 39 B | 25.0 kB | 341.3 kB | 341.3 kB |
| decrypt | 2 | 39 B | 39 B | 1.7 kB | 1.4 kB | 1.4 kB |
| decrypt | 10 | 39 B | 39 B | 2.4 kB | 4.8 kB | 4.8 kB |
| decrypt | 100 | 39 B | 39 B | 5.1 kB | 37.0 kB | 37.0 kB |
| decrypt | 1000 | 39 B | 39 B | 23.4 kB | 341.3 kB | 341.3 kB |
| commit | 2 | 1.4 kB | 1.2 kB | 11.7 kB | 1.7 kB | 1.7 kB |
| commit | 10 | 1.8 kB | 1.6 kB | 29.2 kB | 5.4 kB | 5.4 kB |
| commit | 100 | 2.2 kB | 2.0 kB | 193.9 kB | 40.6 kB | 40.6 kB |
| commit | 1000 | 2.6 kB | 2.4 kB | 1.81 MB | 375.6 kB | 375.6 kB |
| process_commit | 2 | 1.2 kB | 1.2 kB | 11.1 kB | 1.7 kB | 1.7 kB |
| process_commit | 10 | 1.6 kB | 1.6 kB | 28.4 kB | 5.4 kB | 5.4 kB |
| process_commit | 100 | 2.0 kB | 2.0 kB | 193.6 kB | 40.6 kB | 40.6 kB |
| process_commit | 1000 | 2.4 kB | 2.4 kB | 1.81 MB | 375.6 kB | 375.6 kB |
| add_member | 2 | 1.6 kB | 1.5 kB | 17.3 kB | 2.2 kB | 2.2 kB |
| add_member | 10 | 1.9 kB | 1.8 kB | 33.8 kB | 5.7 kB | 5.7 kB |
| add_member | 100 | 2.4 kB | 2.2 kB | 197.4 kB | 40.9 kB | 40.9 kB |
| add_member | 1000 | 2.8 kB | 2.6 kB | 1.82 MB | 375.8 kB | 375.8 kB |
| join_welcome | 2 | 1.2 kB | 1.2 kB | 7.6 kB | 1.7 kB | 1.7 kB |
| join_welcome | 10 | 2.7 kB | 2.7 kB | 16.0 kB | 4.8 kB | 4.8 kB |
| join_welcome | 100 | 18.7 kB | 18.7 kB | 104.1 kB | 36.7 kB | 36.7 kB |
| join_welcome | 1000 | 177.3 kB | 177.3 kB | 969.0 kB | 340.9 kB | 340.9 kB |

#### One member's group at rest

Heap: B's group loaded from storage (emls driver, OpenMLS, mls-rs) or cloned (emls core). Persisted: keys plus values in B's store.

| n | emls heap | emls driver heap | OpenMLS heap | mls-rs heap | emls persisted | OpenMLS persisted | mls-rs persisted | emls entries | OpenMLS entries | mls-rs entries |
|---|---|---|---|---|---|---|---|---|---|---|
| 2 | 2.5 kB | 2.6 kB | 4.4 kB | 5.4 kB | 1.0 kB | 7.2 kB | 1.3 kB | 9 | 11 | 1 |
| 10 | 7.2 kB | 7.2 kB | 12.4 kB | 18.5 kB | 2.8 kB | 16.9 kB | 4.7 kB | 23 | 11 | 1 |
| 100 | 50.5 kB | 50.2 kB | 88.2 kB | 128.0 kB | 19.3 kB | 105.9 kB | 36.7 kB | 119 | 11 | 1 |
| 1000 | 469.0 kB | 470.3 kB | 727.1 kB | 1.15 MB | 182.6 kB | 971.8 kB | 340.9 kB | 1025 | 11 | 1 |

#### Reading the results

The instruction counts are the like-for-like CPU comparison: every side
on one thread, the same operations, and for the three RustCrypto sides
largely the same primitives (emls and mls-rs-crypto-rustcrypto share
`aes-gcm` 0.11 and `ed25519-dalek` 3).

- **Application messages.** emls retires 0.5 to 0.6 M instructions per
  message at every size, against 0.6 to 0.8 M for OpenMLS and 0.5 to
  12 M for mls-rs; it allocates 3 to 4 kB and writes 39 bytes. mls-rs
  pays for persisting: `write_to_storage` re-encodes and writes the whole
  group state after each message, 341 kB and 12 M instructions at
  n = 1000 (1.95 MB allocated). A client that persisted mls-rs less often
  would pay less, and would lose ratchet state on a crash.
- **Commit and add: even with mls-rs at 100 members and more.** At
  n = 1000 emls commits in 1078 M instructions, mls-rs in 1109 M and
  OpenMLS in 1228 M; it adds a member in 1137 M, against 1123 M and
  1272 M. At n = 100 emls is 2% under mls-rs to commit and 3% over to
  add. The UpdatePath dominates on every side: one HPKE seal, so one
  X25519 Diffie-Hellman and one ephemeral key pair, per node of the
  copath resolutions, about `n - 1` of them (see the work counts
  below). The time table predates these counts and is too noisy to
  confirm or contradict them.
- **Processing a commit: emls wins from 100 members.** 36 M
  instructions at n = 1000, against 44 M for mls-rs and 139 M for
  OpenMLS; 7.77 M against 8.54 M and 19 M at n = 100.
- **Small groups: mls-rs wins.** At n = 2 emls retires 13% more than
  mls-rs to commit, 6% more to process a commit and 28% more to add a
  member; at n = 10, 2%, 4% and 13%. The difference is fixed work, not
  per member. A commit's is emls verifying the signatures its caller's
  signer returns before using them (`step::verify_own`: the new leaf's
  and the commit's), so that a signer with the wrong key is caught by
  the committer rather than by every receiver; mls-rs signs with its own
  keys and verifies none. The two verifications, about 0.45 M each, are
  more than the whole difference. In processing, `hpke`'s `Decap`
  derived the receiver's public key from its private key, one fixed-base
  multiplication that mls-rs, handed the public key, skips; emls's
  backend now runs `Decap` for DHKEM(X25519) with the public key the
  receiver holds, which took 0.20 M off processing a commit at every
  size measured. An
  add verifies one more signature than mls-rs (the GroupInfo's, for the
  same reason); the rest of its 1.75 M difference at n = 2 is spread over
  KeyPackage validation, framing and the Welcome, with no single cause.
- **Join** is close on all three: emls 546 M at n = 1000, mls-rs 534 M,
  OpenMLS 614 M; at n = 2 mls-rs is 24% cheaper.
- **AWS-LC** roughly halves mls-rs's commit and add counts (617 M at
  n = 1000) and its timings, and makes a 2-member encrypt 2.7x cheaper. It
  does not help join or decrypt, where the cost is not in AES or SHA.
  Instruction counts flatter it somewhat (SIMD), but its timings agree.
- **Storage.** Per commit at n = 1000 the emls driver writes 2.6 kB,
  mls-rs 376 kB (a whole snapshot plus a prior-epoch record), OpenMLS
  1.81 MB. A 1000-member group persists in 183 kB (emls), 341 kB
  (mls-rs) or 972 kB (OpenMLS).
- **Allocation and peaks.** On the commit path at n = 1000 emls allocates
  3.9 MB per commit, mls-rs 13 MB and OpenMLS 16 MB; emls's peaks
  (1.7 to 2.4 MB) are lowest. At n = 2 mls-rs allocates less than emls
  to add (75 against 80 kB) and as little to join (30 against 31 kB);
  emls allocates less to commit (38 against 43 kB).
- **Heap at rest.** A loaded 1000-member group takes 470 kB in emls,
  727 kB in OpenMLS, 1.15 MB in mls-rs; at n = 2, 2.6 kB against 4.4 kB
  and 5.4 kB. A group in use (the emls core column, a copy of the live
  group) also holds the tree hashes it has cached, 17 kB at n = 1000:
  a group loaded from storage has none until its first commit.

#### Where emls is worse

- **Commit, add and process_commit CPU in small groups** against mls-rs
  (above); with AWS-LC, mls-rs commits in about half emls's
  instructions at every size.
- **Small groups:** allocation to add a member at n = 2, against
  mls-rs.
