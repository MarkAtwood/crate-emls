#!/usr/bin/env bash
# Quality gate for emls: formatting, lints, tests, the examples, the
# MSRV build, formatting and lints of the bench, fuzz, uniffi and webmls
# workspaces, the bindings' and the fuzz crate's tests (the Kotlin
# binding's on the JVM too), packaging,
# the no_std and WebAssembly builds, the core's tests in WebAssembly,
# and dependency policy. Run from anywhere; exits non-zero on the first failure.
set -euo pipefail
cd "$(dirname "$0")/.."

# Crates that must build without std (tenet 3).
NO_STD_CRATES=(emls-codec emls-crypto emls-crypto-rustcrypto emls emls-driver emls-semiprivate emls-extensions emls-ratchet-tree-options emls-targeted emls-didwebvh emls-x509 emls-tree-health emls-zero-trust)
NO_STD_TARGET=thumbv7em-none-eabi
# WebAssembly: the same crates build for the browser target, and the
# core's tests run under WASI in wasmtime. WASI rather than
# wasm-bindgen-test in Node or a browser: libtest runs the tests as they
# are, with no test attributes to change and no JavaScript toolchain.
WASM_TARGET=wasm32-unknown-unknown
WASM_TEST_TARGET=wasm32-wasip1

./scripts/fetch-test-vectors.sh
# Every workspace's committed lock matches its manifests. Without
# --locked, cargo rewrites a stale lock in the working tree and the gate
# passes; the interop workspaces are checked here though not built.
git ls-files '*Cargo.lock' | while read -r lock; do
  cargo metadata --locked --format-version 1 --manifest-path "$(dirname "$lock")/Cargo.toml" >/dev/null \
    || { echo "check.sh: $lock is stale" >&2; exit 1; }
done
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features --quiet
# The examples the docs say run end to end; `cargo test` only builds them.
for e in quickstart openmls_migration; do
  cargo run --quiet -p emls --example "$e" >/dev/null
done
# The declared MSRV (workspace rust-version), as an exact toolchain.
MSRV=$(sed -n 's/^rust-version = "\(.*\)"$/\1/p' Cargo.toml)
[[ $MSRV == *.*.* ]] || MSRV=$MSRV.0
rustup toolchain list | grep -q "^$MSRV-" || rustup toolchain install "$MSRV" --profile minimal
cargo "+$MSRV" check --quiet --workspace --all-features
# The workspaces beside this one build the crates by path, so an API
# change breaks them without a root build noticing. The interop
# workspaces, which build other MLS implementations, are left to their
# own runs.
for w in bench fuzz bindings/uniffi bindings/webmls; do
  cargo fmt --check --manifest-path "$w/Cargo.toml"
  cargo clippy --quiet --manifest-path "$w/Cargo.toml" --all-targets -- -D warnings
done
# The binding's behaviour, which a change in emls can alter while it
# still compiles; and the binding without its default `pq`.
cargo test --quiet --manifest-path bindings/uniffi/Cargo.toml
# The Kotlin binding as Kotlin code calls it: the generated bindings and
# tests/kotlin on the JVM. The script fetches its own pinned Kotlin
# compiler and JNA; it needs a JDK. Without java, the run fails unless
# EMLS_SKIP_KOTLIN=1 says to go without it.
if command -v java >/dev/null; then
  ./bindings/uniffi/run-kotlin-test.sh >/dev/null
elif [ "${EMLS_SKIP_KOTLIN:-}" = 1 ]; then
  echo "check.sh: java not installed; skipping the Kotlin tests (EMLS_SKIP_KOTLIN=1)" >&2
else
  echo "check.sh: java (a JDK 17 or later) not installed, or set EMLS_SKIP_KOTLIN=1" >&2
  exit 1
fi
# The WebMLS polyfill natively; its lints for the browser target it ships
# for come below, once that target is installed. ponytail: its tests
# under wasm and its JavaScript tests need wasm-bindgen's runner and CLI
# at the pinned version, and Node; they are `cargo test --target
# wasm32-unknown-unknown` and `npm test` in bindings/webmls (README.md).
# Upgrade: install the pinned tools here as wasmtime is installed below.
cargo test --quiet --manifest-path bindings/webmls/Cargo.toml
# The fuzz crate's tests: the group target's model on its seeds and on
# random programs, and the other targets' seeds, which a change in emls
# can make fail or go stale. Release, as the model is slow in debug.
cargo test --release --quiet --manifest-path fuzz/Cargo.toml
cargo clippy --quiet --manifest-path bindings/uniffi/Cargo.toml --all-targets --no-default-features -- -D warnings
# Publish blockers (a path dependency without a version, an unpackaged
# file) show up here rather than at release.
cargo package --quiet --workspace --no-verify --allow-dirty 2>&1 \
  | { grep -v '^warning: ignoring .* is not included in the published package$' || true; }
# The backend's optional suites: both features off, and each on alone.
# The workspace runs above build it with both on.
for f in "" pq curve448; do
  cargo clippy -p emls-crypto-rustcrypto --all-targets --no-default-features --features "$f" -- -D warnings
  cargo test -p emls-crypto-rustcrypto --no-default-features --features "$f" --quiet
done
# emls-x509 as users get it by default, without x509-cert-03.
# ponytail: each crate's features are listed by hand; `cargo hack
# --each-feature` would cover a new feature unasked, at the cost of
# another workspace build.
cargo clippy -p emls-x509 --all-targets -- -D warnings
cargo test -p emls-x509 --quiet
# The backend's secret-holding dependencies wipe their keys on drop only
# with their zeroize feature: the ML-DSA signing key it expands for each
# signature, and the AES round keys and GHASH key of each AEAD use.
for c in ml-dsa aes ghash; do
  cargo tree --quiet -p emls-crypto-rustcrypto --features pq -e features -i "$c" \
    | grep -q "$c feature \"zeroize\"" \
    || { echo "check.sh: $c is built without its zeroize feature" >&2; exit 1; }
done
# The targets below, before their first use.
for t in "$NO_STD_TARGET" "$WASM_TARGET" "$WASM_TEST_TARGET"; do
  rustup target list --installed | grep -qx "$t" || rustup target add "$t"
done
for c in "${NO_STD_CRATES[@]}"; do
  cargo build --quiet -p "$c" --target "$NO_STD_TARGET"
done
cargo build --quiet -p emls-crypto-rustcrypto --no-default-features --target "$NO_STD_TARGET"

# Pinned, so a fresh host runs the core's wasm tests under the runtime
# this gate was last checked with; an installed wasmtime is used as it is.
command -v wasmtime >/dev/null || cargo install --locked wasmtime-cli --version 51.0.1
# The WebMLS polyfill's lints, for the browser target it ships for, with
# its tests, some of which exist only there.
cargo clippy --quiet --manifest-path bindings/webmls/Cargo.toml --target "$WASM_TARGET" --all-targets -- -D warnings
for c in "${NO_STD_CRATES[@]}"; do
  cargo build --quiet -p "$c" --target "$WASM_TARGET"
  # Randomness is the caller's (emls_crypto::RandomSource): nothing may
  # reach for an OS generator, which on wasm32-unknown-unknown would mean
  # getrandom's JavaScript backend.
  # The forward tree, searched: `cargo tree -i getrandom` fails, with
  # nothing on stdout, when two getrandom versions are locked.
  tree=$(cargo tree -q -p "$c" --target "$WASM_TARGET" -e normal --prefix none)
  found=$(grep -o '^getrandom v[^ ]*' <<<"$tree" | sed 's/ v/@/' | sort -u || true)
  if [ -n "$found" ]; then
    echo "check.sh: $c depends on getrandom for $WASM_TARGET:" >&2
    for g in $found; do
      cargo tree -p "$c" --target "$WASM_TARGET" -e normal -i "$g" >&2
    done
    exit 1
  fi
done
# The core's tests, optimised: unoptimised RustCrypto under wasmtime is
# several times slower. treekem_json runs only natively: its vectors for
# every suite take over two minutes in wasm, more than the rest together.
# The tests open their vectors by the physical path cargo compiled in, so
# the preopened directory is the physical one, not a symlinked $PWD.
ROOT=$(pwd -P)
CARGO_TARGET_WASM32_WASIP1_RUNNER="wasmtime run --dir $ROOT::$ROOT" \
  cargo test --quiet --release -p emls --all-features --target "$WASM_TEST_TARGET" \
  -- --skip treekem_json
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --quiet
RUSTDOCFLAGS="-D warnings" cargo doc -p emls-x509 --no-deps --quiet
# The dependency policy is part of the gate: without cargo-deny, the run
# fails unless EMLS_SKIP_DENY=1 says to go without it.
if command -v cargo-deny >/dev/null; then
  cargo deny --log-level error check
  cargo deny --manifest-path bindings/uniffi/Cargo.toml --config deny.toml --log-level error check
  cargo deny --manifest-path bindings/webmls/Cargo.toml --config deny.toml --log-level error check
  # interop/mimid, under its own policy: the harness's graph is mostly
  # the downstream project's and OpenMLS's, so emls's bans and sources
  # do not govern it, but its advisories are ours to watch. A vulnerable
  # crate reached that lock once and only GitHub saw it.
  #
  # Guarded because the published tree leaves interop/mimid out, so a
  # clone of the public repo has no manifest here. Without the guard
  # cargo-deny ends the run with "--manifest-path must point to a
  # Cargo.toml file", which is what every public clone did through
  # 0.3.0.
  if [ -f interop/mimid/Cargo.toml ]; then
    cargo deny --manifest-path interop/mimid/Cargo.toml --config interop/mimid/deny.toml --log-level error check
  fi
elif [ "${EMLS_SKIP_DENY:-}" = 1 ]; then
  echo "check.sh: cargo-deny not installed; skipping dependency policy (EMLS_SKIP_DENY=1)" >&2
else
  echo "check.sh: cargo-deny not installed (cargo install --locked cargo-deny), or set EMLS_SKIP_DENY=1" >&2
  exit 1
fi
