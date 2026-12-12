#!/usr/bin/env bash
# Runs every fuzz target for a bounded time (default 60 seconds each),
# after the fuzz crate's own tests, which run the group target's model
# on its seeds and on random programs. Needs nightly and cargo-fuzz. The
# fuzz crate is its own workspace. A target's curated seeds in seeds/<target>
# are read alongside its corpus.
# Pass --clean to delete its build output and corpora afterwards; crash
# inputs under fuzz/artifacts/ are kept for turning into regression tests.
set -euo pipefail
cd "$(dirname "$0")/../fuzz"

seconds=60
clean=no
for arg in "$@"; do
  case "$arg" in
    --clean) clean=yes ;;
    *) seconds="$arg" ;;
  esac
done

cargo +nightly fmt --check
cargo +nightly clippy --quiet --all-targets -- -D warnings
cargo +nightly test --release --quiet
# Assigned first: a failing substitution in a for list would not stop
# the script, which would then pass having fuzzed nothing.
targets=$(cargo +nightly fuzz list)
if [[ -z "$targets" ]]; then
  echo "fuzz: no targets listed" >&2
  exit 1
fi
for target in $targets; do
  echo "fuzz: ${target} for ${seconds}s"
  corpora=("corpus/${target}")
  mkdir -p "corpus/${target}"
  [[ -d "seeds/${target}" ]] && corpora+=("seeds/${target}")
  # The group target spends its time in safe Rust and cryptography, where
  # AddressSanitizer finds nothing and costs most of the executions.
  sanitizer=address
  [[ "$target" == group ]] && sanitizer=none
  cargo +nightly fuzz run --sanitizer "$sanitizer" "$target" "${corpora[@]}" -- \
    -max_total_time="$seconds" -rss_limit_mb=2048
done
if [[ "$clean" == yes ]]; then
  cargo clean --quiet
  rm -rf corpus coverage
fi
