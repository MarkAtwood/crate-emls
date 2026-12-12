#!/usr/bin/env bash
# Builds emls's interop client, the MLS WG test runner and the interop
# clients of mls-rs and OpenMLS (cloned at pinned commits into peers/,
# which is git-ignored), then runs every runner config for each pairing:
#
#   emls             emls against itself
#   emls+mls-rs      emls and mls-rs, every assignment of the two to the
#                    script's actors (deep_random: one random assignment)
#   emls+openmls     the same with OpenMLS
#
# Each script of each config runs on its own, against freshly started
# clients. The runner's output goes to results/<pairing>/<config>/<script>.json
# (its log beside it, and the clients' stderr in .emls and .peer files), and
# a summary of the runs in which emls and the peer both take part, in the
# suites emls offers, to stdout and results/summary.txt.
#
# Usage: run.sh [--clean] [pairing...]
#   --clean   delete the build output of this crate and the peers afterwards
# Environment: GO, PROTOC (as for build-runner.sh); MLSRS_PORT, OPENMLS_PORT
# (default 50311, 50312) for the peers' listeners.
#
# The script never waits on a clock: emls's client reports its address once
# its listener is bound, and the runner's gRPC dial blocks until each peer
# accepts. Needs git, cargo, go, protoc, and OpenSSL headers for mls-rs.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
cd "$here"

MLSRS_REPO=https://github.com/awslabs/mls-rs.git
MLSRS_PIN=67fc7e2efbb96188bca9fd67c8a45699c7d71de7   # tag 0.58.0
OPENMLS_REPO=https://github.com/openmls/openmls.git
OPENMLS_PIN=8a8f83b4b61fc45f28facec25e914992b3465de6 # tag v0.9.2
MLSRS_PORT=${MLSRS_PORT:-50311}
OPENMLS_PORT=${OPENMLS_PORT:-50312}
CONFIGS=(welcome_join application commit external_join external_proposals reinit branch deep_random)

clean=0
pairings=()
for arg in "$@"; do
  case "$arg" in
    --clean) clean=1 ;;
    emls|emls+mls-rs|emls+openmls) pairings+=("$arg") ;;
    *) echo "run.sh: unknown argument $arg" >&2; exit 2 ;;
  esac
done
[[ ${#pairings[@]} -gt 0 ]] || pairings=(emls emls+mls-rs emls+openmls)

# Clones $1 at commit $3 into peers/$2, unless it is already there.
checkout() {
  local repo=$1 dir=peers/$2 pin=$3
  if [[ -d "$dir/.git" ]] && [[ "$(git -C "$dir" rev-parse HEAD)" == "$pin" ]]; then
    return
  fi
  rm -rf "$dir"
  git init --quiet "$dir"
  git -C "$dir" fetch --quiet --depth 1 "$repo" "$pin"
  git -C "$dir" checkout --quiet FETCH_HEAD
}

wants() { local p; for p in "${pairings[@]}"; do [[ "$p" == "$1" ]] && return 0; done; return 1; }

echo "== building" >&2
cargo build --release --quiet
emls_bin="$here/target/release/emls-interop-client"
runner="$(./build-runner.sh | tail -n 1)"
if wants emls+mls-rs; then
  checkout "$MLSRS_REPO" mls-rs "$MLSRS_PIN"
  (cd peers/mls-rs && cargo build --release --quiet -p harness_client)
fi
if wants emls+openmls; then
  checkout "$OPENMLS_REPO" openmls "$OPENMLS_PIN"
  (cd peers/openmls && cargo build --release --quiet -p interop_client)
fi

tool="$here/target/release/interop-tool"
configs_dir="$here/../../testdata/mls-implementations/interop/configs"
pids=()
cleanup() { [[ ${#pids[@]} -eq 0 ]] || kill "${pids[@]}" 2>/dev/null || true; pids=(); }
trap cleanup EXIT

# Starts fresh clients for $1 and sets `clients` to the runner's -client
# arguments. Every script gets fresh processes, so that a client that
# panics and stays broken (as OpenMLS's does, its state behind a poisoned
# lock) cannot spoil the scripts after it.
start_clients() {
  local pairing=$1 log=$2 line
  coproc EMLS { exec "$emls_bin" --port 0 2>>"$log.emls"; }
  pids+=("$EMLS_PID")
  read -r line <&"${EMLS[0]}"
  clients=(-client "${line#listening on }")
  case "$pairing" in
    emls+mls-rs)
      peers/mls-rs/target/release/harness_client --host 127.0.0.1 --port "$MLSRS_PORT" \
        >/dev/null 2>>"$log.peer" &
      pids+=($!)
      clients+=(-client "127.0.0.1:$MLSRS_PORT") ;;
    emls+openmls)
      peers/openmls/target/release/interop_client --host 127.0.0.1 --port "$OPENMLS_PORT" \
        >/dev/null 2>>"$log.peer" &
      pids+=($!)
      clients+=(-client "127.0.0.1:$OPENMLS_PORT") ;;
  esac
}

rm -rf results
for pairing in "${pairings[@]}"; do
  for config in "${CONFIGS[@]}"; do
    out="results/$pairing/$config"
    mkdir -p "$out"
    "$tool" split "$configs_dir/$config.json" "$out/configs" >"$out/scripts"
    extra=()
    # Every assignment of two clients to deep_random's hundreds of actors
    # is out of reach; take one random assignment per suite and format.
    [[ "$config" == deep_random && "$pairing" != emls ]] && extra=(-random)
    while read -r script; do
      echo "== $pairing $config/$script" >&2
      start_clients "$pairing" "$out/$script"
      "$runner" "${clients[@]}" -config "$out/configs/$script.json" "${extra[@]}" \
        >"$out/$script.json" 2>"$out/$script.log" || true
      cleanup
      wait 2>/dev/null || true
    done <"$out/scripts"
    rm -rf "$out/configs" "$out/scripts"
  done
done

"$tool" summary results "${pairings[@]}" | tee results/summary.txt

if [[ $clean -eq 1 ]]; then
  cargo clean --quiet
  for d in peers/*/; do (cd "$d" && cargo clean --quiet); done
fi
