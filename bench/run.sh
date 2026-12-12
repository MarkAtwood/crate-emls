#!/bin/sh
# Runs the memory, time and instruction-count benchmarks and writes
# results/summary.md.
#
# Environment:
#   BENCH_SIZES  comma-separated group sizes (default 2,10,100,1000)
#   BENCH_CPU    CPU to pin to with taskset (default 2; empty: no pinning)
#   CRITERION_ARGS  extra criterion arguments
#                (default: --warm-up-time 1 --measurement-time 3)
#   BENCH_INSTRUCTIONS  0 to skip the instruction counts (valgrind)
set -eu
cd "$(dirname "$0")"

cpu=${BENCH_CPU-2}
pin=""
if [ -n "$cpu" ] && command -v taskset >/dev/null 2>&1; then
    pin="taskset -c $cpu"
fi
criterion_args=${CRITERION_ARGS:-"--warm-up-time 1 --measurement-time 3"}

mkdir -p results
cargo build --release --bins --benches

# Memory first: it is deterministic and quick.
$pin ./target/release/memory results/memory.tsv > results/memory.md

# Earlier runs' estimates would otherwise fill in for a run that fails
# part way. No pipe into tee: its status would hide the benchmark's.
rm -rf target/criterion
# shellcheck disable=SC2086 # criterion_args is a list of arguments
if ! $pin cargo bench --bench time -- $criterion_args > results/time.log 2>&1; then
    tail -n 20 results/time.log >&2
    echo "the time benchmark failed; see results/time.log" >&2
    exit 1
fi

# Last, and in parallel: instruction counts do not depend on load.
instructions=""
if [ "${BENCH_INSTRUCTIONS:-1}" != 0 ] && command -v valgrind >/dev/null 2>&1; then
    ./instructions.sh
    instructions=results/instructions.tsv
fi

{
    echo "# emls vs OpenMLS and mls-rs: results"
    echo
    echo "- date: $(date -u +%Y-%m-%dT%H:%MZ)"
    echo "- emls: $(git -C .. rev-parse HEAD 2>/dev/null || echo unknown)$(git -C .. diff --quiet HEAD -- crates 2>/dev/null || echo ' (with uncommitted changes in crates/)')"
    echo "- OpenMLS: $(cargo tree -p emls-bench --depth 1 -e normal 2>/dev/null | grep -E 'openmls' | sed 's/^[^a-z]*//' | tr '\n' ',' | sed 's/,$//')"
    echo "- mls-rs: $(cargo tree -p emls-bench --depth 1 -e normal 2>/dev/null | grep -E 'mls-rs' | sed 's/^[^a-z]*//' | tr '\n' ',' | sed 's/,$//')"
    echo "- rustc: $(rustc --version)"
    echo "- CPU: $(lscpu | sed -n 's/^Model name: *//p'), $(nproc) logical CPUs; pinned to: ${cpu:-none}"
    echo "- load average at end: $(cut -d' ' -f1-3 /proc/loadavg)"
    echo
    # shellcheck disable=SC2086 # empty when the counts were skipped
    ./target/release/summary target/criterion results/memory.tsv $instructions
} > results/summary.md
echo "wrote $(pwd)/results/summary.md"
