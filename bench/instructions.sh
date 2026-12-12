#!/bin/sh
# Counts the instructions each side's operations retire, under callgrind,
# and writes results/instructions.tsv: side, group size, operation and
# instructions per operation, tab-separated.
#
# Instruction counts do not depend on machine load, so the runs go in
# parallel.
#
# Environment:
#   BENCH_SIZES  comma-separated group sizes (default 2,10,100,1000)
#   BENCH_SIDES  space-separated sides
#                (default: emls-core emls-driver openmls mls-rs mls-rs-awslc)
#   BENCH_JOBS   parallel callgrind runs (default: nproc)
set -eu
cd "$(dirname "$0")"

sizes=$(echo "${BENCH_SIZES:-2,10,100,1000}" | tr ',' ' ')
sides=${BENCH_SIDES:-"emls-core emls-driver openmls mls-rs mls-rs-awslc"}
ops="encrypt decrypt commit process_commit add_member join_welcome"
jobs=${BENCH_JOBS:-$(nproc)}

mkdir -p results
cargo build --release --bin instructions
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# shellcheck disable=SC2016 # the inner script expands its own arguments
for n in $sizes; do
    # Fewer measured rounds where each one is slow; the counts barely vary
    # between rounds.
    if [ "$n" -ge 1000 ]; then rounds=1; elif [ "$n" -ge 100 ]; then rounds=3; else rounds=10; fi
    for side in $sides; do
        for op in $ops; do
            echo "$side $op $n $rounds"
        done
    done
done | xargs -P "$jobs" -L 1 sh -c '
    set -eu
    out="$0/$1.$2.$3.out"
    # A failed run, or a toggle pattern that no longer matches, must not
    # become a count of 0: exit 255 stops xargs, and the script fails.
    if ! valgrind --tool=callgrind --collect-atstart=no \
        --toggle-collect="*instructions*measured*" \
        --callgrind-out-file="$out" \
        ./target/release/instructions "$1" "$2" "$3" "$4" 2>"$out.log"; then
        echo "instructions: $1 $2 n=$3 failed; see $out.log" >&2
        cat "$out.log" >&2
        exit 255
    fi
    ir=$(sed -n "s/^summary: *//p" "$out")
    if [ -z "$ir" ] || [ "$ir" -eq 0 ]; then
        echo "instructions: $1 $2 n=$3 measured nothing" >&2
        exit 255
    fi
    printf "%s\t%s\t%s\t%s\n" "$1" "$3" "$2" $((ir / $4)) > "$out.tsv"
    echo "instructions: $1 $2 n=$3: $((ir / $4))" >&2
' "$work"

cat "$work"/*.tsv | sort -k1,1 -k2,2n -k3,3 > results/instructions.tsv
echo "wrote $(pwd)/results/instructions.tsv"
