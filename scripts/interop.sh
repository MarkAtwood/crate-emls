#!/usr/bin/env bash
# Interoperability tests against other MLS implementations. Each lives in
# its own cargo workspace under interop/ so the main build never compiles
# them. Pass --clean to delete their build output afterwards.
set -euo pipefail
cd "$(dirname "$0")/.."

./scripts/fetch-test-vectors.sh
# Every directory runs, so one failing oracle does not hide the rest;
# the failures are listed, and fail the script, at the end.
failed=()
for dir in interop/*/; do
  echo "interop: ${dir}"
  (cd "$dir" && cargo fmt --check && cargo clippy --all-targets --quiet -- -D warnings && cargo test --quiet) ||
    failed+=("$dir")
done
if [[ "${1:-}" == "--clean" ]]; then
  for dir in interop/*/; do (cd "$dir" && cargo clean --quiet); done
fi
if ((${#failed[@]})); then
  echo "interop: failed: ${failed[*]}" >&2
  exit 1
fi
