#!/usr/bin/env bash
# Builds the MLS WG interop test runner (mls-implementations/interop/test-runner)
# from the pinned clone that scripts/fetch-test-vectors.sh fetches, without
# writing into that clone: the Go module is copied into the output directory,
# its gRPC stubs are generated there, and every Go cache lives below it too.
#
# Usage: build-runner.sh [OUTDIR]   (default: interop/grpc/target/go)
# Prints the path of the built runner on its last line of stdout.
# Needs go and protoc on PATH (or GO and PROTOC set), and network access the
# first time, to fetch the runner's modules and the protoc plugins.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
src="$repo/testdata/mls-implementations"
out="$(mkdir -p "${1:-$here/target/go}" && cd "${1:-$here/target/go}" && pwd)"
go="${GO:-go}"
protoc="${PROTOC:-protoc}"

if [[ ! -f "$src/interop/test-runner/main.go" ]]; then
  echo "build-runner: $src is missing; run scripts/fetch-test-vectors.sh first" >&2
  exit 1
fi
command -v "$go" >/dev/null || { echo "build-runner: Go not found (set GO or put go on PATH)" >&2; exit 1; }
command -v "$protoc" >/dev/null || { echo "build-runner: protoc not found (set PROTOC or put protoc on PATH)" >&2; exit 1; }

# Keep every Go cache under $out, so that `cargo clean` removes them.
export GOPATH="$out/gopath" GOMODCACHE="$out/gopath/pkg/mod" GOCACHE="$out/cache"
export GOBIN="$out/bin" GOFLAGS=-modcacherw GOTOOLCHAIN=local
mkdir -p "$GOBIN"

# Plugin versions matching the runner's go.mod (protobuf v1.33.0, grpc v1.56.3).
"$go" install google.golang.org/protobuf/cmd/protoc-gen-go@v1.33.0 >&2
"$go" install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.3.0 >&2

mod="$out/src"
mkdir -p "$mod/interop/proto" "$mod/interop/test-runner"
cp "$src/go.mod" "$mod/go.mod"
cp "$src/interop/test-runner/main.go" "$mod/interop/test-runner/main.go"
cp "$src/interop/proto/mls_client.proto" "$mod/interop/proto/mls_client.proto"
PATH="$GOBIN:$PATH" "$protoc" -I "$mod/interop/proto" \
  --go_out="$mod/interop/proto" --go_opt=paths=source_relative \
  --go-grpc_out="$mod/interop/proto" --go-grpc_opt=paths=source_relative \
  "$mod/interop/proto/mls_client.proto"
(cd "$mod" && "$go" mod tidy >&2 && "$go" build -o "$GOBIN/test-runner" ./interop/test-runner >&2)
echo "$GOBIN/test-runner"
