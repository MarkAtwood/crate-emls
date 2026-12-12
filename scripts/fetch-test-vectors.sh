#!/usr/bin/env bash
# Fetch test vectors at pinned commits into testdata/:
#
# - the MLS WG test vectors, from mlswg/mls-implementations;
# - NIST's ACVP vectors for ML-KEM (FIPS 203) and ML-DSA (FIPS 204), from
#   usnistgov/ACVP-Server;
# - and, for the interop oracles, Bouncy Castle's MLS jars, Cisco's MLSpp
#   source, the nlohmann/json header MLSpp builds with, tmc/mls's Go
#   source, and mls-kmp's Kotlin source and JVM jars.
#
# The MLS vectors are not vendored: the mls-implementations repository
# carries no license file, so we fetch them instead of redistributing them.
# The ACVP files are a few megabytes each, too large to vendor.
#
# Usage: scripts/fetch-test-vectors.sh [SOURCE]
#   SOURCE is the MLS vectors' repository and defaults to GitHub; a local
#   clone also works.
set -euo pipefail
cd "$(dirname "$0")/.."

PIN=2034fe72e0c805a683ba76165660c834f2a8142a
SRC=${1:-https://github.com/mlswg/mls-implementations.git}
DEST=testdata/mls-implementations

if ! { [ -d "$DEST/.git" ] && [ "$(git -C "$DEST" rev-parse HEAD)" = "$PIN" ]; }; then
  rm -rf "$DEST"
  git clone --quiet --no-checkout "$SRC" "$DEST"
  git -C "$DEST" checkout --quiet "$PIN"
fi

ACVP_PIN=c719d09ba78c58c8a2083f0967c23fafb2e088bc
ACVP_DEST=testdata/acvp
ACVP_SETS="ML-DSA-keyGen-FIPS204 ML-DSA-sigGen-FIPS204 ML-DSA-sigVer-FIPS204
  ML-KEM-keyGen-FIPS203 ML-KEM-encapDecap-FIPS203"

if [ "$(cat "$ACVP_DEST/PIN" 2>/dev/null)" != "$ACVP_PIN" ]; then
  rm -rf "$ACVP_DEST"
  for set in $ACVP_SETS; do
    mkdir -p "$ACVP_DEST/$set"
    for file in prompt expectedResults; do
      curl --silent --show-error --fail --location \
        --output "$ACVP_DEST/$set/$file.json" \
        "https://raw.githubusercontent.com/usnistgov/ACVP-Server/$ACVP_PIN/gen-val/json-files/$set/$file.json"
    done
  done
  echo "$ACVP_PIN" > "$ACVP_DEST/PIN"
fi

# Bouncy Castle's MLS client (bcmls) and its dependencies, for the
# interop/bcmls oracle; checked against pinned SHA-256 digests.
BC_VERSION=1.87
BC_DEST=testdata/bcmls
BC_JARS="bcmls:6824e7084f27495208dcd7ff58105d127b0df29ee16374290ea382927d5290f9
  bcprov:12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa
  bcutil:af46dd381553fdc466cd0c18f8bf2144c7dbcb7337eee3e16cab15e96613ddf0
  bcpkix:a44be2660d72ed88673372b8cc2d53a25a5aaf27122fb803ed93f07147536aa1"

if [ "$(cat "$BC_DEST/PIN" 2>/dev/null)" != "$BC_VERSION" ]; then
  rm -rf "$BC_DEST"
  mkdir -p "$BC_DEST"
  for entry in $BC_JARS; do
    name=${entry%%:*}
    digest=${entry#*:}
    jar="$name-jdk18on-$BC_VERSION.jar"
    curl --silent --show-error --fail --location --output "$BC_DEST/$jar" \
      "https://repo1.maven.org/maven2/org/bouncycastle/$name-jdk18on/$BC_VERSION/$jar"
    echo "$digest  $BC_DEST/$jar" | sha256sum --check --quiet
  done
  echo "$BC_VERSION" > "$BC_DEST/PIN"
fi

# Cisco's MLSpp (C++, BSD-2-Clause), for the interop/mlspp oracle, at a
# pinned commit of its main branch (its only tag, v0.1.0, predates RFC 9420).
MLSPP_PIN=fc724c3100ce3b5d8565dbd6d93648a440991a8c
MLSPP_DEST=testdata/mlspp

if ! { [ -d "$MLSPP_DEST/.git" ] && [ "$(git -C "$MLSPP_DEST" rev-parse HEAD)" = "$MLSPP_PIN" ]; }; then
  rm -rf "$MLSPP_DEST"
  git clone --quiet --no-checkout https://github.com/cisco/mlspp.git "$MLSPP_DEST"
  git -C "$MLSPP_DEST" checkout --quiet "$MLSPP_PIN"
fi

# nlohmann/json 3.12.0's single header, which MLSpp's build requires;
# fetched at the tag's commit and checked against a pinned SHA-256 digest.
JSON_PIN=55f93686c01528224f448c19128836e7df245f72
JSON_SHA256=aaf127c04cb31c406e5b04a63f1ae89369fccde6d8fa7cdda1ed4f32dfc5de63
JSON_DEST=testdata/nlohmann_json

if [ "$(cat "$JSON_DEST/PIN" 2>/dev/null)" != "$JSON_PIN" ]; then
  rm -rf "$JSON_DEST"
  mkdir -p "$JSON_DEST/nlohmann"
  curl --silent --show-error --fail --location \
    --output "$JSON_DEST/nlohmann/json.hpp" \
    "https://raw.githubusercontent.com/nlohmann/json/$JSON_PIN/single_include/nlohmann/json.hpp"
  echo "$JSON_SHA256  $JSON_DEST/nlohmann/json.hpp" | sha256sum --check --quiet
  echo "$JSON_PIN" > "$JSON_DEST/PIN"
fi

# tmc/mls (Go, MIT), for the interop/tmcmls oracle, at a pinned commit of
# its main branch (it has no tags). Its Go module dependencies are not
# fetched here: the test's build downloads them into its own module cache
# and checks them against this checkout's go.sum.
TMCMLS_PIN=4740c6381be61962e6b237d89f48ce2c1b47a70b
TMCMLS_DEST=testdata/tmc-mls

if ! { [ -d "$TMCMLS_DEST/.git" ] && [ "$(git -C "$TMCMLS_DEST" rev-parse HEAD)" = "$TMCMLS_PIN" ]; }; then
  rm -rf "$TMCMLS_DEST"
  git clone --quiet --no-checkout https://github.com/tmc/mls.git "$TMCMLS_DEST"
  git -C "$TMCMLS_DEST" checkout --quiet "$TMCMLS_PIN"
fi

# vitorpamplona/mls-kmp (Kotlin Multiplatform, MIT), for the interop/mlskmp
# oracle: its source at release tag v1.6.0, to read and adjudicate against,
# and the JVM jars Maven Central publishes for that release with their
# runtime dependencies (crypto-kmp and the Kotlin standard library), checked
# against pinned SHA-256 digests. The test drives the jars; mls-jvm's
# sources jar matched this checkout's mls/src/commonMain when it was pinned.
MLSKMP_PIN=c6efcae4eda48811f68e24290b63c3ba2a024afd
MLSKMP_DEST=testdata/mls-kmp

if ! { [ -d "$MLSKMP_DEST/.git" ] && [ "$(git -C "$MLSKMP_DEST" rev-parse HEAD)" = "$MLSKMP_PIN" ]; }; then
  rm -rf "$MLSKMP_DEST"
  git clone --quiet --no-checkout https://github.com/vitorpamplona/mls-kmp.git "$MLSKMP_DEST"
  git -C "$MLSKMP_DEST" checkout --quiet "$MLSKMP_PIN"
fi

MLSKMP_JAR_DEST=testdata/mls-kmp-jars
MLSKMP_JARS="com/vitorpamplona/mls/mls-jvm/1.6.0:c8f9c5db470b338ff29f16b09dc0e31f596fb43b30c7f6a18d2712be5e60e2d7
  com/vitorpamplona/crypto/crypto-jvm/2.1.2:c455877c16a82f9494ed38d48836390a14ec161d15cab4969fdfbd092e21822b
  org/jetbrains/kotlin/kotlin-stdlib/2.4.21:bd8250210584cb659847dce9cda660f8e9906e5def7fbebcea93dc6dcb6a88a3"

if [ "$(cat "$MLSKMP_JAR_DEST/PIN" 2>/dev/null)" != "$(echo $MLSKMP_JARS)" ]; then
  rm -rf "$MLSKMP_JAR_DEST"
  mkdir -p "$MLSKMP_JAR_DEST"
  for entry in $MLSKMP_JARS; do
    coordinates=${entry%%:*}
    digest=${entry#*:}
    version=${coordinates##*/}
    artifact=${coordinates%/*}
    artifact=${artifact##*/}
    jar="$artifact-$version.jar"
    curl --silent --show-error --fail --location --output "$MLSKMP_JAR_DEST/$jar" \
      "https://repo1.maven.org/maven2/$coordinates/$jar"
    echo "$digest  $MLSKMP_JAR_DEST/$jar" | sha256sum --check --quiet
  done
  echo $MLSKMP_JARS > "$MLSKMP_JAR_DEST/PIN"
fi
