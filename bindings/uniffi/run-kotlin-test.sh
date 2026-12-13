#!/bin/sh
# Builds the emls UniFFI library, generates its Kotlin bindings, and runs
# the tests in tests/kotlin on the JVM through JNA. No Android SDK or Gradle
# is needed: the Kotlin compiler and JNA are downloaded, checked against
# pinned SHA-256 sums, and kept in $EMLS_UNIFFI_TOOLS for the next run.
#
# Needs: cargo, a JDK 17 or later (java on PATH), curl, unzip, sha256sum.
#
# Environment:
#   EMLS_UNIFFI_TOOLS  where the Kotlin compiler and JNA are kept
#                      (default: uniffi-tools in the build directory, which
#                      cargo clean removes)
#
# cargo's build directory is wherever cargo puts it (CARGO_TARGET_DIR,
# CARGO_BUILD_TARGET_DIR or build.target-dir in a config file): the script
# asks cargo rather than guess.
set -eu
cd "$(dirname "$0")"
target=$(cargo metadata --format-version 1 --no-deps |
    sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')
[ -n "$target" ] || { echo "cargo metadata gave no target directory" >&2; exit 1; }

kotlin_version=2.5.0
kotlin_sha256=eed3e0c994d7588d27f74e80c5623a97118006d78ed2c5bb756af97903815a27
jna_version=5.19.1
jna_sha256=4fb141dd8ef6b0585ffceea4bc49602fbc6312fa977e2c488794ea3e6aafecae

tools=${EMLS_UNIFFI_TOOLS:-$target/uniffi-tools}
mkdir -p "$tools"

# Downloads $1 to $2 unless $2 exists, and checks its SHA-256 sum is $3.
fetch() {
    if [ ! -f "$2" ]; then
        curl --fail --silent --show-error --location --output "$2.part" "$1"
        mv "$2.part" "$2"
    fi
    echo "$3  $2" | sha256sum --check --quiet
}

kotlin_zip=$tools/kotlin-compiler-$kotlin_version.zip
fetch "https://github.com/JetBrains/kotlin/releases/download/v$kotlin_version/kotlin-compiler-$kotlin_version.zip" \
    "$kotlin_zip" "$kotlin_sha256"
kotlin_home=$tools/kotlinc-$kotlin_version
if [ ! -x "$kotlin_home/bin/kotlinc" ]; then
    # Unpack into a new, empty directory, then move the result into place.
    unpack=$tools/unpack-kotlin
    rm -rf "$unpack" && mkdir "$unpack"
    unzip -q "$kotlin_zip" -d "$unpack"
    rm -rf "$kotlin_home" && mv "$unpack/kotlinc" "$kotlin_home" && rmdir "$unpack"
fi
jna_jar=$tools/jna-$jna_version.jar
fetch "https://repo1.maven.org/maven2/net/java/dev/jna/jna/$jna_version/jna-$jna_version.jar" \
    "$jna_jar" "$jna_sha256"

# The library, as it ships: the release profile (LTO, opt-level s,
# stripped, panic=abort).
cargo build --release --lib
lib=$target/release/libemls_uniffi.so
echo "cdylib: $(wc -c < "$lib") bytes ($lib)"

# The Kotlin sources, generated from the metadata embedded in the library.
# Stripping removes it from the release library, so it is read from the
# unstripped debug build of the same code; the generated code checks, when
# it loads the release library, that the API checksums agree.
cargo build --lib
out=$target/kotlin
rm -rf "$out" && mkdir -p "$out"
cargo run --quiet --features cli --bin uniffi-bindgen -- \
    generate "$target/debug/libemls_uniffi.so" --language kotlin \
    --out-dir "$out/src" --no-format

"$kotlin_home/bin/kotlinc" -nowarn -classpath "$jna_jar" -include-runtime \
    -d "$out/emls-test.jar" \
    "$out/src/uniffi/emls_uniffi/emls_uniffi.kt" tests/kotlin/*.kt

java --enable-native-access=ALL-UNNAMED \
    -Djna.library.path="$target/release" \
    -classpath "$out/emls-test.jar:$jna_jar" EmlsTestKt
