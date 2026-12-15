set -eu
root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$root"
export CARGO_NET_OFFLINE=true
export CARGO_TARGET_DIR="$root/target"
rm -f "$CARGO_TARGET_DIR/kotlin-provenance.properties"
revision="$(git rev-parse HEAD)"
if ! git diff --quiet HEAD --; then
  printf '%s\n' 'Kotlin SDK artifact provenance requires a clean tracked source tree.' >&2
  exit 1
fi
cargo +1.98.1 build --release --offline --locked -p stade-core-ffi --features bindgen
mkdir -p "$CARGO_TARGET_DIR/generated/kotlin"
"$CARGO_TARGET_DIR/release/stade-core-bindgen" generate --metadata-no-deps --no-format \
  --language kotlin --out-dir "$CARGO_TARGET_DIR/generated/kotlin" \
  "$CARGO_TARGET_DIR/release/libstade_core_ffi.dylib"
cp kotlin/PackagedCoreNative.kt "$CARGO_TARGET_DIR/generated/kotlin/dev/stade/core/PackagedCoreNative.kt"
if [ "$(git rev-parse HEAD)" != "$revision" ] || ! git diff --quiet HEAD --; then
  printf '%s\n' 'Kotlin SDK source changed during artifact generation.' >&2
  exit 1
fi
(
  cd "$CARGO_TARGET_DIR"
  library_sha="$(shasum -a 256 release/libstade_core_ffi.dylib)"
  bindings_sha="$(shasum -a 256 generated/kotlin/dev/stade/core/stade_core_ffi.kt)"
  loader_sha="$(shasum -a 256 generated/kotlin/dev/stade/core/PackagedCoreNative.kt)"
  lock_sha="$(shasum -a 256 ../Cargo.lock)"
  {
    printf 'revision=%s\n' "$revision"
    printf 'rust=%s\n' "$(rustc +1.98.1 --version)"
    printf 'uniffi=0.31.0\n'
    printf 'library_sha256=%s\n' "${library_sha%% *}"
    printf 'bindings_sha256=%s\n' "${bindings_sha%% *}"
    printf 'loader_sha256=%s\n' "${loader_sha%% *}"
    printf 'cargo_lock_sha256=%s\n' "${lock_sha%% *}"
  } > kotlin-provenance.properties.tmp
  mv -f kotlin-provenance.properties.tmp kotlin-provenance.properties
)
