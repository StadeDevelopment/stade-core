set -eu
root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$root"
export CARGO_NET_OFFLINE=true
export CARGO_TARGET_DIR="$root/target"
export MACOSX_DEPLOYMENT_TARGET=13.0
export IPHONEOS_DEPLOYMENT_TARGET=16.0
out="$root/target/apple/StadeCore"
scratch="$(mktemp -d "$root/target/apple-build.XXXXXX")"
trap 'rm -rf "$scratch"' EXIT
revision="$(git rev-parse HEAD)"
if [ -n "$(git status --porcelain --untracked-files=normal)" ]; then revision="$revision-dirty"; fi
mkdir -p "$scratch/Headers" "$scratch/StadeCore/Sources/StadeCore" "$root/target/apple"
cargo +1.98.1 build --release --offline --locked -p stade-core-ffi --features bindgen
cargo +1.98.1 build --release --offline --locked -p stade-core-ffi --lib --target aarch64-apple-ios
cargo +1.98.1 build --release --offline --locked -p stade-core-ffi --lib --target aarch64-apple-ios-sim
"$CARGO_TARGET_DIR/release/stade-core-bindgen" generate --metadata-no-deps --no-format \
  --language swift --out-dir "$scratch" "$CARGO_TARGET_DIR/release/libstade_core_ffi.dylib"
cp "$scratch/StadeCoreFFI.h" "$scratch/Headers/"
cp "$scratch/StadeCoreFFI.modulemap" "$scratch/Headers/module.modulemap"
cp "$scratch/StadeCore.swift" "$scratch/StadeCore/Sources/StadeCore/"
cp "$root/swift/Package.swift" "$root/LICENSE" "$scratch/StadeCore/"
cp -R "$root/swift/Tests" "$scratch/StadeCore/"
cargo +1.98.1 tree --offline --locked -p stade-core-ffi --edges normal > "$scratch/StadeCore/CARGO_DEPENDENCIES.txt"
xcodebuild -create-xcframework \
  -library "$CARGO_TARGET_DIR/release/libstade_core_ffi.a" -headers "$scratch/Headers" \
  -library "$CARGO_TARGET_DIR/aarch64-apple-ios/release/libstade_core_ffi.a" -headers "$scratch/Headers" \
  -library "$CARGO_TARGET_DIR/aarch64-apple-ios-sim/release/libstade_core_ffi.a" -headers "$scratch/Headers" \
  -output "$scratch/StadeCore/StadeCoreFFI.xcframework"
(
  cd "$scratch/StadeCore"
  printf '%s\n' "$revision" > SOURCE_REVISION
  find StadeCoreFFI.xcframework Sources -type f -print | LC_ALL=C sort |
    while IFS= read -r entry; do shasum -a 256 "$entry" || exit; done > SHA256SUMS
  shasum -a 256 SOURCE_REVISION Package.swift CARGO_DEPENDENCIES.txt >> SHA256SUMS
)
if [ -e "$out" ]; then
  mv "$out" "$scratch/previous"
fi
if ! mv "$scratch/StadeCore" "$out"; then
  if [ -d "$scratch/previous" ]; then mv "$scratch/previous" "$out"; fi
  exit 1
fi
printf '%s\n' "$out"
