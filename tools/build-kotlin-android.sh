set -eu
root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$root"
: "${ANDROID_HOME:?Set ANDROID_HOME to the local Android SDK}"
llvm="$ANDROID_HOME/ndk/27.2.12479018/toolchains/llvm/prebuilt/darwin-x86_64/bin"
test -x "$llvm/aarch64-linux-android26-clang"
test -x "$llvm/x86_64-linux-android26-clang"
export CARGO_TARGET_DIR="$root/target"
output="$CARGO_TARGET_DIR/kotlin-android"
mkdir -p "$output"
rm -f "$output/provenance.properties"
revision="$(git rev-parse HEAD)"
git diff --quiet HEAD --
sh tools/build-kotlin-bindings.sh
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$llvm/aarch64-linux-android26-clang"
export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="$llvm/x86_64-linux-android26-clang"
export CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER="$llvm/armv7a-linux-androideabi26-clang"
export CARGO_TARGET_I686_LINUX_ANDROID_LINKER="$llvm/i686-linux-android26-clang"
abis="arm64-v8a x86_64"
if [ "${STADE_CORE_ANDROID_ALL_ABIS:-0}" = 1 ]; then
    abis="$abis armeabi-v7a x86"
fi
for abi in $abis; do
    case "$abi" in
        arm64-v8a) target=aarch64-linux-android; machine="AArch64" ;;
        x86_64) target=x86_64-linux-android; machine="X86-64" ;;
        armeabi-v7a) target=armv7-linux-androideabi; machine="ARM" ;;
        x86) target=i686-linux-android; machine="80386" ;;
    esac
    CARGO_ENCODED_RUSTFLAGS="$(printf '%s\037%s\037%s\037%s' -C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,-z,common-page-size=16384)" \
        cargo +1.98.1 build --offline --locked --release -p stade-core-ffi --target "$target"
    directory="$output/jniLibs/$abi"
    mkdir -p "$directory"
    library="$directory/libstade_core_ffi.so"
    cp "$CARGO_TARGET_DIR/$target/release/libstade_core_ffi.so" "$library"
    "$llvm/llvm-readelf" -lW "$library" | awk '$1 == "LOAD" { found=1; if ($NF != "0x4000") bad=1 } END { exit (!found || bad) }'
    "$llvm/llvm-readelf" -Ws "$library" | awk '/ffi_stade_core_ffi_uniffi_contract_version/ { found=1 } END { exit !found }'
    "$llvm/llvm-readelf" -h "$library" | awk -v expected="$machine" '/Machine:/ { found=(index($0, expected) > 0) } END { exit !found }'
done
test "$(git rev-parse HEAD)" = "$revision"
git diff --quiet HEAD --
(
    printf 'revision=%s\n' "$revision"
    printf 'ndk=27.2.12479018\napi=26\nrust=%s\nuniffi=0.31.0\n' "$(rustc +1.98.1 --version)"
    shasum -a 256 "$CARGO_TARGET_DIR/generated/kotlin/dev/stade/core/stade_core_ffi.kt" | awk '{print "bindings_sha256=" $1}'
    shasum -a 256 "$CARGO_TARGET_DIR/generated/kotlin/dev/stade/core/PackagedCoreNative.kt" | awk '{print "loader_sha256=" $1}'
    for abi in $abis; do
        shasum -a 256 "$output/jniLibs/$abi/libstade_core_ffi.so" | awk -v abi="$abi" '{print abi "_sha256=" $1}'
    done
) > "$output/provenance.properties.tmp"
mv -f "$output/provenance.properties.tmp" "$output/provenance.properties"
