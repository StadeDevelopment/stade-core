set -eu
root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$root"
: "${ANDROID_HOME:?Set ANDROID_HOME to the local Android SDK}"
gradle="${1:?Pass the executable for Gradle 8.14.3}"
test -x "$gradle"
source_revision="$(git rev-parse HEAD)"
test -z "$(git status --porcelain --untracked-files=normal)" || {
    printf '%s\n' 'Use a clean SDK checkout for Android smoke provenance' >&2
    exit 1
}
test -f "$ANDROID_HOME/platforms/android-36/android.jar"
llvm="$ANDROID_HOME/ndk/27.2.12479018/toolchains/llvm/prebuilt/darwin-x86_64/bin"
build_tools="$ANDROID_HOME/build-tools/36.0.0"
test -x "$build_tools/zipalign"
test -x "$llvm/llvm-readelf"
export CARGO_TARGET_DIR="$root/target"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$llvm/aarch64-linux-android26-clang"
export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="$llvm/x86_64-linux-android26-clang"
sh tools/build-kotlin-bindings.sh
for abi in arm64-v8a x86_64; do
    case "$abi" in
        arm64-v8a) target=aarch64-linux-android ;;
        x86_64) target=x86_64-linux-android ;;
    esac
    CARGO_ENCODED_RUSTFLAGS="$(printf '%s\037%s\037%s\037%s'         -C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,-z,common-page-size=16384)" \
        cargo +1.98.1 build --offline --locked --release -p stade-core-ffi --target "$target"
    directory="$root/target/android-smoke/jniLibs/$abi"
    mkdir -p "$directory"
    cp "$CARGO_TARGET_DIR/$target/release/libstade_core_ffi.so" "$directory/"
done
"$gradle" --no-daemon --console=plain -p "$root/android/smoke" assembleDebug
sh tools/verify-android-smoke-apk.sh
{
    printf 'Source revision %s\n' "$source_revision"
    shasum -a 256 Cargo.lock \
        target/generated/kotlin/dev/stade/core/stade_core_ffi.kt \
        target/android-smoke/jniLibs/arm64-v8a/libstade_core_ffi.so \
        target/android-smoke/jniLibs/x86_64/libstade_core_ffi.so \
        android/smoke/build/outputs/apk/debug/stade-core-android-smoke-debug.apk
} > target/android-smoke/provenance.txt
cat target/android-smoke/provenance.txt
