set -eu
root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
: "${ANDROID_HOME:?Set ANDROID_HOME to the local Android SDK}"
apk="$root/android/smoke/build/outputs/apk/debug/stade-core-android-smoke-debug.apk"
llvm="$ANDROID_HOME/ndk/27.2.12479018/toolchains/llvm/prebuilt/darwin-x86_64/bin"
build_tools="$ANDROID_HOME/build-tools/36.0.0"
"$build_tools/apksigner" verify "$apk"
"$build_tools/zipalign" -c -P 16 -v 4 "$apk"
expected="$(printf 'lib/%s/%s\n' arm64-v8a libjnidispatch.so arm64-v8a libstade_core_ffi.so \
    x86_64 libjnidispatch.so x86_64 libstade_core_ffi.so)"
packed="$(unzip -Z1 "$apk" | LC_ALL=C sort | awk '/^lib\/.*\.so$/')"
test "$packed" = "$expected"

scratch="$(mktemp -d)"
trap 'rm -f "$scratch/library.so"; rmdir "$scratch"' EXIT
for abi in arm64-v8a x86_64; do
    case "$abi" in
        arm64-v8a) machine=AArch64 ;;
        x86_64) machine='Advanced Micro Devices X86-64' ;;
    esac
    for library in libjnidispatch.so libstade_core_ffi.so; do
        printf '%s\n' "$abi/$library"
        unzip -p "$apk" "lib/$abi/$library" > "$scratch/library.so"
        if [ "$library" = libstade_core_ffi.so ]; then
            cmp "$scratch/library.so" "$root/target/android-smoke/jniLibs/$abi/$library"
        fi
        "$llvm/llvm-readelf" -h "$scratch/library.so" | grep "Machine:.*$machine"
        headers="$("$llvm/llvm-readelf" -lW "$scratch/library.so")"
        alignments="$(printf '%s\n' "$headers" | awk '$1 == "LOAD" { print $NF }')"
        test -n "$alignments"
        for alignment in $alignments; do
            if [ "$((alignment))" -lt 16384 ]; then
                printf 'ELF LOAD alignment below 16 KiB: %s\n' "$alignment" >&2
                exit 1
            fi
        done
    done
done
shasum -a 256 "$apk"
printf '%s\n' "$apk"
