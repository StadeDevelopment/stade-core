set -eu
root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
: "${ANDROID_HOME:?Set ANDROID_HOME to the local Android SDK}"
serial="${1:?Pass the explicitly selected ADB device serial}"
adb="$ANDROID_HOME/platform-tools/adb"
bundle=dev.stade.core.androidsmoke
apk="$root/android/smoke/build/outputs/apk/debug/stade-core-android-smoke-debug.apk"
cd "$root"
provenance=target/android-smoke/provenance.txt
test "$(head -n 1 "$provenance")" = "Source revision $(git rev-parse HEAD)"
sed '1d' "$provenance" | shasum -a 256 -c -
test "$("$adb" -s "$serial" get-state)" = device
"$adb" -s "$serial" shell getconf PAGE_SIZE
"$adb" -s "$serial" install -r "$apk"
run_phase() {
    "$adb" -s "$serial" shell am instrument -w -r -e phase "$1" "$bundle/.SmokeRunner"
}
cleanup="$(run_phase cleanup)"
printf '%s\n' "$cleanup"
printf '%s\n' "$cleanup" | grep -qx 'INSTRUMENTATION_RESULT: smoke=CLEAN'
recovery="$(run_phase recovery)"
printf '%s\n' "$recovery"
printf '%s\n' "$recovery" | grep -qx 'INSTRUMENTATION_RESULT: smoke=RECOVERY_PASS'
for boundary in CREATE_INTENT KEY_CREATED RECORD_WRITTEN DELETE_INTENT KEY_DELETED RECORD_DELETED; do
    interrupted="$("$adb" -s "$serial" shell am instrument -w -r \
        -e phase crash -e boundary "$boundary" "$bundle/.SmokeRunner" 2>&1)" || true
    printf '%s\n' "$interrupted"
    printf '%s\n' "$interrupted" | grep -qi 'process crashed'
    "$adb" -s "$serial" shell "if pidof $bundle >/dev/null; then exit 1; fi"
    recovered="$("$adb" -s "$serial" shell am instrument -w -r \
        -e phase recover-crash -e boundary "$boundary" "$bundle/.SmokeRunner")"
    printf '%s\n' "$recovered"
    printf '%s\n' "$recovered" | grep -qx 'INSTRUMENTATION_RESULT: smoke=CRASH_RECOVERY_PASS'
done
saved="$(run_phase save)"
printf '%s\n' "$saved"
printf '%s\n' "$saved" | grep -qx 'INSTRUMENTATION_RESULT: smoke=SAVED'
"$adb" -s "$serial" shell am force-stop "$bundle"
"$adb" -s "$serial" shell "if pidof $bundle >/dev/null; then exit 1; fi"
restored="$(run_phase restore)"
printf '%s\n' "$restored"
printf '%s\n' "$restored" | grep -qx 'INSTRUMENTATION_RESULT: smoke=PASS'
