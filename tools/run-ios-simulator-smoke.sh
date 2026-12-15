set -eu
root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
device="${1:?Pass the UUID of the already booted simulator}"
bundle=dev.stade.core.sdk-smoke
app="$root/target/apple/simulator-xcode/Build/Products/Release-iphonesimulator/StadeCoreSmoke.app"
test -x "$app/StadeCoreSmoke"

show_logs() {
  xcrun simctl spawn "$device" log show --last 2m --style compact \
    --predicate 'subsystem == "dev.stade.core.sdk-smoke" OR process == "StadeCoreSmoke"' >&2 || true
}

xcrun simctl install "$device" "$app"
xcrun simctl terminate "$device" "$bundle" 2>/dev/null || true
data_dir="$(xcrun simctl get_app_container "$device" "$bundle" data)"
test -n "$data_dir"
result="$data_dir/Documents/stade-core-smoke.txt"
diagnostics="$data_dir/Documents/stade-core-smoke-diagnostics.txt"
rm -f "$result" "$diagnostics"
if ! xcrun simctl launch "$device" "$bundle"; then
  show_logs
  exit 1
fi

attempt=0
while [ ! -f "$result" ] && [ "$attempt" -lt 30 ]; do
  sleep 1
  attempt=$((attempt + 1))
done
if [ -f "$result" ]; then
  status="$(cat "$result")"
  printf '%s\n' "$status"
  if [ "$status" = PASS ]; then exit 0; fi
else
  printf '%s\n' 'FAIL: no terminal smoke result was produced' >&2
fi
if [ -f "$diagnostics" ]; then
  printf 'Last stage: %s\n' "$(cat "$diagnostics")" >&2
fi
show_logs
exit 1
