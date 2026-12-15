set -eu
root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
package="$root/target/apple/StadeCore"
case "${1:-}" in
  host)
    platform=macosx
    target=arm64-apple-macosx13.0
    slice=macos-arm64
    entry="$root/swift/Smoke/HostSmoke.swift"
    output="$root/target/apple/StadeCoreHostSmoke"
    ;;
  device)
    platform=iphoneos
    target=arm64-apple-ios16.0
    slice=ios-arm64
    entry="$root/swift/Smoke/HostSmoke.swift"
    output="$root/target/apple/StadeCoreDeviceSmoke"
    ;;
  simulator)
    derived="$root/target/apple/simulator-xcode"
    xcodebuild \
      -project "$root/swift/SimulatorSmoke/StadeCoreSmoke.xcodeproj" \
      -scheme StadeCoreSmoke -configuration Release -sdk iphonesimulator \
      -destination 'generic/platform=iOS Simulator' -derivedDataPath "$derived" \
      -skipPackageUpdates build
    app="$derived/Build/Products/Release-iphonesimulator/StadeCoreSmoke.app"
    executable="$app/StadeCoreSmoke"
    test "$(xcrun lipo -archs "$executable")" = arm64
    build_info="$(xcrun vtool -show-build "$executable")"
    printf '%s\n' "$build_info"
    printf '%s\n' "$build_info" | grep -q 'platform IOSSIMULATOR'
    sections="$(xcrun otool -l "$executable" | awk '$1 == "sectname" && ($2 == "__entitlements" || $2 == "__ents_der") { print $2 }')"
    test -n "$sections" || {
      printf '%s\n' 'Xcode did not embed any simulator entitlement sections' >&2
      exit 1
    }
    printf 'Simulator entitlement sections:\n%s\n' "$sections"
    codesign --verify --strict "$app"
    codesign --display --entitlements - "$app"
    printf '%s\n' "$app"
    exit 0
    ;;
  *)
    printf '%s\n' "Usage: sh tools/build-swift-smoke.sh host|device|simulator" >&2
    exit 2
    ;;
esac
sdk="$(xcrun --sdk "$platform" --show-sdk-path)"
native="$package/StadeCoreFFI.xcframework/$slice"
modules="$root/target/apple/$slice"
mkdir -p "$modules/cache"
xcrun --sdk "$platform" swiftc \
  -target "$target" -sdk "$sdk" -module-cache-path "$modules/cache" -I "$native/Headers" \
  -module-name StadeCore -emit-module -emit-module-path "$modules/StadeCore.swiftmodule" \
  -emit-library -static -o "$modules/libStadeCore.a" "$package/Sources/StadeCore/StadeCore.swift"
xcrun --sdk "$platform" swiftc \
  -target "$target" -sdk "$sdk" -module-cache-path "$modules/cache" \
  -I "$modules" -I "$native/Headers" -o "$output" \
  "$root/swift/Smoke/CoreSmoke.swift" "$entry" \
  "$modules/libStadeCore.a" "$native/libstade_core_ffi.a"
if [ "$platform" = macosx ]; then "$output"; fi
printf '%s\n' "$output"
