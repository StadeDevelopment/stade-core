set -eu
root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$root"
test -z "$(git status --porcelain --untracked-files=normal)"
revision="$(git rev-parse HEAD)"
source="$root/target/apple/StadeCore"
test "$(cat "$source/SOURCE_REVISION")" = "$revision"
(
  cd "$source"
  shasum -a 256 -c SHA256SUMS
)
output="$(mktemp -d "$root/target/apple/xcframework.XXXXXX")"
archive="$output/StadeCoreFFI.xcframework.zip"
(
  cd "$source"
  zip -qr "$archive" StadeCoreFFI.xcframework
)
checksum="$(swift package --scratch-path "$root/target/swift-checksum" compute-checksum "$archive")"
{
  printf 'Source revision %s\n' "$revision"
  printf 'SwiftPM checksum %s\n' "$checksum"
  shasum -a 256 "$archive"
} > "$output/PROVENANCE.txt"
cat "$output/PROVENANCE.txt"
