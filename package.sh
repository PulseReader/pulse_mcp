set -eu

cd "$(dirname "$0")"
here=$PWD
dist=$here/dist
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)
built=$(cargo metadata --no-deps --format-version 1 | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/server" "$dist"
program=$stage/server/pulse-mcp
export CARGO_PROFILE_RELEASE_STRIP=true CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1

case "$(uname -s)" in
Darwin)
  platform=darwin
  label=macos
  for target in aarch64-apple-darwin x86_64-apple-darwin; do
    rustup target add "$target"
    cargo build --release -p pulse_mcp --target "$target"
  done
  lipo -create -output "$program" \
    "$built/aarch64-apple-darwin/release/pulse-mcp" \
    "$built/x86_64-apple-darwin/release/pulse-mcp"
  if [ -n "${SIGN_IDENTITY:-}" ]; then
    codesign --force --options runtime --timestamp --sign "$SIGN_IDENTITY" "$program"
  else
    codesign --force --sign - "$program"
  fi
  if [ -n "${NOTARY_PROFILE:-}" ]; then
    ditto -c -k "$program" "$stage/notarize.zip"
    xcrun notarytool submit "$stage/notarize.zip" --keychain-profile "$NOTARY_PROFILE" --wait | tee "$stage/notary.txt"
    grep -q "status: Accepted" "$stage/notary.txt"
  fi
  ;;
Linux)
  platform=linux
  case "$(uname -m)" in
  x86_64 | amd64) arch=x86_64 ;;
  aarch64 | arm64) arch=aarch64 ;;
  *) arch=$(uname -m) ;;
  esac
  label=linux-$arch
  if command -v cargo-zigbuild >/dev/null 2>&1; then
    cargo zigbuild --release -p pulse_mcp --target "$arch-unknown-linux-gnu.2.17"
    cp "$built/$arch-unknown-linux-gnu/release/pulse-mcp" "$program"
  else
    echo "cargo-zigbuild isn't installed, so this build needs Linux as new as this machine's or newer." >&2
    cargo build --release -p pulse_mcp
    cp "$built/release/pulse-mcp" "$program"
  fi
  ;;
*)
  echo "pulse-mcp builds on macOS and Linux." >&2
  exit 1
  ;;
esac

chmod 755 "$program"
tar -czf "$dist/pulse-mcp-$version-$label.tar.gz" -C "$stage/server" pulse-mcp
sed -e "s/__VERSION__/$version/" -e "s/__PLATFORM__/$platform/" mcpb/manifest.json > "$stage/manifest.json"
cp mcpb/icon.png "$stage/icon.png"
rm -f "$dist/pulsereader-$version-$label.mcpb"
(cd "$stage" && zip -q -r -D "$dist/pulsereader-$version-$label.mcpb" manifest.json icon.png server)
ls -lh "$dist"
