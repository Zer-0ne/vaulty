#!/usr/bin/env bash
# Install the Vaulty native messaging host for Chrome/Chromium.
# Usage: ./install-native-host.sh <chrome-extension-id> [PREFIX]
set -euo pipefail

EXT_ID="${1:-}"
PREFIX="${2:-${PREFIX:-$HOME/.local}}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ -z "$EXT_ID" ]]; then
  echo "Usage: $0 <chrome-extension-id> [PREFIX]" >&2
  echo "Load the unpacked extension from browser-extension/ in chrome://extensions and copy its ID." >&2
  exit 2
fi
if [[ ! "$EXT_ID" =~ ^[a-p]{32}$ ]]; then
  echo "Extension id should be 32 letters a-p; got: $EXT_ID" >&2
  exit 2
fi

if [[ ! -x "$ROOT/target/release/vaulty-native" ]]; then
  (cd "$ROOT" && cargo build --release --bin vaulty-native)
fi

mkdir -p "$PREFIX/bin"
install -m 0755 "$ROOT/target/release/vaulty-native" "$PREFIX/bin/vaulty-native"

HOST_BIN="$PREFIX/bin/vaulty-native"
write_manifest() {
  local dir="$1"
  mkdir -p "$dir"
  cat > "$dir/io.vaulty.native.json" <<EOF
{
  "name": "io.vaulty.native",
  "description": "Vaulty native host",
  "path": "$HOST_BIN",
  "type": "stdio",
  "allowed_origins": ["chrome-extension://$EXT_ID/"]
}
EOF
}

write_manifest "$HOME/.config/google-chrome/NativeMessagingHosts"
write_manifest "$HOME/.config/chromium/NativeMessagingHosts"
write_manifest "$HOME/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts"

echo "Installed Vaulty native host:"
echo "  Binary: $HOST_BIN"
echo "  Extension: chrome-extension://$EXT_ID/"
echo "Reload the extension in chrome://extensions after installing the host."
