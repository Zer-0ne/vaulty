#!/usr/bin/env bash
# Build a macOS .app bundle for Vaulty.
# Usage: ./packaging/macos/build-app.sh [--skip-build]
# Requires macOS with Rust stable and Xcode command line tools.
set -euo pipefail

cd "$(dirname "$0")/../.."

if [[ "${1:-}" != "--skip-build" ]]; then
  cargo build --release
fi

APP="target/release/Vaulty.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

cp target/release/vaulty-gui "$APP/Contents/MacOS/vaulty-gui"
cp target/release/vaulty "$APP/Contents/MacOS/vaulty"
cp packaging/macos/Info.plist "$APP/Contents/Info.plist"
if [[ -f packaging/icons/Vaulty.icns ]]; then
  cp packaging/icons/Vaulty.icns "$APP/Contents/Resources/Vaulty.icns"
fi
if [[ -f packaging/vaulty.svg ]]; then
  cp packaging/vaulty.svg "$APP/Contents/Resources/vaulty.svg"
fi
for f in LICENSE README.md SECURITY.md THIRD_PARTY.md; do
  [[ -f "$f" ]] && cp "$f" "$APP/Contents/Resources/$f"
done

chmod +x "$APP/Contents/MacOS/vaulty-gui" "$APP/Contents/MacOS/vaulty"

# Ad-hoc signature so Gatekeeper can at least validate bundle integrity.
# For distribution, sign with a Developer ID certificate and notarize instead.
if command -v codesign >/dev/null 2>&1; then
  codesign --force --deep --sign - "$APP" >/dev/null 2>&1 || true
fi

echo "Built $APP"
echo "Run: open $APP"
