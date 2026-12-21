#!/usr/bin/env bash
# Install Vaulty (CLI + GUI) into a per-user prefix (default ~/.local).
# No sudo required. Set PREFIX to install elsewhere (e.g. PREFIX=/usr/local with sudo).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${PREFIX:-$HOME/.local}"
BIN_DIR="$PREFIX/bin"
APP_DIR="$PREFIX/share/applications"
ICON_DIR="$PREFIX/share/icons/hicolor/scalable/apps"
PNG_ICON_DIR="$PREFIX/share/icons/hicolor/512x512/apps"

# Release tarballs place install.sh beside the binaries and desktop assets.
# A git checkout keeps binaries in target/release and assets under packaging/.
if [[ -f "$SCRIPT_DIR/vaulty-gui" && -f "$SCRIPT_DIR/vaulty" ]]; then
  BIN_SRC="$SCRIPT_DIR"
  ICON_SRC="$SCRIPT_DIR/vaulty.svg"
  PNG_SRC="$SCRIPT_DIR/vaulty.png"
  DESKTOP_SRC="$SCRIPT_DIR/vaulty.desktop"
else
  BIN_SRC="$ROOT/target/release"
  ICON_SRC="$ROOT/packaging/vaulty.svg"
  PNG_SRC="$ROOT/assets/icons/vaulty-512.png"
  DESKTOP_SRC="$ROOT/packaging/vaulty.desktop"
fi

if [[ ! -f "$BIN_SRC/vaulty-gui" || ! -f "$BIN_SRC/vaulty" ]]; then
  echo "Building release binaries in $ROOT ..."
  (cd "$ROOT" && cargo build --release)
fi

mkdir -p "$BIN_DIR" "$APP_DIR" "$ICON_DIR" "$PNG_ICON_DIR"
install -m 0755 "$BIN_SRC/vaulty" "$BIN_DIR/vaulty"
install -m 0755 "$BIN_SRC/vaulty-gui" "$BIN_DIR/vaulty-gui"
install -m 0644 "$ICON_SRC" "$ICON_DIR/vaulty.svg"
if [[ -f "$PNG_SRC" ]]; then
  install -m 0644 "$PNG_SRC" "$PNG_ICON_DIR/vaulty.png"
fi
sed "s|^Exec=.*|Exec=$BIN_DIR/vaulty-gui|" "$DESKTOP_SRC" > "$APP_DIR/vaulty.desktop"
chmod 0644 "$APP_DIR/vaulty.desktop"
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$APP_DIR" >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -q "$PREFIX/share/icons/hicolor" >/dev/null 2>&1 || true
fi

echo "Installed Vaulty:"
echo "  CLI: $BIN_DIR/vaulty"
echo "  GUI: $BIN_DIR/vaulty-gui"
echo "  Desktop entry: $APP_DIR/vaulty.desktop"
echo "Make sure $BIN_DIR is on your PATH (or log out/in once)."
