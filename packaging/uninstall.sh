#!/usr/bin/env bash
# Remove a per-user Vaulty install (does not delete vault files).
set -euo pipefail

PREFIX="${PREFIX:-$HOME/.local}"
rm -f "$PREFIX/bin/vaulty" "$PREFIX/bin/vaulty-gui"
rm -f "$PREFIX/share/applications/vaulty.desktop"
rm -f "$PREFIX/share/icons/hicolor/scalable/apps/vaulty.svg"
rm -f "$PREFIX/share/icons/hicolor/512x512/apps/vaulty.png"
echo "Removed Vaulty binaries and desktop entry from $PREFIX."
echo "Vault files (*.vaulty) were not touched."
