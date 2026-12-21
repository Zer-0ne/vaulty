#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
command -v vectorcraft-cli >/dev/null
command -v figcraft-cli >/dev/null
python3 -c 'from PIL import Image' >/dev/null

# Rebuild the flat monochrome VectorCraft masters from their command recipes.
for recipe in \
  assets/masters/vaulty-mark.vectorcraft.json \
  assets/masters/vaulty-icon-tile.vectorcraft.json \
  assets/masters/vaulty-wordmark.vectorcraft.json \
  assets/masters/vaulty-wordmark-dark.vectorcraft.json \
  assets/masters/vaulty-lockup.vectorcraft.json \
  assets/masters/vaulty-lockup-dark.vectorcraft.json; do
  vectorcraft-cli run --commands "$recipe"
done

# Distributable SVG wordmarks are outlined; native masters retain editable type.
for name in vaulty-wordmark vaulty-wordmark-dark vaulty-lockup vaulty-lockup-dark; do
  vectorcraft-cli convert "assets/masters/${name}.vectorcraft" "assets/branding/${name}.svg" --outline-text
done

# Export app icons from the rounded charcoal tile master, keeping transparent corners.
for size in 16 24 32 48 64 128 256 512 1024; do
  scale="$(python3 -c "print($size / 512)")"
  vectorcraft-cli convert assets/masters/vaulty-icon-tile.vectorcraft "assets/icons/vaulty-${size}.png" --scale "$scale"
done
for spec in 'mdpi 48' 'hdpi 72' 'xhdpi 96' 'xxhdpi 144' 'xxxhdpi 192'; do
  read -r density size <<<"$spec"
  scale="$(python3 -c "print($size / 512)")"
  vectorcraft-cli convert assets/masters/vaulty-icon-tile.vectorcraft "assets/icons/android/mipmap-${density}/ic_launcher.png" --scale "$scale"
done

# FigCraft authors and exports the UI-matched marketing layouts.
figcraft-cli run assets/masters/vaulty-og.figcraft.json --out assets/masters/vaulty-og.figcraft
figcraft-cli export assets/masters/vaulty-og.figcraft --out assets/social/og-image.png --node 2
figcraft-cli run assets/masters/vaulty-brand-sheet.figcraft.json --out assets/masters/vaulty-brand-sheet.figcraft
figcraft-cli export assets/masters/vaulty-brand-sheet.figcraft --out assets/branding/vaulty-brand-sheet.png --node 2

# Match the existing packaging path to the transparent primary mark.
cp assets/branding/vaulty-mark.svg packaging/vaulty.svg
python3 assets/build_manifest.py
