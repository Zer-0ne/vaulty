# Vaulty brand assets

## Visual direction

These assets follow Vaulty's dark egui interface: charcoal canvas, slightly lighter neutral panels and controls, thin gray dividers, and restrained off-white/light-gray typography. The mark is a flat geometric shield with a dark lock silhouette and light keyhole; the app icon uses the same mark on a charcoal rounded-square tile with transparent outer corners. No blue gradients, glows, or glossy effects are used.

Palette:

| Token | Hex |
|---|---|
| Canvas | `#1B1B1B` |
| Panel | `#242424` |
| Control | `#2E2E2E` |
| Divider | `#414141` |
| Primary text | `#E6E6E6` |
| Secondary text | `#A6A6A6` |

## Key deliverables

- `branding/vaulty-mark.svg` — transparent 512 × 512 monochrome vector mark for dark surfaces.
- `branding/vaulty-wordmark.svg` and `branding/vaulty-lockup.svg` — light-on-transparent versions for the dark UI; `*-dark.svg` variants are for light surfaces.
- `icons/vaulty-{16,24,32,48,64,128,256,512,1024}.png` — transparent RGBA PNG app icons with a charcoal tile.
- `icons/android/mipmap-{mdpi,hdpi,xhdpi,xxhdpi,xxxhdpi}/ic_launcher.png` — 48, 72, 96, 144, and 192 px respectively.
- `social/og-image.png` — 1280 × 630 dark, neutral Open Graph image.
- `branding/vaulty-brand-sheet.png` — dark palette, identity, and native-relative icon-size contact sheet.
- `../packaging/vaulty.svg`, `../packaging/icons/vaulty.ico`, and `../packaging/icons/Vaulty.icns` — packaging copies.

## Editable sources

`masters/` contains the VectorCraft `.vectorcraft` documents and FigCraft `.figcraft` layouts. The adjacent `.json` files are their command recipes. `build_manifest.py` builds the `.ico` and `.icns`, checks raster dimensions/alpha and packaging consistency, and writes `manifest.json` listing files under `assets/` and the packaging outputs. The manifest includes dimensions where a file format exposes them; text and recipe files have `dimensions: null`.

## Reproduction and tool provenance

Run `./assets/reproduce.sh` from the repository. It rebuilds the VectorCraft mark, icon tile, wordmarks, and platform PNGs; regenerates the FigCraft Open Graph and brand-sheet exports; replaces `packaging/vaulty.svg`; then checks the formats and regenerates the manifest. The command recipes use repository-relative paths, so the pack can be reproduced from any checkout.

Vector artwork and icon PNGs use **VectorCraft CLI 0.25.2**. The Open Graph image and brand sheet use **FigCraft CLI 0.20.0**. No VectorCraft/FigCraft MCP tools were exposed for this session, so no MCP stage was used. `.ico` and `.icns` containers are assembled from the 1024 px VectorCraft export with Pillow; the ICO is checked for 16/32/48/256 px entries and the ICNS is reopened and checked for embedded image sizes.

## Verification

The export check decodes each requested PNG, confirms exact dimensions and non-empty alpha, and verifies transparent corners on app icons. `vaulty.ico` contains 16, 32, 48, and 256 px representations; `Vaulty.icns` reopens as ICNS and reports embedded image sizes. Both FigCraft masters reopen with no missing fonts. The small icon sizes and both FigCraft layouts are visually inspected after rendering; the brand sheet includes a native-relative progression through 16, 24, 32, 48, 64, and 128 px.
