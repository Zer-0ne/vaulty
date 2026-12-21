#!/usr/bin/env python3
"""Build Vaulty platform icons, verify exports, and write assets/manifest.json."""
from __future__ import annotations

import json
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

from PIL import Image, IcnsImagePlugin, IcoImagePlugin

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "assets"
PACKAGING = ROOT / "packaging"
ICON_SIZES = [16, 24, 32, 48, 64, 128, 256, 512, 1024]
ANDROID_SIZES = {"mdpi": 48, "hdpi": 72, "xhdpi": 96, "xxhdpi": 144, "xxxhdpi": 192}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"verification failed: {message}")


def raster_info(path: Path) -> dict:
    with Image.open(path) as image:
        image.load()
        alpha = image.getchannel("A") if "A" in image.getbands() else None
        info = {"dimensions": [image.width, image.height], "mode": image.mode}
        if alpha:
            info["alpha"] = {"present": True, "nonempty": alpha.getbbox() is not None}
        if path.suffix.lower() == ".ico":
            info["sizes"] = [list(size) for size in sorted(getattr(image, "ico").sizes())]
        if path.suffix.lower() == ".icns":
            info["sizes"] = [list(size) for size in image.info.get("sizes", [])]
        return info


def document_dimensions(path: Path) -> dict | None:
    suffix = path.suffix.lower()
    if suffix in {".png", ".jpg", ".jpeg", ".webp", ".ico", ".icns"}:
        return raster_info(path)
    if suffix == ".svg":
        root = ET.parse(path).getroot()
        view_box = root.attrib.get("viewBox")
        result: dict[str, object] = {}
        if view_box:
            result["viewBox"] = [float(value) for value in view_box.replace(",", " ").split()]
        for key in ("width", "height"):
            value = root.attrib.get(key)
            if value:
                result[key] = value
        return result or None
    if suffix == ".vectorcraft":
        process = subprocess.run(["vectorcraft-cli", "info", str(path)], cwd=ROOT, capture_output=True, text=True, check=True)
        data = json.loads(process.stdout)
        fonts = data.get("fonts", [])
        require(all(not font.get("missing") and font.get("status") == "exact" for font in fonts), f"{path.relative_to(ROOT)} has unavailable/substituted fonts: {fonts}")
        return {"artboards": [{"name": a.get("name"), "dimensions": a.get("rect", [0, 0, 0, 0])[2:4]} for a in data.get("artboards", [])], "fonts": fonts}
    if suffix == ".figcraft":
        process = subprocess.run(["figcraft-cli", "info", str(path), "--json"], cwd=ROOT, capture_output=True, text=True, check=True)
        data = json.loads(process.stdout)
        missing_fonts = data.get("missingFonts", [])
        require(not missing_fonts, f"{path.relative_to(ROOT)} has missing fonts: {missing_fonts}")
        frames = []
        for page in data.get("pages", []):
            for frame in page.get("frames", []):
                frames.append({"name": frame.get("name"), "dimensions": [frame.get("width"), frame.get("height")]})
        return {"frames": frames, "missingFonts": data.get("missingFonts", [])}
    return None


def main() -> None:
    mark = ASSETS / "branding" / "vaulty-mark.svg"
    packaging_mark = PACKAGING / "vaulty.svg"
    require(mark.is_file(), f"missing {mark}")
    require(packaging_mark.is_file(), f"missing {packaging_mark}")
    require(mark.read_bytes() == packaging_mark.read_bytes(), "packaging/vaulty.svg differs from branding/vaulty-mark.svg")

    source = Image.open(ASSETS / "icons" / "vaulty-1024.png").convert("RGBA")
    ico_path = PACKAGING / "icons" / "vaulty.ico"
    icns_path = PACKAGING / "icons" / "Vaulty.icns"
    ico_path.parent.mkdir(parents=True, exist_ok=True)
    source.save(ico_path, format="ICO", sizes=[(16, 16), (32, 32), (48, 48), (256, 256)])
    source.save(icns_path, format="ICNS")

    raster_paths = []
    for size in ICON_SIZES:
        raster_paths.append((ASSETS / "icons" / f"vaulty-{size}.png", (size, size), True))
    for density, size in ANDROID_SIZES.items():
        raster_paths.append((ASSETS / "icons" / "android" / f"mipmap-{density}" / "ic_launcher.png", (size, size), True))
    raster_paths.extend([
        (ASSETS / "social" / "og-image.png", (1280, 630), False),
        (ASSETS / "branding" / "vaulty-brand-sheet.png", (1440, 900), False),
    ])
    for path, expected, is_icon in raster_paths:
        require(path.is_file(), f"missing raster {path}")
        with Image.open(path) as image:
            image.load()
            require(image.size == expected, f"{path.relative_to(ROOT)} has {image.size}, expected {expected}")
            require("A" in image.getbands(), f"{path.relative_to(ROOT)} has no alpha channel")
            alpha = image.getchannel("A")
            require(alpha.getbbox() is not None, f"{path.relative_to(ROOT)} has empty alpha")
            if is_icon:
                corners = [alpha.getpixel(point) for point in [(0, 0), (image.width - 1, 0), (0, image.height - 1), (image.width - 1, image.height - 1)]]
                require(all(value == 0 for value in corners), f"{path.relative_to(ROOT)} has nontransparent corners: {corners}")

    with Image.open(ico_path) as image:
        require(set(getattr(image, "ico").sizes()) == {(16, 16), (32, 32), (48, 48), (256, 256)}, f"ICO sizes are {sorted(getattr(image, 'ico').sizes())}")
    with Image.open(icns_path) as image:
        require(image.format == "ICNS", "ICNS did not reopen as ICNS")
        icns_sizes = image.info.get("sizes", [])
        require(bool(icns_sizes), "ICNS reports no embedded sizes")

    files = []
    candidates = [p for p in ASSETS.rglob("*") if p.is_file()]
    candidates += [packaging_mark, *[p for p in (PACKAGING / "icons").rglob("*") if p.is_file()]]
    manifest_path = ASSETS / "manifest.json"
    candidates = sorted(set(candidates), key=lambda p: p.relative_to(ROOT).as_posix())
    for path in candidates:
        entry = {
            "path": path.relative_to(ROOT).as_posix(),
            "format": path.suffix.lstrip(".").lower() or "text",
            "bytes": None if path == manifest_path else path.stat().st_size,
            "dimensions": None if path == manifest_path else document_dimensions(path),
        }
        if path.suffix.lower() == ".png":
            with Image.open(path) as image:
                entry["alpha"] = "A" in image.getbands()
        files.append(entry)

    manifest = {
        "name": "Vaulty brand asset pack",
        "tools": {"vector_art": "VectorCraft CLI 0.25.2", "social_and_brand_sheet": "FigCraft CLI 0.20.0", "mcp_used": False},
        "palette": {"canvas": "#1B1B1B", "panel": "#242424", "control": "#2E2E2E", "divider": "#414141", "primary_text": "#E6E6E6", "secondary_text": "#A6A6A6"},
        "files": files,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Verified {len(raster_paths)} requested PNG exports; ICO sizes: 16, 32, 48, 256; ICNS entries: {icns_sizes}")
    print(f"Wrote {manifest_path.relative_to(ROOT)} with {len(files)} asset and packaging entries")


if __name__ == "__main__":
    main()
