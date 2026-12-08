#!/usr/bin/env python3
"""Generate macOS AppIcon.icns, Android Adaptive Icon & mipmap PNGs, in-app circular
emblem assets, and a visual inspection contact sheet from the user's manga illustration."""

import os
import subprocess
import sys
import tempfile
import numpy as np
from PIL import Image, ImageDraw, ImageFilter

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DEFAULT_SRC = os.path.join(ROOT, "clients", "assets", "brand_source.png")
MAC_ICNS = os.path.join(ROOT, "clients", "macos", "AppIcon.icns")
MAC_EMBLEM = os.path.join(ROOT, "clients", "macos", "emblem.png")
AND_RES = os.path.join(ROOT, "clients", "android", "res")


def clean_and_center_emblem(src_path: str, out_size: int = 1024) -> tuple[Image.Image, Image.Image]:
    """Return (square_on_white_1024, circular_transparent_1024) with true-centered crisp ink circle."""
    im = Image.open(src_path).convert("RGB")
    arr = np.array(im, dtype=np.uint8)

    # Gently snap near-white JPEG background dust (>= 246 on all channels) to pure #FFFFFF
    near_white = (arr[:, :, 0] >= 246) & (arr[:, :, 1] >= 246) & (arr[:, :, 2] >= 246)
    arr[near_white] = 255
    clean = Image.fromarray(arr, mode="RGB")

    # Detect outer black ink circle bounding box
    dark = np.any(arr < 180, axis=2)
    ys, xs = np.where(dark)
    x0, x1 = int(xs.min()), int(xs.max())
    y0, y1 = int(ys.min()), int(ys.max())
    bw = x1 - x0 + 1
    bh = y1 - y0 + 1

    # Crop strictly to outer black ink edge so circular medallions have zero wispy white fringe
    crop = clean.crop((x0, y0, x1 + 1, y1 + 1))
    circle_fit = crop.resize((out_size, out_size), Image.Resampling.LANCZOS).convert("RGBA")

    # Anti-aliased circular alpha mask biting ~2px into the outer black stroke edge
    s = out_size * 2
    inset = 5
    mask = Image.new("L", (s, s), 0)
    ImageDraw.Draw(mask).ellipse([inset, inset, s - 1 - inset, s - 1 - inset], fill=255)
    mask = mask.resize((out_size, out_size), Image.Resampling.LANCZOS)
    circ_rgba = circle_fit.copy()
    circ_rgba.putalpha(mask)

    # Crisp pure-white square with circular artwork slightly inset (90% diameter)
    sq_white = Image.new("RGBA", (out_size, out_size), (255, 255, 255, 255))
    inner = int(out_size * 0.90)
    off = (out_size - inner) // 2
    sq_white.alpha_composite(circ_rgba.resize((inner, inner), Image.Resampling.LANCZOS), (off, off))
    return sq_white, circ_rgba


def squircle_mask(size: int, radius: int) -> Image.Image:
    s = size * 2
    r = radius * 2
    mask = Image.new("L", (s, s), 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, s - 1, s - 1], radius=r, fill=255)
    return mask.resize((size, size), Image.Resampling.LANCZOS)


def make_macos_icon_1024(circ_1024: Image.Image) -> Image.Image:
    # Apple HIG macOS icon grid: 824x824 pure white rounded square centered inside 1024x1024
    # with subtle crisp cool-ink edge (readable on white Finder/desktop too) + soft Dock shadow.
    canvas = Image.new("RGBA", (1024, 1024), (0, 0, 0, 0))
    body_size = 824
    offset = (1024 - body_size) // 2

    body = Image.new("RGBA", (body_size, body_size), (255, 255, 255, 255))
    # Subtle sky-paper tint wash toward bottom-right edge (barely perceptible paper richness)
    art_sz = 744  # 40px balanced white paper frame on each side of the bold black ring
    art_off = (body_size - art_sz) // 2
    body.alpha_composite(circ_1024.resize((art_sz, art_sz), Image.Resampling.LANCZOS), (art_off, art_off))

    # Ultra-clean subtle rim so white tile separates gracefully on light macOS wallpapers
    rim_layer = Image.new("RGBA", (body_size * 2, body_size * 2), (0, 0, 0, 0))
    ImageDraw.Draw(rim_layer).rounded_rectangle(
        [4, 4, body_size * 2 - 5, body_size * 2 - 5],
        radius=185 * 2,
        outline=(29, 29, 29, 36),
        width=8,
    )
    body.alpha_composite(rim_layer.resize((body_size, body_size), Image.Resampling.LANCZOS))

    mask = squircle_mask(body_size, 185)
    body.putalpha(mask)

    # Ambient drop shadow matching macOS Dock icons
    shadow = Image.new("RGBA", (1024, 1024), (0, 0, 0, 0))
    sh_alpha = Image.new("RGBA", (body_size, body_size), (12, 22, 28, 120))
    sh_alpha.putalpha(mask.point(lambda p: int(p * 0.34)))
    shadow.paste(sh_alpha, (offset, offset + 18))
    shadow = shadow.filter(ImageFilter.GaussianBlur(radius=22))

    canvas.alpha_composite(shadow)
    canvas.alpha_composite(body, (offset, offset))
    return canvas


def build_icns(mac_1024: Image.Image, out_icns: str):
    with tempfile.TemporaryDirectory() as td:
        iconset = os.path.join(td, "AppIcon.iconset")
        os.makedirs(iconset)
        specs = [
            ("icon_16x16.png", 16),
            ("icon_16x16@2x.png", 32),
            ("icon_32x32.png", 32),
            ("icon_32x32@2x.png", 64),
            ("icon_128x128.png", 128),
            ("icon_128x128@2x.png", 256),
            ("icon_256x256.png", 256),
            ("icon_256x256@2x.png", 512),
            ("icon_512x512.png", 512),
            ("icon_512x512@2x.png", 1024),
        ]
        for fname, sz in specs:
            mac_1024.resize((sz, sz), Image.Resampling.LANCZOS).save(
                os.path.join(iconset, fname), "PNG", optimize=True
            )
        subprocess.run(["iconutil", "-c", "icns", iconset, "-o", out_icns], check=True)


def build_android_assets(sq_1024: Image.Image, circ_1024: Image.Image):
    # 1. Android 8+ Adaptive Icon foreground layer (432x432 = 108dp @ xxxhdpi)
    # Place the circular black-ring illustration at 65dp diameter (260px inside 432px)
    # so the ENTIRE ink ring stays unclipped inside Android's 66dp inner safe circle across
    # Pixel circle (72dp), Samsung squircle, rounded square, and drag parallax!
    nodpi = os.path.join(AND_RES, "drawable-nodpi")
    os.makedirs(nodpi, exist_ok=True)
    fg = Image.new("RGBA", (432, 432), (0, 0, 0, 0))
    diam = 262  # 65.5dp out of 108dp
    off = (432 - diam) // 2
    fg.alpha_composite(circ_1024.resize((diam, diam), Image.Resampling.LANCZOS), (off, off))
    fg.save(os.path.join(nodpi, "ic_launcher_foreground_img.png"), "PNG", optimize=True)

    # 2. In-app high-DPI circular medallion artwork (384x384 RGBA, crisp at 3x Pixel 9 Pro)
    circ_1024.resize((384, 384), Image.Resampling.LANCZOS).save(
        os.path.join(nodpi, "veil_emblem.png"), "PNG", optimize=True
    )

    # 3. Fallback mipmap PNG icons for legacy launchers / APK inspectors
    densities = {
        "mipmap-mdpi": 48,
        "mipmap-hdpi": 72,
        "mipmap-xhdpi": 96,
        "mipmap-xxhdpi": 144,
        "mipmap-xxxhdpi": 192,
    }
    for folder, sz in densities.items():
        dpath = os.path.join(AND_RES, folder)
        os.makedirs(dpath, exist_ok=True)
        sq = sq_1024.resize((sz, sz), Image.Resampling.LANCZOS)
        sq.putalpha(squircle_mask(sz, max(6, int(sz * 0.22))))
        sq.save(os.path.join(dpath, "ic_launcher.png"), "PNG", optimize=True)

        # Round icon hugs the exact black outer ink ring with zero extra clutter
        circ_1024.resize((sz, sz), Image.Resampling.LANCZOS).save(
            os.path.join(dpath, "ic_launcher_round.png"), "PNG", optimize=True
        )
    return fg


def build_preview_sheet(mac_1024: Image.Image, and_fg: Image.Image, circ_1024: Image.Image, out_path: str):
    sheet = Image.new("RGBA", (1160, 560), (24, 29, 36, 255))
    d = ImageDraw.Draw(sheet)
    # Right half light sky-paper backdrop
    d.rectangle([580, 0, 1160, 560], fill=(235, 241, 245, 255))

    # Build Android 108dp adaptive composite on #FFFFFF background
    full108 = Image.new("RGBA", (432, 432), (255, 255, 255, 255))
    full108.alpha_composite(and_fg)
    crop72 = full108.crop((72, 72, 360, 360))

    # Pixel circle (72dp adaptive crop)
    px_circ = crop72.resize((126, 126), Image.Resampling.LANCZOS)
    cm = Image.new("L", (252, 252), 0)
    ImageDraw.Draw(cm).ellipse([0, 0, 251, 251], fill=255)
    px_circ.putalpha(cm.resize((126, 126), Image.Resampling.LANCZOS))

    # Android squircle (72dp adaptive crop)
    px_sq = crop72.resize((126, 126), Image.Resampling.LANCZOS)
    px_sq.putalpha(squircle_mask(126, 34))

    # Tight circular fallback emblem
    tight = circ_1024.resize((126, 126), Image.Resampling.LANCZOS)

    for ox in (0, 580):
        sheet.alpha_composite(mac_1024.resize((290, 290), Image.Resampling.LANCZOS), (ox + 48, 60))
        for i, sz in enumerate([96, 64, 40, 24]):
            sheet.alpha_composite(mac_1024.resize((sz, sz), Image.Resampling.LANCZOS), (ox + 382, 68 + i * 72))
        sheet.alpha_composite(px_circ, (ox + 56, 392))
        sheet.alpha_composite(px_sq, (ox + 214, 392))
        sheet.alpha_composite(tight, (ox + 372, 392))

    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    sheet.convert("RGB").save(out_path, "PNG")


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_SRC
    preview = sys.argv[2] if len(sys.argv) > 2 else ""

    sq_1024, circ_1024 = clean_and_center_emblem(src, 1024)
    # Persist canonical cleaned master inside clients/assets/ so future rebuilds are self-contained
    if os.path.abspath(src) != os.path.abspath(DEFAULT_SRC):
        sq_1024.convert("RGB").save(DEFAULT_SRC, "PNG", optimize=True)

    mac_1024 = make_macos_icon_1024(circ_1024)
    build_icns(mac_1024, MAC_ICNS)

    # Save crisp 512x512 transparent-exterior medallion for macOS SwiftUI UI
    circ_1024.resize((512, 512), Image.Resampling.LANCZOS).save(MAC_EMBLEM, "PNG", optimize=True)

    and_fg = build_android_assets(sq_1024, circ_1024)
    if preview:
        build_preview_sheet(mac_1024, and_fg, circ_1024, preview)

    for p in (MAC_ICNS, MAC_EMBLEM,
              os.path.join(AND_RES, "drawable-nodpi", "ic_launcher_foreground_img.png"),
              os.path.join(AND_RES, "drawable-nodpi", "veil_emblem.png")):
        print(f"  {os.path.relpath(p, ROOT)}: {os.path.getsize(p)/1024:.1f} KB")
    print("OK")


if __name__ == "__main__":
    main()
