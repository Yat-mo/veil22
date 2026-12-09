#!/usr/bin/env python3
"""Generate macOS AppIcon.icns, macOS circular emblem.png, Android Adaptive Icon
foreground PNG, and a visual inspection contact sheet from the borderless manga
brand illustration (clients/assets/brand_source.png)."""

import argparse
import os
import subprocess
import tempfile
import numpy as np
from PIL import Image, ImageDraw, ImageFilter

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DEFAULT_SRC = os.path.join(ROOT, "clients", "assets", "brand_source.png")
MAC_ICNS = os.path.join(ROOT, "clients", "macos", "AppIcon.icns")
MAC_EMBLEM = os.path.join(ROOT, "clients", "macos", "emblem.png")
AND_RES = os.path.join(ROOT, "clients", "android", "res")


def clean_master(src_path: str, out_size: int = 1024) -> Image.Image:
    """Clean near-white JPEG background dust to pure #FFFFFF while keeping 1:1
    aspect ratio, subtle face linework, light-blue sky/hairpin, and torch flame intact."""
    im = Image.open(src_path).convert("RGB")
    if im.size != (out_size, out_size):
        side = max(im.width, im.height)
        sq = Image.new("RGB", (side, side), (255, 255, 255))
        sq.paste(im, ((side - im.width) // 2, (side - im.height) // 2))
        im = sq.resize((out_size, out_size), Image.Resampling.LANCZOS)

    arr = np.array(im, dtype=np.float32)
    cmin = arr.min(axis=2)
    chroma = arr.max(axis=2) - cmin

    # Snap neutral near-white background (>=244) to exact #FFFFFF; softly ramp [236..244)
    # to eliminate faint JPEG ringing dust without touching sky blue or warm torch highlights.
    neutral_bg = (chroma <= 10.0) & (cmin >= 244.0)
    arr[neutral_bg] = 255.0

    ramp = (chroma <= 10.0) & (cmin >= 236.0) & (cmin < 244.0)
    t = (cmin[ramp] - 236.0) / 8.0
    for ch in range(3):
        arr[ramp, ch] = arr[ramp, ch] * (1.0 - t) + 255.0 * t

    return Image.fromarray(np.clip(np.round(arr), 0, 255).astype(np.uint8), mode="RGB")


def frame_art(
    master_rgb: Image.Image,
    out_size: int,
    zoom: float = 1.0,
    center_xy: tuple[float, float] | None = None,
) -> Image.Image:
    """Scale master artwork uniformly (no stretching) centered around center_xy."""
    w, h = master_rgb.size
    if center_xy is None:
        arr = np.array(master_rgb)
        vis = np.any(arr < 248, axis=2)
        ys, xs = np.where(vis)
        if len(xs):
            # Blend bbox center with canvas center to balance the implied circular arc
            # and horizontal visual weight of the girl's hair vs. wall cracks.
            bx = (xs.min() + xs.max()) / 2.0
            by = (ys.min() + ys.max()) / 2.0
            center_xy = (0.75 * bx + 0.25 * (w - 1) / 2.0, 0.75 * by + 0.25 * (h - 1) / 2.0)
        else:
            center_xy = ((w - 1) / 2.0, (h - 1) / 2.0)

    pad = w // 2
    padded = Image.new("RGB", (w + 2 * pad, h + 2 * pad), (255, 255, 255))
    padded.paste(master_rgb, (pad, pad))

    side = w / zoom
    cx = center_xy[0] + pad
    cy = center_xy[1] + pad
    box = (cx - side / 2.0, cy - side / 2.0, cx + side / 2.0, cy + side / 2.0)
    return padded.resize((out_size, out_size), Image.Resampling.LANCZOS, box=box)


def apple_squircle_mask(size: int, n: float = 4.8, oversample: int = 2) -> Image.Image:
    """Anti-aliased continuous superellipse mask matching Apple macOS icon curvature."""
    s = size * oversample
    coords = np.linspace(-1.0, 1.0, s, dtype=np.float32)
    yy, xx = np.meshgrid(coords, coords, indexing="ij")
    d = (np.abs(xx) ** n + np.abs(yy) ** n) ** (1.0 / n)
    aa = 1.5 / (s / 2.0)
    alpha = np.clip((1.0 - d) / aa + 0.5, 0.0, 1.0)
    mask = Image.fromarray(np.round(alpha * 255).astype(np.uint8), mode="L")
    return mask.resize((size, size), Image.Resampling.LANCZOS)


def circle_mask(size: int, inset: float = 0.0, oversample: int = 2) -> Image.Image:
    s = size * oversample
    ins = inset * oversample
    mask = Image.new("L", (s, s), 0)
    ImageDraw.Draw(mask).ellipse([ins, ins, s - 1 - ins, s - 1 - ins], fill=255)
    return mask.resize((size, size), Image.Resampling.LANCZOS)


def make_macos_icon_1024(master_rgb: Image.Image) -> Image.Image:
    """Apple HIG macOS app icon: 824x824 pure-white continuous squircle centered inside
    1024x1024, framing the borderless illustration with balanced margins, hairline rim
    (readable on bright Finder/desktop surfaces), and soft Dock drop shadow."""
    canvas = Image.new("RGBA", (1024, 1024), (0, 0, 0, 0))
    body_size = 824
    offset = (1024 - body_size) // 2

    body = frame_art(master_rgb, body_size, zoom=1.04).convert("RGBA")
    mask = apple_squircle_mask(body_size, n=4.8)

    # Subtle 3px cool-ink perimeter rim along the exact continuous squircle curve
    rim_w = 3
    inner = apple_squircle_mask(body_size - rim_w * 2, n=4.8)
    outer_a = np.array(mask, dtype=np.int16)
    inner_pad = np.zeros_like(outer_a)
    inner_pad[rim_w:-rim_w, rim_w:-rim_w] = np.array(inner, dtype=np.int16)
    edge = np.clip(outer_a - inner_pad, 0, 255).astype(np.float32)
    rim = Image.new("RGBA", (body_size, body_size), (24, 30, 38, 255))
    rim.putalpha(Image.fromarray(np.round(edge * (42.0 / 255.0)).astype(np.uint8), mode="L"))
    body.alpha_composite(rim)
    body.putalpha(mask)

    # Soft ambient Dock shadow
    shadow = Image.new("RGBA", (1024, 1024), (0, 0, 0, 0))
    sh = Image.new("RGBA", (body_size, body_size), (10, 18, 26, 255))
    sh.putalpha(mask.point(lambda p: int(round(p * 0.28))))
    shadow.paste(sh, (offset, offset + 18))
    shadow = shadow.filter(ImageFilter.GaussianBlur(radius=22))

    canvas.alpha_composite(shadow)
    canvas.alpha_composite(body, (offset, offset))
    return canvas


def make_circular_emblem(master_rgb: Image.Image, size: int = 512, zoom: float = 1.135) -> Image.Image:
    """High-DPI circular medallion (opaque #FFFFFF interior, transparent corners).
    Zoomed so the lower-left shoulder/backpack arc kisses the circular edge cleanly."""
    art = frame_art(master_rgb, size, zoom=zoom).convert("RGBA")
    art.putalpha(circle_mask(size, inset=0.5))
    return art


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
            icon = mac_1024.resize((sz, sz), Image.Resampling.LANCZOS)
            if sz <= 64:
                # Subtle optical crispness for small Finder / Spotlight icons without sharpening alpha
                rgb = icon.convert("RGB").filter(
                    ImageFilter.UnsharpMask(radius=0.55, percent=45, threshold=2)
                )
                a = icon.getchannel("A")
                icon = rgb.convert("RGBA")
                icon.putalpha(a)
            icon.save(os.path.join(iconset, fname), "PNG", optimize=True)
        subprocess.run(["iconutil", "-c", "icns", iconset, "-o", out_icns], check=True)


def build_android_adaptive_fg(master_rgb: Image.Image, legacy_mipmaps: bool = False) -> Image.Image:
    """Android 8+ (minSdk 26) Adaptive Icon foreground layer (432x432 = 108dp @ xxxhdpi).
    Paired with pure-white #FFFFFFFF ic_launcher_background.xml.

    The 1024px borderless canvas is sized to 326px (1.132x of the 288px / 72dp visible
    window) so the implied lower shoulder arc meets Pixel's 72dp circle mask edge-to-edge,
    while key focal elements stay well inside Android's 66dp (r=33dp) inner safe zone:
    torch flame <= 25.5dp, star hairpin <= 25.3dp, Statue of Liberty <= 32.8dp.
    """
    nodpi = os.path.join(AND_RES, "drawable-nodpi")
    os.makedirs(nodpi, exist_ok=True)

    fg = Image.new("RGBA", (432, 432), (0, 0, 0, 0))
    fg_sz = 326
    art = frame_art(master_rgb, fg_sz, zoom=1.0).convert("RGBA")
    # Keep a generous solid #FFFFFF disc (78dp diam = 312px) with transparent exterior
    # so there is no hard rectangular edge during launcher parallax and PNG stays compact.
    art.putalpha(circle_mask(fg_sz, inset=1.0))
    off = (432 - fg_sz) // 2
    fg.alpha_composite(art, (off, off))
    fg_path = os.path.join(nodpi, "ic_launcher_foreground_img.png")
    fg.save(fg_path, "PNG", optimize=True)

    if legacy_mipmaps:
        circ_1024 = make_circular_emblem(master_rgb, 1024)
        sq_1024 = frame_art(master_rgb, 1024, zoom=1.04).convert("RGBA")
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
            sq.putalpha(apple_squircle_mask(sz, n=4.5))
            sq.save(os.path.join(dpath, "ic_launcher.png"), "PNG", optimize=True)
            circ_1024.resize((sz, sz), Image.Resampling.LANCZOS).save(
                os.path.join(dpath, "ic_launcher_round.png"), "PNG", optimize=True
            )
    return fg


def build_preview_sheet(
    mac_1024: Image.Image,
    and_fg: Image.Image,
    emblem_512: Image.Image,
    out_path: str,
):
    """Render side-by-side Dark + Light visual verification sheet covering macOS Dock/Finder
    sizes, macOS circular EmblemBadge (bordered), and Android adaptive masks."""
    sheet = Image.new("RGBA", (1280, 620), (26, 31, 38, 255))
    d = ImageDraw.Draw(sheet)
    d.rectangle([640, 0, 1280, 620], fill=(241, 245, 249, 255))

    # Composite Android 108dp adaptive icon on #FFFFFF background -> crop 72dp window (72..360)
    full108 = Image.new("RGBA", (432, 432), (255, 255, 255, 255))
    full108.alpha_composite(and_fg)
    crop72 = full108.crop((72, 72, 360, 360))

    # 1. Pixel circle (72dp)
    px_circ = crop72.resize((132, 132), Image.Resampling.LANCZOS)
    px_circ.putalpha(circle_mask(132))

    # 2. Android squircle (Samsung/MIUI style)
    px_sq = crop72.resize((132, 132), Image.Resampling.LANCZOS)
    px_sq.putalpha(apple_squircle_mask(132, n=4.2))

    # 3. Android rounded square
    px_rsq = crop72.resize((132, 132), Image.Resampling.LANCZOS)
    rm = Image.new("L", (264, 264), 0)
    ImageDraw.Draw(rm).rounded_rectangle([0, 0, 263, 263], radius=58, fill=255)
    px_rsq.putalpha(rm.resize((132, 132), Image.Resampling.LANCZOS))

    # 4. Android splash safe circle check (60dp inside 108dp = 240px centered)
    crop60 = full108.crop((96, 96, 336, 336)).resize((100, 100), Image.Resampling.LANCZOS)
    crop60.putalpha(circle_mask(100))

    for ox, is_light in ((0, False), (640, True)):
        fg_txt = (45, 55, 72) if is_light else (195, 204, 218)
        border_col = (203, 213, 225, 255) if is_light else (72, 80, 96, 255)

        d.text((ox + 40, 18), "macOS AppIcon.icns (squircle + Dock/Finder sizes)", fill=fg_txt)
        sheet.alpha_composite(mac_1024.resize((280, 280), Image.Resampling.LANCZOS), (ox + 34, 44))

        # Downscaled sizes with same small-size optical crispness as build_icns
        y_cur = 52
        for sz in (96, 64, 32, 16):
            ic = mac_1024.resize((sz, sz), Image.Resampling.LANCZOS)
            if sz <= 64:
                rgb = ic.convert("RGB").filter(
                    ImageFilter.UnsharpMask(radius=0.55, percent=45, threshold=2)
                )
                a = ic.getchannel("A")
                ic = rgb.convert("RGBA")
                ic.putalpha(a)
            sheet.alpha_composite(ic, (ox + 344, y_cur))
            d.text((ox + 354 + max(sz, 32), y_cur + max(0, sz // 2 - 6)), f"{sz}px", fill=fg_txt)
            y_cur += sz + 18

        # macOS in-app circular EmblemBadge (with hairline border)
        d.text((ox + 478, 48), "EmblemBadge", fill=fg_txt)
        for by, bsz in ((76, 96), (192, 56), (266, 28), (306, 22)):
            emb = emblem_512.resize((bsz, bsz), Image.Resampling.LANCZOS)
            sheet.alpha_composite(emb, (ox + 480, by))
            d.ellipse([ox + 480, by, ox + 480 + bsz - 1, by + bsz - 1], outline=border_col, width=1)
            d.text((ox + 488 + bsz, by + max(0, bsz // 2 - 6)), f"{bsz}pt", fill=fg_txt)

        # Android adaptive icon masks
        d.text((ox + 40, 360), "Android Adaptive Icon (Pixel circle / squircle / round-sq / 60dp splash)", fill=fg_txt)
        sheet.alpha_composite(px_circ, (ox + 40, 392))
        d.text((ox + 72, 534), "Circle (72dp)", fill=fg_txt)

        sheet.alpha_composite(px_sq, (ox + 194, 392))
        d.text((ox + 230, 534), "Squircle", fill=fg_txt)

        sheet.alpha_composite(px_rsq, (ox + 348, 392))
        d.text((ox + 378, 534), "Round Sq", fill=fg_txt)

        sheet.alpha_composite(crop60, (ox + 504, 408))
        d.text((ox + 516, 520), "60dp Splash", fill=fg_txt)

        # Android 56dp Settings identity logo with 1dp outlineVariant ring
        ring_col = (191, 200, 202, 255) if is_light else (63, 72, 74, 255)
        st = px_circ.resize((56, 56), Image.Resampling.LANCZOS)
        sheet.alpha_composite(st, (ox + 40, 556))
        d.ellipse([ox + 40, 556, ox + 95, 611], outline=ring_col, width=1)
        d.text((ox + 108, 578), "Android Settings 56dp (+1dp outlineVariant)", fill=fg_txt)

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    sheet.convert("RGB").save(out_path, "PNG")


def main():
    parser = argparse.ArgumentParser(description="Generate Veil22 macOS & Android icon assets.")
    parser.add_argument("src", nargs="?", default=DEFAULT_SRC, help="Path to source 1024x1024 illustration")
    parser.add_argument("preview", nargs="?", default="", help="Optional path to save preview contact sheet PNG")
    parser.add_argument("--legacy-mipmaps", action="store_true", help="Also generate legacy pre-API-26 mipmap PNGs")
    args = parser.parse_args()

    is_external = os.path.abspath(args.src) != os.path.abspath(DEFAULT_SRC)
    if is_external:
        master = clean_master(args.src, 1024)
        master.save(DEFAULT_SRC, "PNG", optimize=True)
    else:
        master = Image.open(DEFAULT_SRC).convert("RGB")

    mac_1024 = make_macos_icon_1024(master)
    build_icns(mac_1024, MAC_ICNS)

    emblem_512 = make_circular_emblem(master, 512)
    emblem_512.save(MAC_EMBLEM, "PNG", optimize=True)

    and_fg = build_android_adaptive_fg(master, legacy_mipmaps=args.legacy_mipmaps)

    if args.preview:
        build_preview_sheet(mac_1024, and_fg, emblem_512, args.preview)

    for p in (
        DEFAULT_SRC,
        MAC_ICNS,
        MAC_EMBLEM,
        os.path.join(AND_RES, "drawable-nodpi", "ic_launcher_foreground_img.png"),
    ):
        print(f"  {os.path.relpath(p, ROOT)}: {os.path.getsize(p)/1024:.1f} KB")
    print("OK")


if __name__ == "__main__":
    main()
