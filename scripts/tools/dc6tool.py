#!/usr/bin/env python3
"""dc6tool.py - Diablo II DC6 <-> PNG converter with palette quantization and MPQ support.

Workflow:
  1. Export DC6 frames to RGBA PNG (composite canvas at game coordinates)
  2. Edit/inpaint in GIMP (AI fills gaps between frames)
  3. Import PNG back to DC6 (quantizes to nearest D2 palette color)

Usage:
  dc6tool.py export <dc6_or_mpq> [--file PATH] [--palette ACT1] [--output DIR] [--frame N]
  dc6tool.py import <png> --output FILE.dc6 [--palette ACT1]
  dc6tool.py list <mpq> [--filter PATTERN]

Palettes: ACT1 ACT2 ACT3 ACT4 ACT5 Units (from D2 pal.dat files)
"""

from __future__ import annotations

import argparse
import json
import os
import struct
import subprocess
import sys
import tempfile
from fnmatch import fnmatch
from pathlib import Path

from PIL import Image

# ═══════════════════════════════════════════════════════════════════════════
# DC6 Format
# ═══════════════════════════════════════════════════════════════════════════

def read_dc6(path: str) -> dict:
    """Read a DC6 file, preserving all header fields for round-trip fidelity."""
    with open(path, "rb") as f:
        data = f.read()

    version, flags, encoding = struct.unpack_from("<III", data, 0)
    termination = data[12:16]
    directions, frames_per_dir = struct.unpack_from("<II", data, 16)
    num_frames = directions * frames_per_dir

    frame_offsets = []
    for i in range(num_frames):
        off = struct.unpack_from("<I", data, 24 + i * 4)[0]
        frame_offsets.append(off)

    frames = []
    for off in frame_offsets:
        flip, w, h, ox, oy, unk, nxt, length = struct.unpack_from("<IIIiiIII", data, off)
        rle_start = off + 32
        rle_data = data[rle_start:rle_start + length - 3]  # exclude EE EE EE terminator
        pixels = decode_rle(rle_data, w, h)
        frames.append({
            "width": w, "height": h,
            "offset_x": ox, "offset_y": oy,
            "flip": flip, "unknown": unk, "next_block": nxt,
            "pixels": pixels,
        })

    return {
        "version": version, "flags": flags, "encoding": encoding,
        "termination": termination,
        "directions": directions, "frames_per_dir": frames_per_dir,
        "num_frames": num_frames, "frames": frames,
    }


def decode_rle(rle_data: bytes, width: int, height: int) -> list[list[int]]:
    """Decode DC6 RLE to 2D pixel array. Rows stored bottom-to-top, output top-to-bottom.

    DC6 RLE per scanline:
      byte == 0x80 -> end of scanline (remaining pixels are transparent)
      byte >  0x80 -> skip (byte - 0x80) transparent pixels
      byte <  0x80 -> copy next 'byte' literal palette indices
    """
    rows = []
    pos = 0
    for _ in range(height):
        row = []
        while pos < len(rle_data):
            b = rle_data[pos]; pos += 1
            if b == 0x80:
                # End of scanline — pad remaining with transparent
                break
            elif b > 0x80:
                row.extend([0] * (b - 0x80))
            else:
                for _ in range(b):
                    row.append(rle_data[pos] if pos < len(rle_data) else 0)
                    pos += 1
        # Pad to full width with transparent
        while len(row) < width:
            row.append(0)
        rows.append(row[:width])
    rows.reverse()
    return rows


def encode_row_rle(row: list[int]) -> bytes:
    """Encode one row of palette indices to DC6 RLE. Ends with 0x80 scanline terminator."""
    data = bytearray()
    i = 0
    width = len(row)
    while i < width:
        if row[i] == 0:
            count = 0
            while i < width and row[i] == 0 and count < 127:
                count += 1; i += 1
            data.append(0x80 + count)
        else:
            start = i
            while i < width and row[i] != 0 and (i - start) < 127:
                i += 1
            count = i - start
            data.append(count)
            data.extend(row[start:i])
    # Scanline terminator
    data.append(0x80)
    return bytes(data)


def encode_frame_from_pixels(pixels: list[list[int]]) -> bytes:
    """Encode 2D pixel array (top-to-bottom) to DC6 RLE (bottom-to-top)."""
    data = bytearray()
    for row in reversed(pixels):
        data.extend(encode_row_rle(row))
    return bytes(data)


def build_dc6(frame_data: list[dict], header: dict | None = None) -> bytes:
    """Build a DC6 file from frame data with metadata.

    frame_data: list of dicts with keys: pixels, offset_x, offset_y, flip, unknown, next_block
    header: dict with version, flags, encoding, termination, directions, frames_per_dir
    """
    if header is None:
        header = {
            "version": 6, "flags": 1, "encoding": 0,
            "termination": b"\xee\xee\xee\xee",
            "directions": 1, "frames_per_dir": len(frame_data),
        }

    num_frames = len(frame_data)
    HEADER_SIZE = 24
    POINTER_TABLE_SIZE = num_frames * 4
    FRAME_HEADER_SIZE = 32
    TERMINATOR = b"\xee\xee\xee"

    encoded_frames = [encode_frame_from_pixels(fd["pixels"]) for fd in frame_data]

    frame_offsets = []
    current_offset = HEADER_SIZE + POINTER_TABLE_SIZE
    for rle in encoded_frames:
        frame_offsets.append(current_offset)
        current_offset += FRAME_HEADER_SIZE + len(rle) + len(TERMINATOR)

    out = bytearray()
    out += struct.pack("<III", header["version"], header["flags"], header["encoding"])
    out += header["termination"]
    out += struct.pack("<II", header["directions"], header["frames_per_dir"])

    for off in frame_offsets:
        out += struct.pack("<I", off)

    for i, (rle, fd) in enumerate(zip(encoded_frames, frame_data)):
        h = len(fd["pixels"])
        w = len(fd["pixels"][0]) if h > 0 else 0
        length = len(rle) + len(TERMINATOR)
        out += struct.pack("<IIIiiIII",
                           fd.get("flip", 0), w, h,
                           fd.get("offset_x", 0), fd.get("offset_y", 0),
                           fd.get("unknown", 0), fd.get("next_block", 0),
                           length)
        out += rle
        out += TERMINATOR

    return bytes(out)


# ═══════════════════════════════════════════════════════════════════════════
# Palette I/O
# ═══════════════════════════════════════════════════════════════════════════

DEFAULT_PALETTE_DIR = r"C:\tmp\d2_palettes\data\global\palette"

PALETTE_NAMES = {
    "ACT1": "ACT1", "ACT2": "ACT2", "ACT3": "ACT3",
    "ACT4": "ACT4", "ACT5": "ACT5", "Units": "Units",
}


def find_palette_path(name_or_path: str) -> str:
    """Resolve a palette name (ACT1, etc.) or file path to an actual path."""
    if os.path.isfile(name_or_path):
        return name_or_path
    key = name_or_path.upper()
    for name, subdir in PALETTE_NAMES.items():
        if key == name.upper():
            path = os.path.join(DEFAULT_PALETTE_DIR, subdir, "pal.dat")
            if os.path.exists(path):
                return path
    raise FileNotFoundError(f"Palette not found: {name_or_path}\n"
                            f"  Known palettes: {', '.join(PALETTE_NAMES)}\n"
                            f"  Palette dir: {DEFAULT_PALETTE_DIR}")


def load_palette(name_or_path: str) -> list[tuple[int, int, int]]:
    """Load a D2 palette. Returns 256 (R, G, B) tuples. D2 pal.dat stores BGR."""
    path = find_palette_path(name_or_path)
    with open(path, "rb") as f:
        data = f.read(768)
    if len(data) != 768:
        raise ValueError(f"Palette file {path} is {len(data)} bytes, expected 768")
    palette = []
    for i in range(256):
        b, g, r = data[i * 3], data[i * 3 + 1], data[i * 3 + 2]
        palette.append((r, g, b))
    return palette


def quantize_to_palette(r: int, g: int, b: int,
                        palette: list[tuple[int, int, int]],
                        cache: dict) -> int:
    """Find nearest palette color index (skip index 0 = transparent)."""
    key = (r, g, b)
    if key in cache:
        return cache[key]
    best_idx = 1
    best_dist = float("inf")
    for idx in range(1, 256):
        pr, pg, pb = palette[idx]
        dist = (r - pr) ** 2 + (g - pg) ** 2 + (b - pb) ** 2
        if dist < best_dist:
            best_dist = dist
            best_idx = idx
            if dist == 0:
                break
    cache[key] = best_idx
    return best_idx


# ═══════════════════════════════════════════════════════════════════════════
# PNG Export
# ═══════════════════════════════════════════════════════════════════════════

def _frame_to_rgba(frame: dict, palette: list, transparent_index: int = -1) -> Image.Image:
    """Convert a DC6 frame to an RGBA PIL Image.

    By default all palette indices are rendered opaque (index 0 = black).
    Set transparent_index=0 to make index 0 transparent (for compositing).
    """
    w, h = frame["width"], frame["height"]
    img = Image.new("RGBA", (w, h), (0, 0, 0, 255))
    for y in range(h):
        for x in range(w):
            idx = frame["pixels"][y][x]
            if idx == transparent_index:
                img.putpixel((x, y), (0, 0, 0, 0))
            else:
                r, g, b = palette[idx]
                img.putpixel((x, y), (r, g, b, 255))
    return img


def export_dc6_to_png(dc6: dict, palette: list, output_dir: str,
                      basename: str, single_frame: int | None = None):
    """Export DC6 frames to individual RGBA PNGs + composite + JSON sidecar."""
    frames = dc6["frames"]
    os.makedirs(output_dir, exist_ok=True)

    if single_frame is not None:
        if single_frame < 0 or single_frame >= len(frames):
            raise ValueError(f"Frame {single_frame} out of range (0-{len(frames) - 1})")
        frame = frames[single_frame]
        img = _frame_to_rgba(frame, palette)
        png_path = os.path.join(output_dir, f"{basename}_F{single_frame:02d}.png")
        img.save(png_path)
        print(f"  Exported frame {single_frame}: {frame['width']}x{frame['height']} -> {png_path}")
        return

    # Always export individual frames first
    frame_images = []
    for i, frame in enumerate(frames):
        img = _frame_to_rgba(frame, palette)
        png_path = os.path.join(output_dir, f"{basename}_F{i:02d}.png")
        img.save(png_path)
        frame_images.append(img)
        print(f"  F{i:02d}: {frame['width']}x{frame['height']} -> {os.path.basename(png_path)}")

    # Build composite: horizontal strip with 2px gaps between frames
    GAP = 2
    total_w = sum(f["width"] for f in frames) + GAP * (len(frames) - 1)
    max_h = max(f["height"] for f in frames)

    img = Image.new("RGBA", (total_w, max_h), (0, 0, 0, 0))
    frame_positions = []
    cx = 0
    for i, (frame, fimg) in enumerate(zip(frames, frame_images)):
        img.paste(fimg, (cx, 0))
        frame_positions.append((cx, 0))
        cx += frame["width"] + GAP

    # Save composite PNG
    png_path = os.path.join(output_dir, f"{basename}.png")
    img.save(png_path)
    print(f"  Exported composite: {total_w}x{max_h} -> {png_path}")

    # Save JSON sidecar
    sidecar = {
        "source": basename + ".dc6",
        "palette": "ACT1",
        "dc6_header": {
            "version": dc6["version"],
            "flags": dc6["flags"],
            "encoding": dc6["encoding"],
            "termination": dc6["termination"].hex(),
            "directions": dc6["directions"],
            "frames_per_dir": dc6["frames_per_dir"],
        },
        "canvas": {
            "width": total_w,
            "height": max_h,
        },
        "frames": [],
    }
    for i, (frame, (cx, cy)) in enumerate(zip(frames, frame_positions)):
        sidecar["frames"].append({
            "index": i,
            "width": frame["width"],
            "height": frame["height"],
            "offset_x": frame["offset_x"],
            "offset_y": frame["offset_y"],
            "flip": frame.get("flip", 0),
            "unknown": frame.get("unknown", 0),
            "next_block": frame.get("next_block", 0),
            "canvas_x": cx,
            "canvas_y": cy,
        })

    json_path = os.path.join(output_dir, f"{basename}_meta.json")
    with open(json_path, "w") as f:
        json.dump(sidecar, f, indent=2)
    print(f"  Metadata: {json_path}")
    print(f"  {len(frames)} frames exported")


# ═══════════════════════════════════════════════════════════════════════════
# PNG Import
# ═══════════════════════════════════════════════════════════════════════════

def import_png_to_dc6(png_path: str, palette: list, output_path: str,
                      meta_path: str | None = None):
    """Import RGBA PNG back to DC6, quantizing to nearest palette color."""
    # Find sidecar JSON
    if meta_path is None:
        base = os.path.splitext(png_path)[0]
        meta_path = base + "_meta.json"
    if not os.path.exists(meta_path):
        raise FileNotFoundError(f"Sidecar JSON not found: {meta_path}")

    with open(meta_path, "r") as f:
        sidecar = json.load(f)

    img = Image.open(png_path).convert("RGBA")
    cache = {}
    frame_data = []

    for fmeta in sidecar["frames"]:
        cx, cy = fmeta["canvas_x"], fmeta["canvas_y"]
        w, h = fmeta["width"], fmeta["height"]

        # Crop frame region from canvas
        region = img.crop((cx, cy, cx + w, cy + h))

        # Quantize pixels
        pixels = []
        for y in range(h):
            row = []
            for x in range(w):
                r, g, b, a = region.getpixel((x, y))
                if a < 128:
                    row.append(0)  # transparent
                else:
                    row.append(quantize_to_palette(r, g, b, palette, cache))
            pixels.append(row)

        frame_data.append({
            "pixels": pixels,
            "offset_x": fmeta.get("offset_x", 0),
            "offset_y": fmeta.get("offset_y", 0),
            "flip": fmeta.get("flip", 0),
            "unknown": fmeta.get("unknown", 0),
            "next_block": fmeta.get("next_block", 0),
        })

    # Reconstruct DC6 header
    hdr_meta = sidecar.get("dc6_header", {})
    header = {
        "version": hdr_meta.get("version", 6),
        "flags": hdr_meta.get("flags", 1),
        "encoding": hdr_meta.get("encoding", 0),
        "termination": bytes.fromhex(hdr_meta.get("termination", "eeeeeeee")),
        "directions": hdr_meta.get("directions", 1),
        "frames_per_dir": hdr_meta.get("frames_per_dir", len(frame_data)),
    }

    dc6_bytes = build_dc6(frame_data, header)
    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    with open(output_path, "wb") as f:
        f.write(dc6_bytes)

    print(f"  Imported {len(frame_data)} frames -> {output_path}")
    print(f"  DC6 size: {len(dc6_bytes)} bytes")
    print(f"  Quantization cache: {len(cache)} unique colors mapped")


# ═══════════════════════════════════════════════════════════════════════════
# MPQ Integration
# ═══════════════════════════════════════════════════════════════════════════

MPQCLI_PATHS = [
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "mpqcli.exe"),
    r"C:\tmp\mpqcli.exe",
]


def find_mpqcli() -> str | None:
    for p in MPQCLI_PATHS:
        if os.path.exists(p):
            return p
    return None


def mpqcli_list(mpq_path: str, pattern: str | None = None) -> list[str]:
    """List files in an MPQ archive, optionally filtered by glob pattern."""
    mpqcli = find_mpqcli()
    if not mpqcli:
        raise FileNotFoundError("mpqcli.exe not found")
    result = subprocess.run([mpqcli, "list", mpq_path],
                            capture_output=True, text=True)
    lines = [l.strip() for l in result.stdout.splitlines() if l.strip()]
    if pattern:
        lines = [l for l in lines if fnmatch(l.lower(), pattern.lower())]
    return lines


def mpqcli_extract(mpq_path: str, file_path: str, output_dir: str) -> str:
    """Extract a single file from an MPQ. Returns the extracted file path."""
    mpqcli = find_mpqcli()
    if not mpqcli:
        raise FileNotFoundError("mpqcli.exe not found")
    result = subprocess.run(
        [mpqcli, "extract", mpq_path, "-f", file_path, "-o", output_dir, "-k"],
        capture_output=True, text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(f"mpqcli extract failed: {result.stderr}")
    # Find extracted file
    extracted = os.path.join(output_dir, file_path.replace("\\", os.sep))
    if os.path.exists(extracted):
        return extracted
    # Try case-insensitive search
    for root, dirs, files in os.walk(output_dir):
        for f in files:
            if f.lower() == os.path.basename(file_path).lower():
                return os.path.join(root, f)
    raise FileNotFoundError(f"Extracted file not found: {file_path}")


# ═══════════════════════════════════════════════════════════════════════════
# CLI
# ═══════════════════════════════════════════════════════════════════════════

def cmd_export(args):
    """Handle the 'export' subcommand."""
    source = args.source
    palette = load_palette(args.palette)
    output_dir = args.output or "."

    # Determine if source is MPQ or DC6
    if source.lower().endswith(".mpq"):
        if not args.file:
            print("ERROR: --file required when exporting from MPQ")
            return 1
        print(f"Extracting from MPQ: {args.file}")
        with tempfile.TemporaryDirectory() as tmpdir:
            dc6_path = mpqcli_extract(source, args.file, tmpdir)
            dc6 = read_dc6(dc6_path)
            basename = Path(args.file).stem
            export_dc6_to_png(dc6, palette, output_dir, basename, args.frame)
    else:
        dc6 = read_dc6(source)
        basename = Path(source).stem
        export_dc6_to_png(dc6, palette, output_dir, basename, args.frame)
    return 0


def cmd_import(args):
    """Handle the 'import' subcommand."""
    palette = load_palette(args.palette)
    if not args.output:
        print("ERROR: --output required for import")
        return 1
    import_png_to_dc6(args.source, palette, args.output, args.meta)
    return 0


def cmd_list(args):
    """Handle the 'list' subcommand."""
    files = mpqcli_list(args.source, args.filter)
    for f in files:
        print(f)
    print(f"\n{len(files)} files")
    return 0


def main():
    parser = argparse.ArgumentParser(
        description="DC6 <-> PNG converter with D2 palette support",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # Export
    p_export = sub.add_parser("export", help="Export DC6 to RGBA PNG")
    p_export.add_argument("source", help="DC6 file or MPQ archive path")
    p_export.add_argument("--file", "-f", help="File path within MPQ (required for MPQ source)")
    p_export.add_argument("--palette", "-p", default="ACT1", help="Palette name or path (default: ACT1)")
    p_export.add_argument("--output", "-o", help="Output directory (default: current)")
    p_export.add_argument("--frame", "-n", type=int, default=None, help="Export single frame index")

    # Import
    p_import = sub.add_parser("import", help="Import PNG to DC6 (quantize to palette)")
    p_import.add_argument("source", help="PNG file path")
    p_import.add_argument("--output", "-o", required=True, help="Output DC6 file path")
    p_import.add_argument("--palette", "-p", default="ACT1", help="Palette name or path (default: ACT1)")
    p_import.add_argument("--meta", "-m", help="JSON sidecar path (default: auto-detect)")

    # List
    p_list = sub.add_parser("list", help="List DC6 files in MPQ")
    p_list.add_argument("source", help="MPQ archive path")
    p_list.add_argument("--filter", default="*.dc6", help="Glob filter (default: *.dc6)")

    args = parser.parse_args()
    if args.command == "export":
        return cmd_export(args)
    elif args.command == "import":
        return cmd_import(args)
    elif args.command == "list":
        return cmd_list(args)


if __name__ == "__main__":
    sys.exit(main() or 0)
