"""
build_border_frame.py - Build 1068x600 800BorderFrame.dc6 from SGD2FreeRes panel assets.

Reads the NeoD2MRFancyBorder* DC6 files from SGD2FreeRes.mpq (pre-extracted)
and composites them into the 10-frame 800BorderFrame.dc6 format that D2Client
expects, sized for 214px-wide side panels at 1068x600.

Usage:
    python build_border_frame.py [--assets DIR] [--output PATH]
"""

import struct
import argparse
import os
from pathlib import Path

# ---------------------------------------------------------------------------
# DC6 reader
# ---------------------------------------------------------------------------

def read_dc6(path: str) -> dict:
    """Read a DC6 file and return header + decoded pixel frames."""
    with open(path, "rb") as f:
        data = f.read()

    version, flags, encoding = struct.unpack_from("<III", data, 0)
    term = data[12:16]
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
        rle_data = data[rle_start : rle_start + length - 3]  # exclude EE EE EE terminator
        pixels = decode_rle(rle_data, w, h)
        frames.append({
            "width": w, "height": h, "offset_x": ox, "offset_y": oy,
            "pixels": pixels,
        })

    return {"frames": frames, "num_frames": num_frames}


def decode_rle(rle_data: bytes, width: int, height: int) -> list:
    """Decode DC6 RLE to 2D pixel array (bottom-to-top rows -> top-to-bottom).
    Returns list of rows, each row is list of ints (0=transparent, else palette index).
    """
    rows = []
    pos = 0
    for _ in range(height):
        row = []
        while len(row) < width and pos < len(rle_data):
            b = rle_data[pos]; pos += 1
            if b >= 0x80:
                # Transparent run
                count = b - 0x80
                row.extend([0] * count)
            else:
                # Literal run
                count = b
                for _ in range(count):
                    if pos < len(rle_data):
                        row.append(rle_data[pos]); pos += 1
                    else:
                        row.append(0)
        # Pad if short
        while len(row) < width:
            row.append(0)
        rows.append(row[:width])

    # DC6 stores bottom-to-top, reverse to get top-to-bottom
    rows.reverse()
    return rows


# ---------------------------------------------------------------------------
# Pixel compositing
# ---------------------------------------------------------------------------

def make_canvas(width: int, height: int, fill: int = 0) -> list:
    """Create a 2D pixel array filled with a single color."""
    return [[fill] * width for _ in range(height)]


def blit(canvas: list, src_pixels: list, dst_x: int, dst_y: int,
         canvas_w: int, canvas_h: int):
    """Blit src_pixels onto canvas at (dst_x, dst_y). Skip transparent (0) pixels."""
    src_h = len(src_pixels)
    if src_h == 0:
        return
    src_w = len(src_pixels[0])
    for sy in range(src_h):
        dy = dst_y + sy
        if dy < 0 or dy >= canvas_h:
            continue
        for sx in range(src_w):
            dx = dst_x + sx
            if dx < 0 or dx >= canvas_w:
                continue
            px = src_pixels[sy][sx]
            if px != 0:
                canvas[dy][dx] = px


def tile_blit(canvas: list, src_pixels: list, region_x: int, region_y: int,
              region_w: int, region_h: int, canvas_w: int, canvas_h: int):
    """Tile src_pixels to fill a region on the canvas."""
    if not src_pixels or not src_pixels[0]:
        return
    src_h = len(src_pixels)
    src_w = len(src_pixels[0])
    y = region_y
    while y < region_y + region_h:
        x = region_x
        while x < region_x + region_w:
            blit(canvas, src_pixels, x, y, canvas_w, canvas_h)
            x += src_w
        y += src_h


# ---------------------------------------------------------------------------
# DC6 RLE encoder
# ---------------------------------------------------------------------------

def encode_row_rle(row: list) -> bytes:
    """Encode one row of pixels in DC6 RLE format."""
    data = bytearray()
    i = 0
    width = len(row)
    while i < width:
        # Check for transparent run
        if row[i] == 0:
            count = 0
            while i < width and row[i] == 0 and count < 127:
                count += 1; i += 1
            data.append(0x80 + count)
        else:
            # Literal run
            start = i
            while i < width and row[i] != 0 and (i - start) < 127:
                i += 1
            count = i - start
            data.append(count)
            data.extend(row[start:i])
    return bytes(data)


def encode_frame_from_pixels(pixels: list) -> bytes:
    """Encode a 2D pixel array (top-to-bottom) to DC6 RLE (bottom-to-top)."""
    data = bytearray()
    # DC6 stores rows bottom-to-top
    for row in reversed(pixels):
        data.extend(encode_row_rle(row))
    return bytes(data)


# ---------------------------------------------------------------------------
# DC6 file builder
# ---------------------------------------------------------------------------

def build_dc6(frame_pixels_list: list) -> bytes:
    """Build a complete DC6 file from a list of 2D pixel arrays."""
    num_frames = len(frame_pixels_list)
    HEADER_SIZE = 24
    POINTER_TABLE_SIZE = num_frames * 4
    FRAME_HEADER_SIZE = 32
    TERMINATOR = b"\xee\xee\xee"

    # Encode all frames
    encoded_frames = []
    for pixels in frame_pixels_list:
        rle = encode_frame_from_pixels(pixels)
        encoded_frames.append(rle)

    # Compute offsets
    frame_offsets = []
    current_offset = HEADER_SIZE + POINTER_TABLE_SIZE
    for rle in encoded_frames:
        frame_offsets.append(current_offset)
        current_offset += FRAME_HEADER_SIZE + len(rle) + len(TERMINATOR)

    # Build file
    out = bytearray()
    # Header
    out += struct.pack("<III", 6, 1, 0)  # version, flags, encoding
    out += b"\xee\xee\xee\xee"  # termination
    out += struct.pack("<II", 1, num_frames)  # 1 direction, N frames

    # Frame pointer table
    for off in frame_offsets:
        out += struct.pack("<I", off)

    # Frame data
    for i, (rle, pixels) in enumerate(zip(encoded_frames, frame_pixels_list)):
        h = len(pixels)
        w = len(pixels[0]) if h > 0 else 0
        length = len(rle) + len(TERMINATOR)
        # Frame header
        out += struct.pack("<IIIiiIII", 0, w, h, 0, 0, 0, 0, length)
        out += rle
        out += TERMINATOR

    return bytes(out)


# ---------------------------------------------------------------------------
# Composite border frame from SGD2FreeRes assets
# ---------------------------------------------------------------------------

def load_asset(assets_dir: str, name: str) -> dict:
    """Load a DC6 asset file."""
    path = os.path.join(assets_dir, name)
    if not os.path.exists(path):
        print(f"  WARN: {name} not found, using empty")
        return {"frames": [], "num_frames": 0}
    return read_dc6(path)


def get_all_pixels(dc6: dict) -> list:
    """Concatenate all frames vertically into one pixel array."""
    if not dc6["frames"]:
        return [[0] * 10 for _ in range(10)]
    all_rows = []
    for frame in dc6["frames"]:
        all_rows.extend(frame["pixels"])
    return all_rows


def build_1068_border_frame(assets_dir: str) -> bytes:
    """Build a 800BorderFrame.dc6 sized for 1068x600 using SGD2FreeRes assets.

    The 800BorderFrame has 10 frames:
    F0-F4: LEFT panel border pieces
    F5-F9: RIGHT panel border pieces (mirrored layout)

    For 1068x600, each side panel is 214px wide, viewport is 640x480 centered.
    Left panel: x=0..214, Right panel: x=854..1068
    Viewport: x=214..854, y=60..540
    """
    PANEL_W = 214  # (1068 - 640) // 2
    SCREEN_H = 600
    VIEWPORT_H = 480
    TOP_MARGIN = (SCREEN_H - VIEWPORT_H) // 2  # 60

    # Load SGD2FreeRes border assets
    stone = load_asset(assets_dir, "D2MRStoneBack.dc6")
    left_border = load_asset(assets_dir, "NeoD2MRFancyBorderInterfaceLeft.dc6")
    right_border = load_asset(assets_dir, "NeoD2MRFancyBorderInterfaceRight.dc6")
    corner_tl = load_asset(assets_dir, "NeoD2MRFancyBorderCornerTopLeft.dc6")
    corner_tr = load_asset(assets_dir, "NeoD2MRFancyBorderCornerTopRight.dc6")
    corner_bl = load_asset(assets_dir, "NeoD2MRFancyBorderCornerBottomLeft.dc6")
    corner_br = load_asset(assets_dir, "NeoD2MRFancyBorderCornerBottomRight.dc6")
    top_left = load_asset(assets_dir, "NeoD2MRFancyBorderTopLeft.dc6")
    top_right = load_asset(assets_dir, "NeoD2MRFancyBorderTopRight.dc6")
    bottom_left = load_asset(assets_dir, "NeoD2MRFancyBorderBottomLeft.dc6")
    bottom_right = load_asset(assets_dir, "NeoD2MRFancyBorderBottomRight.dc6")

    # Stone background pixels (tiles 256x256)
    stone_pixels = stone["frames"][0]["pixels"] if stone["frames"] else make_canvas(256, 256, 1)

    # Concatenated vertical border pixels
    left_border_px = get_all_pixels(left_border)   # ~80px wide, ~554px tall
    right_border_px = get_all_pixels(right_border)

    # Build LEFT side as one tall canvas, then slice into 5 frames
    left_canvas = make_canvas(PANEL_W, SCREEN_H, 0)

    # 1. Tile stone background across entire left panel
    tile_blit(left_canvas, stone_pixels, 0, 0, PANEL_W, SCREEN_H, PANEL_W, SCREEN_H)

    # 2. Draw top border (horizontal, anchored to right edge of left panel)
    for frame in top_left["frames"]:
        # Top border sits at the top of the viewport area
        # Draw from right edge leftward
        pass  # We'll draw these as overlays

    # 3. Draw vertical border (right edge of left panel, along viewport)
    border_w = left_border["frames"][0]["width"] if left_border["frames"] else 80
    blit(left_canvas, left_border_px, PANEL_W - border_w, TOP_MARGIN,
         PANEL_W, SCREEN_H)

    # 4. Draw corners
    if corner_tl["frames"]:
        ctl = corner_tl["frames"][0]
        blit(left_canvas, ctl["pixels"],
             PANEL_W - ctl["width"], TOP_MARGIN - ctl["height"],
             PANEL_W, SCREEN_H)

    if corner_bl["frames"]:
        cbl = corner_bl["frames"][0]
        blit(left_canvas, cbl["pixels"],
             PANEL_W - cbl["width"], TOP_MARGIN + VIEWPORT_H,
             PANEL_W, SCREEN_H)

    # 5. Draw top/bottom horizontal borders
    for frame in top_left["frames"]:
        # Tile horizontally across the top
        top_y = TOP_MARGIN - frame["height"]
        if top_y >= 0:
            tile_blit(left_canvas, frame["pixels"], 0, top_y,
                      PANEL_W - (corner_tl["frames"][0]["width"] if corner_tl["frames"] else 0),
                      frame["height"], PANEL_W, SCREEN_H)

    for frame in bottom_left["frames"]:
        bot_y = TOP_MARGIN + VIEWPORT_H
        tile_blit(left_canvas, frame["pixels"], 0, bot_y,
                  PANEL_W - (corner_bl["frames"][0]["width"] if corner_bl["frames"] else 0),
                  frame["height"], PANEL_W, SCREEN_H)

    # Build RIGHT side (mirror)
    right_canvas = make_canvas(PANEL_W, SCREEN_H, 0)

    # Stone background
    tile_blit(right_canvas, stone_pixels, 0, 0, PANEL_W, SCREEN_H, PANEL_W, SCREEN_H)

    # Vertical border on left edge of right panel
    blit(right_canvas, right_border_px, 0, TOP_MARGIN, PANEL_W, SCREEN_H)

    # Corners
    if corner_tr["frames"]:
        ctr = corner_tr["frames"][0]
        blit(right_canvas, ctr["pixels"], 0, TOP_MARGIN - ctr["height"],
             PANEL_W, SCREEN_H)

    if corner_br["frames"]:
        cbr = corner_br["frames"][0]
        blit(right_canvas, cbr["pixels"], 0, TOP_MARGIN + VIEWPORT_H,
             PANEL_W, SCREEN_H)

    # Top/bottom horizontal borders
    tr_corner_w = corner_tr["frames"][0]["width"] if corner_tr["frames"] else 0
    for frame in top_right["frames"]:
        top_y = TOP_MARGIN - frame["height"]
        if top_y >= 0:
            tile_blit(right_canvas, frame["pixels"], tr_corner_w, top_y,
                      PANEL_W - tr_corner_w, frame["height"],
                      PANEL_W, SCREEN_H)

    br_corner_w = corner_br["frames"][0]["width"] if corner_br["frames"] else 0
    for frame in bottom_right["frames"]:
        bot_y = TOP_MARGIN + VIEWPORT_H
        tile_blit(right_canvas, frame["pixels"], br_corner_w, bot_y,
                  PANEL_W - br_corner_w, frame["height"],
                  PANEL_W, SCREEN_H)

    # Slice canvases into 10 frames matching 800BorderFrame layout:
    # F0: left top area (214 x 256)
    # F1: left top edge (214 x 66)
    # F2: left vertical (214 x 231)
    # F3: left bottom area (214 x 71)
    # F4: left bottom center (214 x 71)
    # F5: right top edge (214 x 66)
    # F6: right top area (214 x 256)
    # F7: right vertical (214 x 231)
    # F8: right bottom area (214 x 71)
    # F9: right bottom center (214 x 71)

    def slice_canvas(canvas, y_start, height, canvas_h):
        y_end = min(y_start + height, canvas_h)
        y_start = max(0, y_start)
        rows = canvas[y_start:y_end]
        # Pad if needed
        w = len(canvas[0])
        while len(rows) < height:
            rows.append([0] * w)
        return rows

    # Left frames
    f0 = slice_canvas(left_canvas, 0, 256, SCREEN_H)
    f1 = slice_canvas(left_canvas, 256, 66, SCREEN_H)
    f2 = slice_canvas(left_canvas, 256 + 66, 231, SCREEN_H)
    f3 = slice_canvas(left_canvas, 256 + 66 + 231, 71, SCREEN_H)
    # F4 continues where F3 left off (or same Y for bottom fill)
    f4 = slice_canvas(left_canvas, 256 + 66 + 231, 71, SCREEN_H)

    # Right frames
    f5 = slice_canvas(right_canvas, 256, 66, SCREEN_H)
    f6 = slice_canvas(right_canvas, 0, 256, SCREEN_H)
    f7 = slice_canvas(right_canvas, 256 + 66, 231, SCREEN_H)
    f8 = slice_canvas(right_canvas, 256 + 66 + 231, 71, SCREEN_H)
    f9 = slice_canvas(right_canvas, 256 + 66 + 231, 71, SCREEN_H)

    frame_pixels = [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9]

    print("Frame dimensions:")
    for i, fp in enumerate(frame_pixels):
        h = len(fp)
        w = len(fp[0]) if h else 0
        nonzero = sum(1 for row in fp for px in row if px != 0)
        print(f"  F{i}: {w}x{h}  ({nonzero} non-transparent pixels)")

    return build_dc6(frame_pixels)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="Build 1068x600 800BorderFrame.dc6")
    parser.add_argument("--assets", default=r"C:\tmp\sgd2_panel_extract\data\SGD2FreeResolution\ui\panel",
                        help="Directory containing extracted SGD2FreeRes DC6 assets")
    parser.add_argument("--output", default=r"C:\tmp\1068BorderFrame.dc6",
                        help="Output DC6 path")
    parser.add_argument("--verify", help="Verify an existing DC6 file", metavar="PATH")
    args = parser.parse_args()

    if args.verify:
        dc6 = read_dc6(args.verify)
        print(f"DC6: {args.verify}")
        print(f"  {dc6['num_frames']} frames")
        for i, frame in enumerate(dc6["frames"]):
            nonzero = sum(1 for row in frame["pixels"] for px in row if px != 0)
            print(f"  F{i}: {frame['width']}x{frame['height']} "
                  f"offset=({frame['offset_x']},{frame['offset_y']}) "
                  f"non-transparent={nonzero}")
        return

    print(f"Building 1068x600 border frame from SGD2FreeRes assets...")
    print(f"Assets dir: {args.assets}")

    dc6_data = build_1068_border_frame(args.assets)

    with open(args.output, "wb") as f:
        f.write(dc6_data)
    print(f"\nWrote {len(dc6_data)} bytes to {args.output}")


if __name__ == "__main__":
    main()
