# D2 Panel Art Inpainting Workflow

## Overview

Edit Diablo II DC6 panel art using AI inpainting to fill gaps when extending
from 800x600 to 1068x600 widescreen.

**Workflow:**
```
dc6tool.py export → GIMP 3 + AI inpaint → dc6tool.py import → inject into MPQ
```

## Prerequisites

- GIMP 3.x (installed at `C:\Users\benam\AppData\Local\Programs\GIMP 3\`)
- AUTOMATIC1111 SD WebUI (at `C:\sd-webui\`)
- Python 3.10+ with Pillow
- mpqcli.exe (at `C:\tmp\mpqcli.exe`)
- D2 palettes extracted (at `C:\tmp\d2_palettes\`)

## Setup

### 1. AUTOMATIC1111 Stable Diffusion WebUI

```batch
cd C:\sd-webui
:: First run - downloads dependencies and default model
webui-user.bat
```

Edit `webui-user.bat` and set:
```batch
set COMMANDLINE_ARGS=--api --xformers
```

For inpainting, download the SD 1.5 inpainting model:
- Get `sd-v1-5-inpainting.ckpt` from HuggingFace
- Place in `C:\sd-webui\models\Stable-Diffusion\`

Verify API works: `curl http://127.0.0.1:7860/sdapi/v1/sd-models`

### 2. GIMP-AI-Inpainting Plugin

Plugin location: `C:\Users\benam\AppData\Roaming\GIMP\3.2\plug-ins\GIMP-AI-Inpainting\`

After installing, restart GIMP 3. The plugin should appear under `Filters` menu.

Configure the plugin to connect to `http://127.0.0.1:7860` (SD WebUI API).

### 3. D2 Palettes

Already extracted at `C:\tmp\d2_palettes\data\global\palette\`:
- ACT1-ACT5: Game palettes per act
- Units: Character/item palette

Panel art typically uses ACT1 palette.

## Workflow

### Step 1: Export DC6 to PNG

```bash
# From MPQ
python scripts/tools/dc6tool.py export pd2assets.mpq \
    --file "data\global\ui\PANEL\800BorderFrame.dc6" \
    --palette ACT1 --output work/

# From file
python scripts/tools/dc6tool.py export path/to/file.dc6 \
    --palette ACT1 --output work/

# Single frame only
python scripts/tools/dc6tool.py export file.dc6 --frame 3 --output work/
```

Output:
- `800BorderFrame.png` — RGBA composite canvas (frames at positions, gaps transparent)
- `800BorderFrame_meta.json` — Frame metadata for re-import

### Step 2: Edit in GIMP

1. Open the PNG in GIMP 3
2. The existing D2 art appears with correct colors; gaps are transparent
3. Create a mask layer for the areas to inpaint
4. Use Filters → AI Inpainting with prompt:
   - "dark stone texture, Diablo II style, medieval gothic UI border"
   - "seamless weathered rock, dark dungeon wall"
5. Touch up manually as needed
6. File → Export As → keep as RGBA PNG

### Step 3: Import PNG back to DC6

```bash
python scripts/tools/dc6tool.py import work/800BorderFrame.png \
    --output work/800BorderFrame.dc6 --palette ACT1
```

The tool:
- Reads the JSON sidecar for frame positions/metadata
- Quantizes every pixel to the nearest D2 palette color
- Transparent pixels (alpha < 128) → palette index 0
- Encodes to DC6 RLE format

### Step 4: Inject into MPQ

Use the StormLib PowerShell approach:

```powershell
# 32-bit PowerShell required for StormLib.dll
C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe -File inject.ps1
```

Or add to `patch_d2.mpq` via the patcher.

### Step 5: Test in-game

Launch D2 at 1068x600, open panels (C for character, I for inventory), verify borders render.

## Useful Commands

```bash
# List all DC6 files in an MPQ
python scripts/tools/dc6tool.py list pd2assets.mpq --filter "*.dc6"

# List only panel files
python scripts/tools/dc6tool.py list pd2assets.mpq --filter "*panel*"

# Export all SGD2FreeRes border pieces
for f in NeoD2MRFancyBorderInterfaceLeft NeoD2MRFancyBorderInterfaceRight D2MRStoneBack; do
    python scripts/tools/dc6tool.py export "path/to/$f.dc6" --palette ACT1 -o work/
done
```

## Panel Assets Reference

| Asset | Frames | Purpose |
|-------|--------|---------|
| 800BorderFrame.dc6 | 10 | Border frame around side panels |
| 800CtrlPnl7.dc6 | varies | Bottom control panel (800x600) |
| CtrlPnl7.dc6 | varies | Bottom control panel (640x480) |
| invchar6.dc6 | 8 | Character/inventory panel background |
| D2MRStoneBack.dc6 | 4 | Tiling stone background texture |
| NeoD2MRFancyBorder*.dc6 | varies | Decorative border pieces |

## Inpainting Tips

- Use **low denoising strength** (0.3-0.5) to match existing D2 art style
- Prompt for **dark, muted tones** — D2's palette is heavy on dark browns/grays
- **Mask only the gaps** — don't mask the existing D2 art
- The palette quantization handles the 256-color conversion automatically
- Test with a small frame first before doing the full panel set
