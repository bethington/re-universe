# D2 Binary Patching Guide

Permanent patches that bake third-party DLL functionality directly into the
original Diablo II 1.13c binaries. Each patch script eliminates the need for
an external mod DLL by rewriting the relevant call sites in the vanilla DLLs.

## Quick Reference

| Patch Script | Removes | DLLs Modified | Status |
|---|---|---|---|
| `patch_display_fix.py` | SGD2FreeDisplayFix.dll | D2DDraw, D2Direct3D, D2Glide | Legacy reference |
| `patch_resolution.py` | SGD2FreeRes.dll + SGD2FreeDisplayFix.dll | D2Client, D2gfx, D2DDraw, D2Direct3D, D2Glide, D2Gdi | Active |

---

## How Patching Works

Every patch script follows the same pattern:

1. **Analyze** the third-party DLL's source code to identify what it hooks and
   what replacement logic it injects
2. **Map** each hook to a specific RVA + byte range in the target D2 DLL
3. **Inline-patch** the original call site with equivalent functionality
4. **Add imports** if the replacement code needs API functions not already in
   the DLL's import table (via a new `.fix` PE section)
5. **Add relocations** for any new absolute addresses in the patched code
6. **Verify** the patched DLL loads correctly and the disassembly matches expectations

### PE Modification Strategy

When a patch needs API functions the DLL doesn't already import, the patcher:

- Appends a `.fix` section containing import name strings, ILT/IAT arrays,
  and a new import descriptor table (copying the existing descriptors forward)
- Updates the PE Import Directory data directory to point to the new table
- Updates `NumberOfSections` and `SizeOfImage` in the PE headers
- Adds HIGHLOW relocation entries for any absolute IAT addresses embedded
  in the patched `.text` code

This is the same technique used by the transplant system's `pe_mutate.py` but
as a standalone operation per DLL.

---

## Using a Patch Script

### Prerequisites

- Python 3.10+
- `pefile` (`pip install pefile`)
- `capstone` (`pip install capstone`) -- for `--verify` disassembly

### Applying a Patch

```bash
# Patch all target DLLs in a game directory
python patch_display_fix.py C:\Diablo2\MyGameDir

# Patch a single DLL
python patch_display_fix.py --dll D2DDraw.dll C:\Diablo2\MyGameDir
```

The script will:
- Back up each original DLL as `<name>.dll.orig` (first run only)
- On subsequent runs, restore from `.orig` before patching (always clean)
- Apply all patches and report success/failure per DLL
- Print the IAT RVAs assigned to new imports

### Verifying a Patch

```bash
python patch_display_fix.py --verify C:\Diablo2\MyGameDir
```

Verification checks:
- New imports (`CreateCompatibleDC`, `CreateCompatibleBitmap`) are in the IAT
- Disassembles each patch site to confirm correct instruction sequence
- Checks single-byte patches (color depth) have the expected value
- Lists all PE sections including the new `.fix` section

### Reverting a Patch

```bash
# Restore originals manually
copy D2DDraw.dll.orig D2DDraw.dll
copy D2Direct3D.dll.orig D2Direct3D.dll
copy D2Glide.dll.orig D2Glide.dll
```

Or simply re-run the patch script -- it restores from `.orig` before patching.

### After Patching

Remove or rename the third-party DLL that is no longer needed:

```bash
ren SGD2FreeDisplayFix.dll SGD2FreeDisplayFix.dll.disabled
```

---

## Patch Details: `patch_display_fix.py`

**Removes:** `SGD2FreeDisplayFix.dll`
**Source:** https://github.com/mir-diablo-ii-tools/SlashGaming-Diablo-II-Free-Display-Fix

### What SGD2FreeDisplayFix Does

Fixes three rendering bugs in D2's display DLLs:

1. **Corner text DC creation** -- the original code calls `CreateDCA("DISPLAY", NULL, NULL, NULL)` which interacts badly with display mode changes, causing resolution cycling on startup. Fix: replace with `CreateCompatibleDC(NULL)`.

2. **Corner text bitmap creation** -- the original code calls `CreateBitmap(8, 16, 1, 8, NULL)` which creates a device-dependent bitmap with hardcoded color depth. Fix: replace with `CreateCompatibleBitmap(hdc, 8, 16)` which creates a bitmap compatible with the current display settings.

3. **D2Direct3D color depth** -- Direct3D mode uses 16-bit color. Fix: change the `push 0x10` to `push 0x20` (32-bit).

### Patch Sites (1.13c)

#### D2DDraw.dll

**Patch 1: DC fix** (RVA 0x9467, 17 bytes)
```
Original:  push 0; push 0; push 0; push "DISPLAY"; call [CreateDCA]
Patched:   push 0; call [CreateCompatibleDC]; nop*9
```

**Patch 2: Bitmap fix** (RVA 0x94A2, 22 bytes)
```
Original:  push 0; push 8; push 1; push 0x10; mov edi,eax; push 8;
           mov [esp+0x38],edi; call [CreateBitmap]
Patched:   mov edi,eax; mov [esp+0x28],edi; push 0x10; push 8;
           push edi; call [CreateCompatibleBitmap]; nop*5
```

Stack offset adjustment: original has 4 params pushed (16 bytes) when it
executes `mov [esp+0x38],edi`, reaching `[original_esp + 0x28]`. The patched
version has 0 params pushed at that point, so uses `[esp+0x28]` directly.

#### D2Direct3D.dll

**Patch 1: DC fix** (RVA 0x10002, 14 bytes)
```
Original:  push ebx; push ebx; push ebx; push "DISPLAY"; call [CreateDCA]
Patched:   push ebx; call [CreateCompatibleDC]; nop*7
```
Note: EBX is already 0 from `xor ebx, ebx` at +0x10000.

**Patch 2: Bitmap fix** (RVA 0x10030, 21 bytes)
```
Original:  push ebx; push 8; push 1; push 0x10; mov esi,eax; push 8;
           mov [esp+0x3c],esi; call [CreateBitmap]
Patched:   mov esi,eax; mov [esp+0x2c],esi; push 0x10; push 8;
           push esi; call [CreateCompatibleBitmap]; nop*4
```

**Patch 3: Color depth** (RVA 0xBA2E, 1 byte)
```
Original:  0x10 (16-bit)
Patched:   0x20 (32-bit)
```
This is the operand of `push 0x10` in `EnumDisplayModes(..., 16, ...)`.

#### D2Glide.dll

**Patch 1: DC fix** (RVA 0x7A29, 14 bytes)
```
Original:  push ebp; push ebp; push ebp; push "DISPLAY"; call [CreateDCA]
Patched:   push ebp; call [CreateCompatibleDC]; nop*7
```
Note: EBP is already 0 from `xor ebp, ebp` at +0x7A27.

**Patch 2: Bitmap fix** (RVA 0x7A57, 21 bytes)
```
Original:  push ebp; push 8; push 1; push 0x10; mov edi,eax; push 8;
           mov [esp+0x34],edi; call [CreateBitmap]
Patched:   mov edi,eax; mov [esp+0x24],edi; push 0x10; push 8;
           push edi; call [CreateCompatibleBitmap]; nop*4
```

### New PE Sections

Each patched DLL receives a `.fix` section containing:

| Component | Purpose |
|---|---|
| Import name strings | `"CreateCompatibleDC"`, `"CreateCompatibleBitmap"` with WORD hints |
| DLL name string | `"GDI32.dll"` |
| ILT array | Original First Thunk entries pointing to name strings |
| IAT array | First Thunk entries (loader overwrites with resolved addresses) |
| Import descriptors | Copy of original descriptors + new GDI32.dll entry + null terminator |

---

## Writing a New Patch Script

To eliminate another third-party DLL, follow this process:

### Step 1: Analyze the Mod DLL

Read the source code (or reverse engineer) to answer:

- What D2 DLLs does it hook?
- At what RVAs and how many bytes does each hook occupy?
- What does the replacement code do? (Usually calls a different API or changes parameters)
- Does it need API imports the target DLL doesn't already have?
- Is the fix version-specific? (We target 1.13c)

### Step 2: Verify Patch Sites

Disassemble the target DLL at each hook RVA to confirm:

```python
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
import pefile

pe = pefile.PE("D2SomeDLL.dll")
md = Cs(CS_ARCH_X86, CS_MODE_32)
data = pe.get_data(HOOK_RVA, 32)
for insn in md.disasm(data, pe.OPTIONAL_HEADER.ImageBase + HOOK_RVA):
    print(f"0x{insn.address:08X}: {insn.mnemonic} {insn.op_str}")
```

- Confirm the original bytes match what the mod expects
- Understand the calling convention and register usage
- Identify which registers hold values needed after the patch
- Calculate stack offsets for any `[esp+XX]` references

### Step 3: Design the Inline Replacement

Rules for inline patching:

1. **Exact byte count** -- replacement must be exactly the same size as original.
   Pad with `0x90` (NOP) if shorter. If longer, you need a code cave or
   different approach.

2. **Preserve register state** -- if the original code sets registers that
   subsequent code reads (e.g., `mov edi, eax`), the replacement must do the same.

3. **Stack balance** -- if the original pushes N params and calls a `__stdcall`
   function (which pops them), and your replacement pushes M params with a
   different `__stdcall` function, the net stack effect is the same (both return
   stack to pre-push state). But any `[esp+XX]` references executed between
   pushes must account for the different number of items on the stack.

4. **IAT calls** -- `call dword ptr [IAT_ADDR]` is `FF 15` + 4-byte absolute
   address (6 bytes total). The 4-byte address needs a relocation entry.

### Step 4: Create the Patch Script

Use `patch_display_fix.py` as a template. Key structures:

```python
PATCHES = {
    "TargetDLL.dll": {
        "fix_name": {
            "rva": 0xABCD,           # hook site RVA
            "size": 14,              # exact byte count
            "orig_hex": "...",       # expected original bytes (hex string)
            "desc": "what this fixes",
        },
        # ... more fixes
    },
}

NEW_IMPORTS = [
    ("SOME.dll", "NewFunctionName"),
]
```

Core functions to implement:
- `add_imports_to_dll()` -- add new PE imports (reuse from template)
- `patch_<fix_name>()` -- write replacement bytes at each site
- `add_reloc_entries()` -- register new absolute addresses (reuse from template)
- `verify_dll()` -- disassemble and check results

### Step 5: Test

```bash
# Apply patches
python patch_new_fix.py C:\Diablo2\TestDir

# Verify patches
python patch_new_fix.py --verify C:\Diablo2\TestDir

# Disable the mod DLL
ren ModDLL.dll ModDLL.dll.disabled

# Launch game and test the affected functionality
```

### Step 6: Validate with Ghidra (Optional)

Load the patched DLL in Ghidra to verify:
- The new `.fix` section is recognized
- Import table shows the new functions
- Disassembly at patch sites matches expectations
- Cross-references from patch sites to IAT entries resolve correctly

---

## Architecture Notes

### Why Inline Patching Instead of Code Caves

Most D2 mod DLLs inject small fixes -- typically replacing one API call with
another, changing a parameter, or flipping a flag. These changes are small
enough to fit in the original byte range of the call site, so no code cave
(out-of-line detour) is needed.

For mods that inject larger logic (new functions, loops, state machines),
a code cave approach would be required: add a `.cave` section with the new
code and use a 5-byte `E8 rel32` CALL or `E9 rel32` JMP at the hook site
to redirect into it.

### Relocation Considerations

When a DLL is loaded at a different base address than its `ImageBase`, the
Windows loader applies relocations: for each HIGHLOW entry, it adds the delta
to the 4-byte value at that RVA.

Our inline patches use `call dword ptr [abs32]` (FF 15) where `abs32` is the
absolute address of an IAT slot. This absolute address is computed using
`ImageBase + IAT_RVA`, so it needs a relocation entry to survive rebasing.

The patcher appends new relocation entries to the `.reloc` section (if there
is padding space) to cover these new absolute references.

### Import Table Modification

Adding new imports requires rebuilding the import descriptor table because:
- Each descriptor is 20 bytes (fixed layout)
- The descriptor array must end with a null (all-zero) descriptor
- The ILT and IAT arrays must be contiguous per DLL

Our approach: create a new `.fix` section that contains everything (name
strings, ILT, IAT, and the full descriptor table copied from the original
plus our new entry). Then update the Import Directory data directory to point
to the new table. The old table becomes unreferenced but harmless dead data.

---

## Patch Details: `patch_resolution.py`

**Removes:** `SGD2FreeRes.dll` and permanently incorporates the renderer-side fixes that used to require `SGD2FreeDisplayFix.dll`
**Source:** https://github.com/mir-diablo-ii-tools/SlashGaming-Diablo-II-Free-Resolution

### What This Patch Does

Builds a fixed 1068x600 display model directly into Diablo II 1.13c.

| Area | Result |
|------|--------|
| D2Client resolution state | Forced to 1068x600 |
| D2gfx reporting | Forced to 1068x600-compatible width/height paths |
| Renderer surface sizing | Forced to 1068-wide buffers/tables |
| Menu backgrounds | Recentered via injected D2Client helper stubs |
| Screen shift | Forced to centered 1068x600 values |
| Menu click-through | Disabled at the two D2Client 1.13c screen-border checks |
| Display-fix renderer patches | Applied permanently inside renderer DLLs |

This script is 1.13c-only and intentionally strict. It expects pristine DLLs
and fails on byte mismatches instead of trying to patch unknown variants.

### Patch Sites (1.13c)

#### D2Client.dll

**Resolution state and defaults**
```
RVA 0x10E09 (5 bytes): mov eax, 0x320 -> mov eax, 0x42C  (mode 2 width: 800->1068)
RVA 0x10E29 (5 bytes): mov eax, 0x280 -> mov eax, 0x42C  (mode 0 width: 640->1068)
RVA 0x10E39 (4 bytes): 480 -> 600                        (mode 0 height)
RVA 0x10E43 (4 bytes): ArrangeMode 0 -> 1                (force 600-height layout)
RVA 0x10DF5 (8 bytes): NOP the early-exit branch         (always run mode setup)
RVA 0x10E02 (2 bytes): redirect mode 0 into 600-height path
RVA 0x45219 / 0x4522A / 0x4523F / 0x45332: fallback state forced to 1068x600
RVA 0xDBC48 / 0xDBC4C: .data defaults forced to 1068x600
```

**Screen shift**

The screen shift positions UI elements designed for 640x480 within the wider
frame. The patcher does two things:

1. NOPs the early bail-out at RVA `0xC39EB` so the shift function always runs.
2. Rewrites the 39-byte assignment block at RVA `0xC39F6` so all code paths use
    the centered 1068x600 values.

```
Patched:
   shift_x = 214
   shift_y = -60
```

Two relocation entries are updated (same page 0xC3000) to match the new
absolute address positions within the restructured code.

**Menu background centering**

The script injects a new executable `.bgfix` section into `D2Client.dll` and
redirects the two 1.13c side-background helper functions to fixed centered
stubs:

```
RVA 0x270F1: right-side menu background helper -> JMP to injected centered stub
RVA 0x271ED: left-side menu background helper  -> JMP to injected centered stub
```

These stubs replay the original background panel calls with X coordinates
shifted into the centered 1068x600 frame.

**Disable screen-border click-through**

The script applies the same two 1.13c `disable_mouse_click_on_screen` patches
that Free Resolution uses, by NOPing the 10-byte checks that treat clicks on
the widened left and right border areas as active panel clicks:

```
RVA 0xBCB30 (10 bytes): left-side click-through check -> NOP * 10
RVA 0x8F880 (10 bytes): right-side click-through check -> NOP * 10
```

#### D2gfx.dll

**Display reporting and gating**
```
RVA 0x7FEA (4 bytes): 640 -> 1068   (mode 0 width)
RVA 0x7FF0 (4 bytes): 480 -> 600    (mode 0 height)
RVA 0x8001 (4 bytes): 800 -> 1068   (mode 2 width)
RVA 0x8142 / 0x83F1 / 0x8748 / 0x8751 / 0x876C: widen accepted width path to 1068
```

#### Renderer DLLs

**Permanent display-fix renderer transplant**

For `D2DDraw.dll`, `D2Direct3D.dll`, and `D2Glide.dll`, the script appends a
`.fix` section with imports for `CreateCompatibleDC` and
`CreateCompatibleBitmap`, then rewrites the original corner-text call sites so
they no longer require `SGD2FreeDisplayFix.dll`:

```
CreateDCA(...)            -> CreateCompatibleDC(NULL)
CreateBitmap(...)         -> CreateCompatibleBitmap(hdc, 8, 16)
D2Direct3D push 0x10      -> push 0x20  (32-bit color)
```

**Renderer width and BitBlock state**

The same script also forces the display width paths in `D2DDraw.dll`,
`D2Direct3D.dll`, `D2Glide.dll`, and `D2Gdi.dll` to 1068, including the
BitBlock width tables used to size buffers and blit regions.

Representative sites include:
```
D2DDraw:    0x69FF / 0x6A0B / 0x84CC / 0x85C7 / 0x85D8 / 0xEB70..0xEB78
D2Direct3D: 0xAEF9 / 0xAF31 / 0xB9AC / 0xB9C2 / 0x17E68..0x17E70
D2Glide:    0xDAFB / 0xDCDB / 0xDCFC
D2Gdi:      0x62B7 / 0x62CD / 0x6D3E / 0x6D56 / 0x7057 / 0x7071 / 0xBB60 / 0xBB64
```

### Additional Requirements

The permanent binary patch still expects assets that match the wider frame,
such as widescreen panel art and loading backgrounds, if you want a polished
result. The script fixes the DLL behavior; it does not generate new art.

Without widescreen-aware assets, the game can still run at 1068x600, but some
panels or loading art may remain visually vanilla-sized.

---

## File Inventory

```
scripts/
  d2-patches/                       -- all binary patching tools (this directory)
    README.md                       -- this document
    patch_display_fix.py            -- SGD2FreeDisplayFix elimination patch
    patch_resolution.py             -- widescreen resolution patch
  pd2-dumper/transplant/            -- PD2 transplant system (separate concern)
    validate_transplant.py          -- static validator for transplanted DLLs
    deep_diff.py                    -- ground truth byte-level differ
    bisect_hooks.py                 -- binary search hook isolator
```
