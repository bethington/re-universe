"""Hook post-processing — stub, revert, redirect, restore."""

from __future__ import annotations

import logging
import os
import struct
from collections import defaultdict

import pefile

from .config import (BACKUP_DIR, SKIP_TRANSPLANT_DLLS, SAFE_STUB_OFFSET,
                     SEH_STUB_OFFSET, PD2_DLLS, REVERT_ALL_HOOKS_DLLS)
from .pe_mutate import rebuild_relocs

log = logging.getLogger("transplant_v2")


TLS_DEPENDENT_PD2_DLLS = {
    "sgd2freedisplayfix.dll",
    "sgd2freeres.dll",
    "bh.dll",
    # BH.dll is a display/UI mod (maphack, item filter, item info overlay).
    # Its hooks modify rendering/display, not data formats.  The deep call
    # chains hit max recursion depth, leaving unresolved internal calls that
    # return 0 from the safe stub — if a caller uses that as a function
    # pointer, it crashes at EIP=0.
    # ProjectDiablo/PD2_EXT hooks are the core data-format transplant —
    # they've been copied to .xpat and MUST be kept.
}


def stub_tls_dependent_hooks(work_dir: str, catalog: list,
                             orig_dir: str = None):
    """Post-processing: neutralize hooks to PD2 DLLs that won't be loaded.

    Two strategies depending on hook type:
    - CALL hooks: restore original 5 bytes at the call site AND any companion
      NOP hooks adjacent to the CALL.  Companion NOPs replace instructions
      that were subsumed by the PD2 hook; without restoring them, partial
      instruction restoration corrupts the code (e.g. 5-byte push imm32
      split across CALL orig + NOP region).
    - JMP hooks: stub the .xpat target with XOR EAX,EAX; RET since NOP-ing
      a JMP would change control flow.  Also write the original hook bytes
      back if available, to restore the original JMP target.

    Additionally, .xpat targets are stubbed (XOR EAX,EAX; RET) as a safety
    net for any indirect callers.
    """
    from collections import defaultdict

    # Group CALL/JMP hooks by source DLL (skip NOPs — they're just padding)
    hooks_by_src = defaultdict(list)
    for h in catalog:
        if h["type"] not in ("CALL", "JMP"):
            continue
        tmod = (h.get("tmod") or "").lower()
        if tmod in TLS_DEPENDENT_PD2_DLLS:
            hooks_by_src[h["src"]].append(h)

    # Index NOP hooks by (src_dll_lower, rva) for companion lookup
    nop_hooks = {}  # (src_lower, rva) -> hook entry
    for h in catalog:
        if h["type"] == "NOP":
            nop_hooks[(h["src"].lower(), h["rva"])] = h

    # Cache backup DLL data for restoring companion NOPs
    backup_cache = {}  # src_lower -> (bytes, PE)

    def _get_backup(src_lower):
        if src_lower not in backup_cache:
            if not orig_dir:
                backup_cache[src_lower] = None
                return None
            bpath = None
            for bf in os.listdir(orig_dir):
                if bf.lower() == src_lower:
                    bpath = os.path.join(orig_dir, bf)
                    break
            if not bpath:
                backup_cache[src_lower] = None
                return None
            with open(bpath, "rb") as f:
                bdata = f.read()
            try:
                bpe = pefile.PE(data=bdata, fast_load=True)
                backup_cache[src_lower] = (bdata, bpe)
            except pefile.PEFormatError:
                backup_cache[src_lower] = None
        return backup_cache[src_lower]

    STUB = b'\x33\xC0\xC3'  # XOR EAX,EAX; RET
    NOP5 = b'\x90' * 5

    for src_dll, hooks in hooks_by_src.items():
        if src_dll.lower() in SKIP_TRANSPLANT_DLLS:
            continue
        path = os.path.join(work_dir, src_dll)
        if not os.path.isfile(path):
            for fname in os.listdir(work_dir):
                if fname.lower() == src_dll.lower():
                    path = os.path.join(work_dir, fname)
                    break
            else:
                continue

        with open(path, "rb") as f:
            dll_data = bytearray(f.read())

        pe = pefile.PE(data=bytes(dll_data), fast_load=True)
        base = pe.OPTIONAL_HEADER.ImageBase
        nop_calls = 0
        restored_companions = 0
        stubbed_jmps = 0
        stubbed_targets = set()
        src_lower = src_dll.lower()

        for h in hooks:
            hook_rva = h["rva"]
            file_off = pe.get_offset_from_rva(hook_rva)
            if file_off is None or file_off + 5 > len(dll_data):
                continue

            opcode = dll_data[file_off]
            if opcode not in (0xE8, 0xE9):
                continue

            # Compute the .xpat target RVA from the rel32 operand
            rel32 = struct.unpack_from("<i", dll_data, file_off + 1)[0]
            target_rva = hook_rva + 5 + rel32

            # Stub the .xpat target as safety net (if not already done)
            if target_rva not in stubbed_targets:
                target_off = pe.get_offset_from_rva(target_rva)
                if target_off is not None and target_off + len(STUB) <= len(dll_data):
                    dll_data[target_off:target_off + len(STUB)] = STUB
                stubbed_targets.add(target_rva)

            if opcode == 0xE8:  # CALL
                # Restore original bytes at the call site.  The orig field
                # has the 5 bytes that were there before PD2's CALL hook.
                orig_hex = h.get("orig", "")
                if orig_hex and len(orig_hex) >= 10:
                    orig_bytes = bytes.fromhex(orig_hex[:10])
                    dll_data[file_off:file_off + 5] = orig_bytes
                else:
                    dll_data[file_off:file_off + 5] = NOP5
                nop_calls += 1

                # Restore companion NOP hooks adjacent to this CALL.
                # PD2 hooks often replace more than 5 bytes: the CALL hook
                # covers the first 5, and a companion NOP covers the rest.
                # Without restoring the NOP, instructions split across the
                # CALL/NOP boundary are corrupted (e.g. push imm32).
                # Walk chained NOPs with gap tolerance (same as JMP path).
                scan_rva = hook_rva + 5
                scan_limit = hook_rva + 256
                while scan_rva < scan_limit:
                    nh = nop_hooks.get((src_lower, scan_rva))
                    if nh is None:
                        nh1 = nop_hooks.get((src_lower, scan_rva + 1))
                        nh2 = nop_hooks.get((src_lower, scan_rva + 2))
                        if nh1 or nh2:
                            gap = 1 if nh1 else 2
                            bak = _get_backup(src_lower)
                            if bak:
                                bdata, bpe = bak
                                gap_off = bpe.get_offset_from_rva(scan_rva)
                                if gap_off is not None and gap_off + gap <= len(bdata):
                                    gap_fo = pe.get_offset_from_rva(scan_rva)
                                    if gap_fo is not None:
                                        dll_data[gap_fo:gap_fo + gap] = bdata[gap_off:gap_off + gap]
                            scan_rva += gap
                            continue
                        break
                    nop_sz = nh["sz"]
                    nop_orig_hex = nh.get("orig", "")
                    nop_orig = bytes.fromhex(nop_orig_hex) if nop_orig_hex else b""
                    if len(nop_orig) < nop_sz:
                        bak = _get_backup(src_lower)
                        if bak:
                            bdata, bpe = bak
                            boff = bpe.get_offset_from_rva(scan_rva)
                            if boff is not None and boff + nop_sz <= len(bdata):
                                nop_orig = bdata[boff:boff + nop_sz]
                    if len(nop_orig) >= nop_sz:
                        nop_off = pe.get_offset_from_rva(scan_rva)
                        if nop_off is not None and nop_off + nop_sz <= len(dll_data):
                            dll_data[nop_off:nop_off + nop_sz] = nop_orig[:nop_sz]
                            restored_companions += 1
                    scan_rva += nop_sz

            else:  # JMP (0xE9)
                orig_hex = h.get("orig", "")
                if orig_hex and len(orig_hex) >= 10:
                    orig_bytes = bytes.fromhex(orig_hex[:10])
                    dll_data[file_off:file_off + 5] = orig_bytes
                stubbed_jmps += 1

                # Restore companion NOP hooks adjacent to this JMP.
                # Same issue as CALL hooks: PD2 JMP hooks often NOP out
                # the remaining bytes of the original instruction sequence.
                # Without restoring them, the function body is destroyed
                # (e.g. CheckMouseInButtonBounds has 62 bytes NOPped).
                # Walk chained NOPs, tolerating small gaps (1-2 bytes)
                # between catalog entries.  Also restore gap bytes from
                # backup since they may have been NOPped too.
                scan_rva = hook_rva + 5
                scan_limit = hook_rva + 256  # don't scan past function
                while scan_rva < scan_limit:
                    nh = nop_hooks.get((src_lower, scan_rva))
                    if nh is None:
                        # Allow small gap (1-2 bytes) and look ahead
                        nh1 = nop_hooks.get((src_lower, scan_rva + 1))
                        nh2 = nop_hooks.get((src_lower, scan_rva + 2))
                        if nh1 or nh2:
                            # Restore the gap byte(s) from backup
                            gap = 1 if nh1 else 2
                            bak = _get_backup(src_lower)
                            if bak:
                                bdata, bpe = bak
                                gap_off = bpe.get_offset_from_rva(scan_rva)
                                if gap_off is not None and gap_off + gap <= len(bdata):
                                    gap_fo = pe.get_offset_from_rva(scan_rva)
                                    if gap_fo is not None:
                                        dll_data[gap_fo:gap_fo + gap] = bdata[gap_off:gap_off + gap]
                            scan_rva += gap
                            continue
                        break  # no more companion NOPs
                    nop_sz = nh["sz"]
                    nop_orig_hex = nh.get("orig", "")
                    nop_orig = bytes.fromhex(nop_orig_hex) if nop_orig_hex else b""
                    if len(nop_orig) < nop_sz:
                        bak = _get_backup(src_lower)
                        if bak:
                            bdata, bpe = bak
                            boff = bpe.get_offset_from_rva(scan_rva)
                            if boff is not None and boff + nop_sz <= len(bdata):
                                nop_orig = bdata[boff:boff + nop_sz]
                    if len(nop_orig) >= nop_sz:
                        nop_off = pe.get_offset_from_rva(scan_rva)
                        if nop_off is not None and nop_off + nop_sz <= len(dll_data):
                            dll_data[nop_off:nop_off + nop_sz] = nop_orig[:nop_sz]
                            restored_companions += 1
                    scan_rva += nop_sz

        pe.close()
        if nop_calls or stubbed_jmps:
            with open(path, "wb") as f:
                f.write(dll_data)
            parts = [f"{src_dll}: restored {nop_calls} CALL sites"]
            if restored_companions:
                parts[0] += f" (+{restored_companions} companion NOPs)"
            parts.append(f"handled {stubbed_jmps} JMP hooks "
                         f"({len(stubbed_targets)} .xpat targets stubbed)")
            log.info(f"  {', '.join(parts)}")

    # Clean up backup cache
    for cached in backup_cache.values():
        if cached:
            cached[1].close()


def revert_unresolved_hooks(work_dir: str, catalog: list,
                            orig_dir: str = None):
    """Post-processing: revert CALL/JMP hooks with unresolved targets.

    These are hooks where tmod is None — the target module wasn't resolved
    during catalog extraction.  Their rel32 operands compute to addresses
    outside the DLL image, meaning they point to garbage.  They must be
    reverted to original bytes to prevent crashes.

    Unlike stub_tls_dependent_hooks (which handles hooks to known PD2 DLLs),
    these hooks have no valid target at all.
    """
    from collections import defaultdict

    hooks_by_src = defaultdict(list)
    for h in catalog:
        if h["type"] not in ("CALL", "JMP"):
            continue
        src_lower = h["src"].lower()
        # Always revert all hooks for REVERT_ALL_HOOKS_DLLS (e.g. D2LAUNCH)
        if src_lower in REVERT_ALL_HOOKS_DLLS:
            hooks_by_src[src_lower].append(h)
            continue
        tmod = h.get("tmod")
        if tmod is not None and tmod != "":
            continue  # Has a resolved target module — skip
        hooks_by_src[src_lower].append(h)

    if not hooks_by_src:
        log.info("  No unresolved CALL/JMP hooks found")
        return

    # Cache original DLL data for fallback reads
    orig_cache = {}

    def get_orig_bytes(src_dll_lower, rva, sz):
        if not orig_dir:
            return None
        if src_dll_lower not in orig_cache:
            orig_path = None
            if os.path.isdir(orig_dir):
                for fname in os.listdir(orig_dir):
                    if fname.lower() == src_dll_lower:
                        orig_path = os.path.join(orig_dir, fname)
                        break
            if not orig_path or not os.path.isfile(orig_path):
                orig_cache[src_dll_lower] = None
                return None
            with open(orig_path, "rb") as f:
                orig_data = bytearray(f.read())
            try:
                orig_pe = pefile.PE(data=bytes(orig_data), fast_load=True)
                orig_cache[src_dll_lower] = (orig_data, orig_pe)
            except Exception:
                orig_cache[src_dll_lower] = None
                return None

        cached = orig_cache[src_dll_lower]
        if cached is None:
            return None
        orig_data, orig_pe = cached
        try:
            off = orig_pe.get_offset_from_rva(rva)
            if off is not None and off + sz <= len(orig_data):
                return bytes(orig_data[off:off + sz])
        except Exception:
            pass
        return None

    NOP5 = b'\x90' * 5

    for src_dll_lower, hooks in hooks_by_src.items():
        if src_dll_lower in SKIP_TRANSPLANT_DLLS:
            continue
        src_dll = hooks[0]["src"]
        path = os.path.join(work_dir, src_dll)
        if not os.path.isfile(path):
            for fname in os.listdir(work_dir):
                if fname.lower() == src_dll_lower:
                    path = os.path.join(work_dir, fname)
                    break
            else:
                continue

        with open(path, "rb") as f:
            dll_data = bytearray(f.read())

        pe = pefile.PE(data=bytes(dll_data), fast_load=True)
        image_size = pe.OPTIONAL_HEADER.SizeOfImage
        reverted = 0
        from_backup = 0

        for h in hooks:
            hook_rva = h["rva"]
            file_off = pe.get_offset_from_rva(hook_rva)
            if file_off is None or file_off + 5 > len(dll_data):
                continue

            opcode = dll_data[file_off]
            if opcode not in (0xE8, 0xE9):
                continue

            # Verify target is outside image (confirms it's garbage)
            # Exception: REVERT_ALL_HOOKS_DLLS always get reverted
            rel32 = struct.unpack_from("<i", dll_data, file_off + 1)[0]
            target_rva = hook_rva + 5 + rel32
            if 0 <= target_rva < image_size:
                if src_dll_lower not in REVERT_ALL_HOOKS_DLLS:
                    continue

            # Restore original bytes
            orig_hex = h.get("orig", "")
            if orig_hex and len(orig_hex) >= 10:
                orig_bytes = bytes.fromhex(orig_hex[:10])
                dll_data[file_off:file_off + 5] = orig_bytes
                reverted += 1
            else:
                # Try backup DLL
                backup_bytes = get_orig_bytes(src_dll_lower, hook_rva, 5)
                if backup_bytes and len(backup_bytes) == 5:
                    dll_data[file_off:file_off + 5] = backup_bytes
                    reverted += 1
                    from_backup += 1
                else:
                    # Last resort: NOP
                    dll_data[file_off:file_off + 5] = NOP5
                    reverted += 1

        pe.close()

        if reverted:
            with open(path, "wb") as f:
                f.write(dll_data)
            parts = [f"{src_dll}: reverted {reverted} unresolved CALL/JMP hooks"]
            if from_backup:
                parts.append(f"{from_backup} from backup")
            log.info(f"  {' ('.join(parts)}{')'  if len(parts) > 1 else ''}")

    # Clean up
    for cached in orig_cache.values():
        if cached:
            cached[1].close()


def redirect_pd2_addr_patches(work_dir: str, catalog: list,
                              transplant_maps: dict, pd2_bases: dict):
    """Redirect PD2 absolute addresses in PATCH hooks to transplanted locations.

    PATCH hooks in the output_exe DLLs contain absolute pointers to PD2 DLLs
    (0x10xxxxxx).  These were written by PD2 at runtime to redirect D2 code
    to PD2 data tables and functions.  Since PD2 DLLs won't be loaded, these
    addresses must point to the transplanted copies in .xpat/.xdat instead.

    Must run BEFORE revert_all_patch_hooks so that redirected patches no longer
    contain PD2 addresses and won't be reverted.
    """
    from collections import defaultdict

    PD2_ADDR_LOW = 0x10000000
    PD2_ADDR_HIGH = 0x10500000

    patches_by_src = defaultdict(list)
    for h in catalog:
        if h["type"] != "PATCH":
            continue
        patches_by_src[h["src"].lower()].append(h)

    for src_dll_lower, patches in patches_by_src.items():
        # Case-insensitive lookup in transplant_maps
        tmap = None
        for k, v in transplant_maps.items():
            if k.lower() == src_dll_lower:
                tmap = v
                break
        if tmap is None:
            continue

        code_sec = tmap["code_sec"]
        data_sec = tmap["data_sec"]
        code_rva = tmap["code_rva"]
        data_rva = tmap["data_rva"]
        target_base = tmap["target_base"]

        path = os.path.join(work_dir, patches[0]["src"])
        if not os.path.isfile(path):
            for fname in os.listdir(work_dir):
                if fname.lower() == src_dll_lower:
                    path = os.path.join(work_dir, fname)
                    break
            else:
                continue

        with open(path, "rb") as f:
            dll_data = bytearray(f.read())

        pe = pefile.PE(data=bytes(dll_data), fast_load=True)
        redirected = 0
        not_found = 0
        new_reloc_rvas = []

        for h in patches:
            new_hex = h.get("new", "")
            if not new_hex:
                continue
            new_bytes = bytes.fromhex(new_hex)
            sz = len(new_bytes)
            # Check if catalog "new" bytes contain PD2 address
            cat_has_pd2 = False
            for ci in range(sz - 3):
                cv = struct.unpack_from("<I", new_bytes, ci)[0]
                if PD2_ADDR_LOW <= cv < PD2_ADDR_HIGH:
                    cat_has_pd2 = True
                    break
            if not cat_has_pd2:
                continue

            rva = h["rva"]
            file_off = pe.get_offset_from_rva(rva)
            if file_off is None or file_off + sz > len(dll_data):
                continue

            # Scan for PD2 absolute addresses in ACTUAL DLL bytes
            modified = False
            for i in range(max(1, sz - 3)):
                val = struct.unpack_from("<I", dll_data, file_off + i)[0]
                if val < PD2_ADDR_LOW or val >= PD2_ADDR_HIGH:
                    # Not a PD2 address in actual bytes — apply from catalog
                    val = struct.unpack_from("<I", new_bytes, i)[0]
                    if val < PD2_ADDR_LOW or val >= PD2_ADDR_HIGH:
                        continue
                    # Write the catalog PD2 value first so we can redirect it
                    struct.pack_into("<I", dll_data, file_off + i, val)
                if val < PD2_ADDR_LOW or val >= PD2_ADDR_HIGH:
                    continue

                # Determine which PD2 DLL this address belongs to
                for pd2_dll, pd2_base in pd2_bases.items():
                    if pd2_base != PD2_ADDR_LOW:
                        continue  # All PD2 DLLs share 0x10000000
                    ptr_rva = val - pd2_base

                    # Try code section (.xpat)
                    code_offset = code_sec.get_offset(pd2_dll, ptr_rva)
                    if code_offset is not None:
                        new_val = target_base + code_rva + code_offset
                        struct.pack_into("<I", dll_data, file_off + i, new_val)
                        new_reloc_rvas.append(rva + i)
                        modified = True
                        break

                    # Try data section (.xdat)
                    if data_rva is not None:
                        data_offset = data_sec.translate(pd2_dll, ptr_rva)
                        if data_offset is not None:
                            new_val = target_base + data_rva + data_offset
                            struct.pack_into("<I", dll_data, file_off + i, new_val)
                            new_reloc_rvas.append(rva + i)
                            modified = True
                            break

                if not modified:
                    not_found += 1

            if modified:
                redirected += 1

        pe.close()

        if redirected or not_found:
            log.info(f"  {patches[0]['src']}: {redirected} redirected, "
                     f"{not_found} not in transplant set")
        if redirected:
            with open(path, "wb") as f:
                f.write(dll_data)
            # Add relocation entries for the redirected patches
            if new_reloc_rvas:
                with open(path, "rb") as f:
                    dll_data2 = bytearray(f.read())
                dll_data2 = rebuild_relocs(dll_data2, new_reloc_rvas)
                with open(path, "wb") as f:
                    f.write(dll_data2)
            log.info(f"  {patches[0]['src']}: redirected {redirected} PATCH hooks "
                     f"({len(new_reloc_rvas)} new reloc entries)")


def revert_all_patch_hooks(work_dir: str, catalog: list,
                           orig_dir: str = None):
    """Post-processing: revert NOP hooks and PD2-address PATCH hooks.

    Two categories are reverted:
    1. NOP hooks — trailing bytes of multi-byte instructions replaced with 0x90.
       When a CALL hook covers the first 5 bytes of a 6+ byte instruction, a NOP
       hook covers the remaining byte(s).  Without reverting the NOP, the restored
       CALL bytes + 0x90 form the wrong instruction.
    2. PATCH hooks whose modified bytes contain PD2 DLL addresses (0x10000000+).
       These are function pointer/address patches pointing to PD2 DLLs that won't
       be loaded.  Without reverting, code jumps to unmapped memory.

    PATCH hooks that modify data format constants (item bit-widths, table sizes,
    conditional jumps, etc.) are KEPT — they're needed for PD2 data compatibility.

    For large NOP hooks where the catalog only stores the first 8 bytes of
    original data, full original bytes are read from orig_dir (backup DLLs).
    """
    from collections import defaultdict

    PD2_ADDR_LOW = 0x10000000
    PD2_ADDR_HIGH = 0x10500000

    def _patch_has_pd2_addr(h):
        """Check if a PATCH hook's modified bytes contain an absolute PD2 address."""
        new_hex = h.get("new", "")
        if not new_hex:
            return False
        new_bytes = bytes.fromhex(new_hex)
        sz = len(new_bytes)
        for i in range(sz - 3):
            val = struct.unpack_from("<I", new_bytes, i)[0]
            if PD2_ADDR_LOW <= val < PD2_ADDR_HIGH:
                return True
        return False

    def _patch_is_rel32_outside_image(h, dll_data, pe):
        """Check if a PATCH modifies (part of) a CALL/JMP rel32 operand targeting outside the image.

        Handles both full and partial rel32 modifications:
        - sz=4 at E8/E9+1 (full rel32)
        - sz=3 at E8/E9+2 (upper 3 bytes)
        - sz=2 at E8/E9+3 (upper 2 bytes)
        - sz=1 at E8/E9+4 (upper byte)
        """
        sz = h["sz"]
        if sz < 1 or sz > 4:
            return False
        rva = h["rva"]
        # The CALL/JMP opcode would be at rva - (5 - sz)
        # because the rel32 occupies bytes [opcode+1 .. opcode+4]
        # and this patch covers the last sz bytes of that range
        for call_offset in range(1, 5):
            # Would the E8/E9 opcode be at rva - call_offset?
            call_rva = rva - call_offset
            if call_rva < 0:
                continue
            # Check: does the patch fall within the 4-byte rel32 operand?
            rel32_start = call_rva + 1
            rel32_end = call_rva + 5
            if rva >= rel32_start and rva + sz <= rel32_end:
                call_off = pe.get_offset_from_rva(call_rva)
                if call_off is None or call_off >= len(dll_data):
                    continue
                if dll_data[call_off] not in (0xE8, 0xE9):
                    continue
                # Read the full rel32 from current DLL bytes
                rel32_off = call_off + 1
                if rel32_off + 4 > len(dll_data):
                    continue
                rel32 = struct.unpack_from("<i", dll_data, rel32_off)[0]
                target_rva = call_rva + 5 + rel32
                image_size = pe.OPTIONAL_HEADER.SizeOfImage
                if target_rva < 0 or target_rva >= image_size:
                    return True
        return False

    def _patch_contains_call_outside_image(h, dll_data, pe):
        """Check if a multi-byte PATCH contains an E8/E9 CALL/JMP targeting outside the image.

        Complements _patch_is_rel32_outside_image which only checks for calls
        straddling the patch boundary.  This scans for CALL/JMP instructions
        fully within the patch (e.g. PUSH; PUSH; CALL <cross-DLL target>).
        """
        sz = h["sz"]
        if sz < 5:
            return False
        rva = h["rva"]
        file_off = pe.get_offset_from_rva(rva)
        if file_off is None or file_off + sz > len(dll_data):
            return False
        image_size = pe.OPTIONAL_HEADER.SizeOfImage
        # Scan for E8/E9 opcodes within the patched region
        for i in range(sz - 4):
            opcode = dll_data[file_off + i]
            if opcode in (0xE8, 0xE9):
                rel32 = struct.unpack_from("<i", dll_data, file_off + i + 1)[0]
                call_rva = rva + i
                target_rva = call_rva + 5 + rel32
                if target_rva < 0 or target_rva >= image_size:
                    return True
        return False

    # DLLs where PATCH hooks are KEPT (data format compatibility).
    # These DLLs handle item parsing, save format, stat tables etc.
    # All other DLLs get ALL PATCH hooks reverted (video, audio, network,
    # UI features that don't affect PD2 data compatibility).
    KEEP_PATCH_DLLS = {"d2game.dll", "d2common.dll", "d2client.dll"}

    # Build set of CALL/JMP hook RVAs per DLL.  PATCH hooks adjacent to these
    # are "coupled" (they modify trailing bytes of split instructions) and must
    # always be reverted regardless of content.
    call_hook_rvas = defaultdict(set)  # src_dll_lower -> set of RVAs
    for h in catalog:
        if h["type"] in ("CALL", "JMP"):
            call_hook_rvas[h["src"].lower()].add(h["rva"])

    def _patch_is_coupled_with_call(h, src_dll_lower):
        """Check if PATCH hook is adjacent to a CALL/JMP hook (split instruction)."""
        rva = h["rva"]
        rvas = call_hook_rvas.get(src_dll_lower, set())
        # PATCH at RVA X is coupled if there's a CALL at X-5 (PATCH follows CALL)
        # or CALL at X-4, X-3, X-2, X-1 (PATCH overlaps with CALL)
        for offset in range(1, 6):
            if (rva - offset) in rvas:
                return True
        return False

    patches_by_src = defaultdict(list)
    for h in catalog:
        if h["type"] in ("NOP", "PATCH"):
            patches_by_src[h["src"].lower()].append(h)

    # Cache original DLL data for fallback reads
    orig_cache = {}  # src_dll_lower -> (bytearray, pefile.PE)

    def get_orig_bytes(src_dll_lower, rva, sz):
        """Read original bytes from backup DLL at given RVA."""
        if not orig_dir:
            return None
        if src_dll_lower not in orig_cache:
            # Find the backup file
            orig_path = None
            if os.path.isdir(orig_dir):
                for fname in os.listdir(orig_dir):
                    if fname.lower() == src_dll_lower:
                        orig_path = os.path.join(orig_dir, fname)
                        break
            if not orig_path or not os.path.isfile(orig_path):
                orig_cache[src_dll_lower] = None
                return None
            with open(orig_path, "rb") as f:
                orig_data = bytearray(f.read())
            try:
                orig_pe = pefile.PE(data=bytes(orig_data), fast_load=True)
                orig_cache[src_dll_lower] = (orig_data, orig_pe)
            except Exception:
                orig_cache[src_dll_lower] = None
                return None

        cached = orig_cache[src_dll_lower]
        if cached is None:
            return None
        orig_data, orig_pe = cached
        try:
            off = orig_pe.get_offset_from_rva(rva)
            if off is not None and off + sz <= len(orig_data):
                return bytes(orig_data[off:off + sz])
        except Exception:
            pass
        return None

    for src_dll_lower, patches in patches_by_src.items():
        if src_dll_lower in SKIP_TRANSPLANT_DLLS:
            continue
        path = os.path.join(work_dir, patches[0]["src"])  # Use original case
        if not os.path.isfile(path):
            # Try case-insensitive match
            for fname in os.listdir(work_dir):
                if fname.lower() == src_dll_lower:
                    path = os.path.join(work_dir, fname)
                    break
            else:
                continue

        with open(path, "rb") as f:
            dll_data = bytearray(f.read())

        pe = pefile.PE(data=bytes(dll_data), fast_load=True)
        reverted = 0
        reverted_pd2 = 0
        from_backup = 0
        skipped = 0
        kept = 0

        # Build set of CALL/JMP hook RVAs that are KEPT (transplanted).
        # NOP hooks adjacent to these must also be kept.
        # Exception: REVERT_ALL_HOOKS_DLLS have no kept hooks.
        kept_call_rvas = set()
        if src_dll_lower not in REVERT_ALL_HOOKS_DLLS:
            for ch in catalog:
                if ch["src"].lower() == src_dll_lower and ch["type"] in ("CALL", "JMP"):
                    kept_call_rvas.add(ch["rva"])

        for h in patches:
            # For PATCH hooks in data format DLLs, only revert if they:
            # 1. Contain PD2 absolute addresses
            # 2. Have rel32 targets outside the DLL image (straddling patch boundary)
            # 3. Contain CALL/JMP instructions targeting outside the image
            # Keep data format patches (item bit-widths, stat tables, etc.).
            # Companion PATCHes coupled with transplanted CALL hooks are
            # KEPT — they contain post-CALL logic (RET, JNZ, etc.) that
            # the transplanted function depends on.
            # For all other DLLs, revert ALL PATCH hooks.
            if h["type"] == "PATCH":
                if src_dll_lower in KEEP_PATCH_DLLS:
                    if not (_patch_has_pd2_addr(h) or
                            _patch_is_rel32_outside_image(h, dll_data, pe) or
                            _patch_contains_call_outside_image(h, dll_data, pe)):
                        kept += 1
                        continue

            # NOP hooks that are companions to kept CALL/JMP hooks must stay.
            # A NOP at RVA X is a companion if there's a CALL at X-5 (the NOP
            # fills trailing bytes after a 5-byte E8/E9 replaced a 6+ byte insn).
            if h["type"] == "NOP":
                is_companion = False
                for offset in range(1, 8):
                    if (h["rva"] - offset) in kept_call_rvas:
                        is_companion = True
                        break
                if is_companion:
                    kept += 1
                    continue

            rva = h["rva"]
            sz = h["sz"]
            orig_hex = h.get("orig", "")
            orig_bytes = bytes.fromhex(orig_hex) if orig_hex else b""

            # If catalog orig is truncated, try backup DLL for full bytes
            if len(orig_bytes) < sz:
                backup_bytes = get_orig_bytes(src_dll_lower, rva, sz)
                if backup_bytes and len(backup_bytes) == sz:
                    orig_bytes = backup_bytes
                    from_backup += 1

            if not orig_bytes:
                skipped += 1
                continue

            restore_len = min(len(orig_bytes), sz)
            file_off = pe.get_offset_from_rva(rva)
            if file_off is None or file_off + restore_len > len(dll_data):
                skipped += 1
                continue

            dll_data[file_off:file_off + restore_len] = orig_bytes[:restore_len]
            reverted += 1
            if h["type"] == "PATCH":
                reverted_pd2 += 1

        pe.close()

        if reverted:
            with open(path, "wb") as f:
                f.write(dll_data)
            nop_count = reverted - reverted_pd2
            parts = [f"{os.path.basename(path)}: reverted {nop_count} NOP + {reverted_pd2} PD2-addr PATCH hooks"]
            if from_backup:
                parts.append(f"{from_backup} from backup")
            if skipped:
                parts.append(f"{skipped} skipped")
            log.info(f"  {' ('.join(parts)}{')'  if len(parts) > 1 else ''}")

    # Clean up cached PE objects
    for cached in orig_cache.values():
        if cached:
            cached[1].close()


def restore_nop_patches(work_dir: str, catalog: list, orig_dir: str):
    """Restore original .text bytes where PD2 silently NOP'd vanilla code.

    PD2 modifies some .text regions outside the hook catalog (no NOP/PATCH
    entries). These "silent patches" typically replace instructions with NOP
    sleds, leaving parameter pushes orphaned and corrupting the stack.

    This pass compares .text of each transplanted DLL with the backup and
    restores original bytes where the transplanted version has 0x90 but the
    backup doesn't. Regions overlapping with catalog hooks are skipped.
    """
    # Build set of all catalog hook ranges per DLL
    hook_ranges = defaultdict(list)  # dll_lower -> [(rva_start, rva_end)]
    for h in catalog:
        src = h["src"].lower()
        rva = h["rva"]
        sz = h.get("sz", 5)
        hook_ranges[src].append((rva, rva + sz))

    for fname in os.listdir(work_dir):
        if not fname.lower().endswith(('.dll', '.exe')):
            continue
        dll_lower = fname.lower()
        if dll_lower in SKIP_TRANSPLANT_DLLS:
            continue

        # Find backup file
        backup_path = None
        for bf in os.listdir(orig_dir):
            if bf.lower() == dll_lower:
                backup_path = os.path.join(orig_dir, bf)
                break
        if not backup_path:
            continue

        trans_path = os.path.join(work_dir, fname)
        with open(trans_path, "rb") as f:
            trans_data = bytearray(f.read())
        with open(backup_path, "rb") as f:
            backup_data = f.read()

        try:
            pe_trans = pefile.PE(data=bytes(trans_data), fast_load=True)
            pe_bak = pefile.PE(data=backup_data, fast_load=True)
        except pefile.PEFormatError:
            continue

        # Only process .text section
        text_sec = None
        for sec in pe_trans.sections:
            name = sec.Name.rstrip(b'\x00').decode(errors='replace')
            if name == '.text':
                text_sec = sec
                break
        if not text_sec:
            pe_trans.close()
            pe_bak.close()
            continue

        text_rva = text_sec.VirtualAddress
        text_vs = text_sec.Misc_VirtualSize
        trans_off = pe_trans.get_offset_from_rva(text_rva)
        bak_off = pe_bak.get_offset_from_rva(text_rva)
        if trans_off is None or bak_off is None:
            pe_trans.close()
            pe_bak.close()
            continue

        size = min(text_vs, len(trans_data) - trans_off, len(backup_data) - bak_off)

        # Build hook coverage set for this DLL
        hook_rvas = set()
        for rva_s, rva_e in hook_ranges.get(dll_lower, []):
            for r in range(rva_s, rva_e):
                hook_rvas.add(r)

        # Scan for NOP patches: contiguous regions of 0x90 in transplant
        # that differ from backup and aren't in hook catalog
        restored_regions = 0
        restored_bytes = 0
        i = 0
        while i < size:
            rva = text_rva + i
            tb = trans_data[trans_off + i]
            bb = backup_data[bak_off + i]
            if tb == 0x90 and bb != 0x90 and rva not in hook_rvas:
                # Found NOP where backup has non-NOP - scan forward for extent
                nop_start = i
                while i < size:
                    rva_i = text_rva + i
                    if rva_i in hook_rvas:
                        break
                    tb_i = trans_data[trans_off + i]
                    bb_i = backup_data[bak_off + i]
                    if tb_i != bb_i:
                        i += 1
                    elif tb_i == 0x90 and bb_i == 0x90:
                        break
                    else:
                        break
                end = i

                # Extend backward: include adjacent modified bytes before
                # the NOP region (e.g., modified push immediate values)
                start = nop_start
                while start > 0:
                    prev = start - 1
                    prev_rva = text_rva + prev
                    if prev_rva in hook_rvas:
                        break
                    if trans_data[trans_off + prev] != backup_data[bak_off + prev]:
                        start = prev
                    else:
                        break

                if end - start >= 3:  # Only restore patches >= 3 bytes
                    for j in range(start, end):
                        trans_data[trans_off + j] = backup_data[bak_off + j]
                    restored_regions += 1
                    restored_bytes += (end - start)
            else:
                i += 1

        pe_trans.close()
        pe_bak.close()

        if restored_regions:
            with open(trans_path, "wb") as f:
                f.write(trans_data)
            log.info(f"  {fname}: restored {restored_regions} NOP patches "
                     f"({restored_bytes} bytes) from backup")
