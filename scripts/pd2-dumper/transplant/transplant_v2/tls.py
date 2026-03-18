"""TLS directory injection and static variable initialization."""
from __future__ import annotations

import logging
import os
import struct

import pefile

from .config import TLS_CONFIG
from .pe_mutate import rebuild_relocs
from transplant import _align

log = logging.getLogger("transplant_v2")


def _scan_tls_accesses(pe, base):
    """Scan .xpat sections for FS:[0x2C] TLS access patterns.

    Returns list of (code_file_offset_of_addr, idx_rva_or_abs, idx_value) for
    each TLS access found.  For local references (address within this DLL),
    idx_rva_or_abs is the RVA and idx_value is the on-disk value.  For
    cross-DLL references (address in another DLL), idx_rva_or_abs is the
    absolute address (> SizeOfImage) and idx_value is None.
    """
    tls_pattern = bytes([0x64, 0xA1, 0x2C, 0x00, 0x00, 0x00])
    soi = pe.OPTIONAL_HEADER.SizeOfImage
    hits = []
    for sec in pe.sections:
        if b'.xpat' not in sec.Name:
            continue
        data = sec.get_data()
        sec_va = sec.VirtualAddress
        pos = 0
        while True:
            idx = data.find(tls_pattern, pos)
            if idx == -1:
                break
            # Look for MOV reg, [imm32] within next 20 bytes
            after = data[idx + 6:idx + 30]
            for i in range(len(after) - 5):
                if after[i:i + 2] in (b'\x8B\x0D', b'\x8B\x1D',
                                       b'\x8B\x35', b'\x8B\x3D'):
                    addr = struct.unpack_from('<I', after, i + 2)[0]
                    code_rva = sec_va + idx + 6 + i + 2
                    file_off = pe.get_offset_from_rva(code_rva)
                    if base <= addr < base + soi:
                        # Local reference — within this DLL
                        idx_rva = addr - base
                        try:
                            val = struct.unpack('<I', pe.get_data(idx_rva, 4))[0]
                        except Exception:
                            val = None
                        hits.append((file_off, idx_rva, val))
                    elif addr >= 0x10000:
                        # Cross-DLL reference — store absolute address, no value
                        hits.append((file_off, addr, None))
                    break
                elif after[i] == 0xA1:
                    addr = struct.unpack_from('<I', after, i + 1)[0]
                    code_rva = sec_va + idx + 6 + i + 1
                    file_off = pe.get_offset_from_rva(code_rva)
                    if base <= addr < base + soi:
                        idx_rva = addr - base
                        try:
                            val = struct.unpack('<I', pe.get_data(idx_rva, 4))[0]
                        except Exception:
                            val = None
                        hits.append((file_off, idx_rva, val))
                    elif addr >= 0x10000:
                        hits.append((file_off, addr, None))
                    break
            pos = idx + 1
    return hits


def inject_tls_directories(work_dir: str):
    """Post-processing: add PE TLS directories to host D2 DLLs.

    For each PD2 DLL that uses __declspec(thread) (PE TLS), a designated
    host D2 DLL gets a PE TLS directory. The Windows loader then automatically
    allocates a TLS slot and writes the index to the .xdat location where
    transplanted code expects it.

    Non-host D2 DLLs that contain code from the same PD2 source get their
    _tls_index references patched to point to the host's .xdat address.
    """
    # Build on_disk_value -> pd2_name mapping
    val_to_pd2 = {}
    for pd2_name, cfg in TLS_CONFIG.items():
        val_to_pd2[cfg["on_disk_value"]] = pd2_name

    # Step 1: Scan all output DLLs for TLS accesses
    all_accesses = {}  # dll_name -> [(file_off, idx_rva, value), ...]
    dll_bases = {}  # dll_name -> ImageBase
    for fname in os.listdir(work_dir):
        if not fname.lower().endswith('.dll'):
            continue
        path = os.path.join(work_dir, fname)
        pe = pefile.PE(path)
        base = pe.OPTIONAL_HEADER.ImageBase
        dll_bases[fname] = base
        hits = _scan_tls_accesses(pe, base)
        if hits:
            all_accesses[fname] = hits
        pe.close()

    if not all_accesses:
        return

    # Step 2: For each PD2 TLS source, find host's _tls_index RVA
    # and add PE TLS directory to host
    host_tls_info = {}  # pd2_name -> (host_dll, host_base, host_idx_rva)

    for pd2_name, cfg in TLS_CONFIG.items():
        host_dll = cfg["host"]
        on_disk_val = cfg["on_disk_value"]
        host_hits = all_accesses.get(host_dll, [])

        # Find the _tls_index .xdat RVA in the host
        host_idx_rva = None
        for file_off, idx_rva, val in host_hits:
            if val == on_disk_val:
                host_idx_rva = idx_rva
                break

        if host_idx_rva is None:
            # Host DLL doesn't have TLS accesses from this PD2 source
            # Check if ANY DLL has it — pick an alternate host
            for dll_name, hits in all_accesses.items():
                for file_off, idx_rva, val in hits:
                    if val == on_disk_val:
                        host_dll = dll_name
                        host_idx_rva = idx_rva
                        cfg["host"] = host_dll
                        break
                if host_idx_rva is not None:
                    break

        if host_idx_rva is None:
            continue

        host_base = dll_bases[host_dll]
        host_tls_info[pd2_name] = (host_dll, host_base, host_idx_rva)

        # Add PE TLS directory to the host DLL
        host_path = os.path.join(work_dir, host_dll)
        with open(host_path, "rb") as f:
            dll_data = bytearray(f.read())

        pe = pefile.PE(data=bytes(dll_data), fast_load=True)

        # Check if DLL already has a TLS directory
        tls_dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[9]
        if tls_dd.VirtualAddress and tls_dd.Size:
            log.info(f"  {host_dll}: already has TLS directory, skipping")
            pe.close()
            continue

        # Find the section containing the _tls_index variable
        idx_sec = None
        for sec in pe.sections:
            if sec.VirtualAddress <= host_idx_rva < sec.VirtualAddress + max(
                    sec.Misc_VirtualSize, sec.SizeOfRawData):
                idx_sec = sec
                break

        if idx_sec is None:
            log.warning(f"  {host_dll}: can't find section for _tls_index at "
                        f"RVA 0x{host_idx_rva:06X}")
            pe.close()
            continue

        # Append TLS structures to the end of the _tls_index section.
        # Layout: [static_bufs...] [template_data] [callbacks(4B)] [TLS_DIR(24B)]
        template = bytearray(cfg["template"])
        ptr_offsets = cfg.get("ptr_offsets", [])
        sec_hdr_off = idx_sec.get_file_offset()
        old_vsize = idx_sec.Misc_VirtualSize
        old_raw = idx_sec.SizeOfRawData

        # Align append offset to 4 bytes
        append_voffset = (old_vsize + 3) & ~3

        # Allocate static buffers for TLS template pointer fields.
        # These are pointed to by the template and get relocated with the DLL.
        STATIC_BUF_SIZE = 64  # bytes per pointer slot
        static_buf_rvas = {}  # ptr_offset -> RVA of its static buffer
        extra_reloc_rvas = []  # reloc entries for template pointer fields
        buf_offset = append_voffset
        for poff in ptr_offsets:
            buf_rva = idx_sec.VirtualAddress + buf_offset
            static_buf_rvas[poff] = buf_rva
            # Patch template to point to this buffer (preferred-base absolute addr)
            struct.pack_into("<I", template, poff, host_base + buf_rva)
            buf_offset += STATIC_BUF_SIZE

        template_rva = idx_sec.VirtualAddress + buf_offset
        callbacks_rva = template_rva + len(template)
        tls_dir_rva = callbacks_rva + 4  # null callbacks array = 4 bytes

        # Build the data to append
        tls_data = bytearray()
        # Padding to alignment
        tls_data.extend(b'\x00' * (append_voffset - old_vsize))
        # Static buffers: first DWORD of each points to itself+4 (self-referential)
        # This handles double-indirection: TLS[0] -> buf -> buf+4 -> writable storage
        extra_reloc_rvas = []
        for poff in ptr_offsets:
            buf_rva = static_buf_rvas[poff]
            buf = bytearray(STATIC_BUF_SIZE)
            # buf[0:4] = absolute address of buf+4
            struct.pack_into("<I", buf, 0, host_base + buf_rva + 4)
            extra_reloc_rvas.append(buf_rva)  # reloc for buf[0]
            tls_data.extend(buf)
        # TLS template data (with patched pointers)
        tls_data.extend(template)
        # Callbacks array (null terminator only)
        tls_data.extend(b'\x00' * 4)
        # IMAGE_TLS_DIRECTORY32
        tls_dir = struct.pack("<IIIIII",
            host_base + template_rva,                    # StartAddressOfRawData
            host_base + template_rva + len(template),    # EndAddressOfRawData
            host_base + host_idx_rva,                    # AddressOfIndex
            host_base + callbacks_rva,                   # AddressOfCallBacks
            0,                                           # SizeOfZeroFill
            cfg["chars"],                                # Characteristics
        )
        tls_data.extend(tls_dir)

        static_total = STATIC_BUF_SIZE * len(ptr_offsets)
        new_vsize = append_voffset + static_total + len(template) + 4 + 24
        new_raw_size = _align(new_vsize, 0x1000)

        # Expand the section's raw data if needed
        sec_file_start = idx_sec.PointerToRawData
        if new_raw_size > old_raw:
            insert_point = sec_file_start + old_raw
            extra = new_raw_size - old_raw
            dll_data[insert_point:insert_point] = b'\x00' * extra

        # Write TLS data
        write_off = sec_file_start + (append_voffset - (append_voffset - old_vsize))
        # Actually: file offset = PointerToRawData + virtual_offset_within_section
        write_off = sec_file_start + old_vsize
        # Write padding + template + callbacks + directory
        dll_data[write_off:write_off + len(tls_data)] = tls_data

        # Update section header: VirtualSize
        struct.pack_into("<I", dll_data, sec_hdr_off + 8, new_vsize)
        # Update section header: SizeOfRawData
        struct.pack_into("<I", dll_data, sec_hdr_off + 16, new_raw_size)
        # Ensure WRITE on section (loader needs to write AddressOfIndex)
        old_chars = struct.unpack_from("<I", dll_data, sec_hdr_off + 36)[0]
        struct.pack_into("<I", dll_data, sec_hdr_off + 36,
                         old_chars | 0x80000000)  # IMAGE_SCN_MEM_WRITE

        # Update SizeOfImage if needed
        new_soi = _align(idx_sec.VirtualAddress + new_vsize, 0x1000)
        old_soi = pe.OPTIONAL_HEADER.SizeOfImage
        if new_soi > old_soi:
            soi_off = pe.OPTIONAL_HEADER.get_file_offset() + 56
            struct.pack_into("<I", dll_data, soi_off, new_soi)

        # Update DataDirectory[9] (TLS)
        dd_off = pe.OPTIONAL_HEADER.get_file_offset() + 96 + 9 * 8
        struct.pack_into("<II", dll_data, dd_off, tls_dir_rva, 24)

        pe.close()

        # Add relocation entries for the TLS directory's absolute addresses
        # AND for template pointer fields (so they're adjusted when DLL is relocated)
        tls_reloc_rvas = [
            tls_dir_rva + 0,   # StartAddressOfRawData
            tls_dir_rva + 4,   # EndAddressOfRawData
            tls_dir_rva + 8,   # AddressOfIndex
            tls_dir_rva + 12,  # AddressOfCallBacks
        ]
        # Also add reloc entries for template pointer fields and static buffer pointers
        for poff in ptr_offsets:
            tls_reloc_rvas.append(template_rva + poff)  # template -> static buf
        tls_reloc_rvas.extend(extra_reloc_rvas)  # static buf[0] -> buf+4
        dll_data = rebuild_relocs(dll_data, tls_reloc_rvas)

        with open(host_path, "wb") as f:
            f.write(dll_data)

        buf_info = f", {len(ptr_offsets)} static bufs" if ptr_offsets else ""
        log.info(f"  {host_dll}: added PE TLS directory for {pd2_name} "
                 f"(template={len(template)}B, _tls_index at RVA 0x{host_idx_rva:06X}"
                 f"{buf_info})")

    # Build reverse lookup: host_abs_addr -> (pd2_name, host_dll, host_base, host_idx_rva)
    # Used to resolve cross-DLL TLS references by target absolute address.
    host_addr_to_pd2 = {}
    for pd2_name, (host_dll, host_base, host_idx_rva) in host_tls_info.items():
        host_abs = host_base + host_idx_rva
        host_addr_to_pd2[host_abs] = (pd2_name, host_dll, host_base, host_idx_rva)

    # Step 3: Patch non-host DLLs to reference host's _tls_index address
    for dll_name, hits in all_accesses.items():
        path = os.path.join(work_dir, dll_name)
        with open(path, "rb") as f:
            dll_data = bytearray(f.read())

        patched = 0
        for file_off, idx_rva_or_abs, val in hits:
            pd2_name = None
            host_dll = host_base = host_idx_rva = None

            if val is not None and val in val_to_pd2:
                # Local reference with known on-disk value
                pd2_name = val_to_pd2[val]
            elif val is None and idx_rva_or_abs in host_addr_to_pd2:
                # Cross-DLL reference: absolute address matches a known host
                pd2_name = host_addr_to_pd2[idx_rva_or_abs][0]

            if pd2_name is None or pd2_name not in host_tls_info:
                continue
            host_dll, host_base, host_idx_rva = host_tls_info[pd2_name]

            if dll_name == host_dll:
                # This DLL IS the host — _tls_index is local, no patching needed
                continue

            # Patch the instruction's address operand to point to host's _tls_index
            host_abs_addr = host_base + host_idx_rva
            struct.pack_into("<I", dll_data, file_off, host_abs_addr)
            patched += 1

        if patched:
            with open(path, "wb") as f:
                f.write(dll_data)
            log.info(f"  {dll_name}: patched {patched} TLS references to "
                     f"cross-DLL host addresses")


def init_tls_static_vars(work_dir: str):
    """Post-processing: initialize MSVC CRT TLS static variables in .xpat.

    Transplanted PD2 code using __declspec(thread) has MSVC CRT accessor
    functions that return pointers to static variables. These variables should
    be initialized by the CRT's DllMain, but since PD2 DLLs aren't loaded,
    they remain NULL. This causes crashes when dereferenced.

    Fix: find all TLS getter functions by pattern, extract the static variable
    RVAs they return, and initialize them to point to a shared writable buffer.
    """
    # TLS getter pattern: MOV EAX, FS:[0x2C]; MOV ECX, [_tls_index]; MOV ECX, [EAX+ECX*4]
    TLS_BLOCK_ACCESS = bytes([0x64, 0xA1, 0x2C, 0x00, 0x00, 0x00, 0x8B, 0x0D])
    TLS_DEREF = bytes([0x8B, 0x0C, 0x88])
    SLOT_SIZE = 64  # bytes per TLS variable slot

    for fname in os.listdir(work_dir):
        if not fname.lower().endswith('.dll'):
            continue
        path = os.path.join(work_dir, fname)
        with open(path, "rb") as f:
            dll_data = bytearray(f.read())

        pe = pefile.PE(data=bytes(dll_data), fast_load=True)
        base = pe.OPTIONAL_HEADER.ImageBase
        soi = pe.OPTIONAL_HEADER.SizeOfImage

        xpat_sec = None
        for sec in pe.sections:
            if b'.xpat' in sec.Name:
                xpat_sec = sec
                break
        if xpat_sec is None:
            pe.close()
            continue

        xpat_data = pe.get_data(xpat_sec.VirtualAddress, xpat_sec.Misc_VirtualSize)

        # Find all TLS getter return variable RVAs
        var_rvas = []
        i = 0
        while i < len(xpat_data) - 30:
            if (xpat_data[i:i+8] == TLS_BLOCK_ACCESS
                    and xpat_data[i+12:i+15] == TLS_DEREF):
                # Found TLS block access. Scan ahead for MOV EAX, imm32 (B8)
                for j in range(15, min(50, len(xpat_data) - i - 5)):
                    if xpat_data[i+j] == 0xB8:
                        addr = struct.unpack_from("<I", xpat_data, i+j+1)[0]
                        if base <= addr < base + soi:
                            rva = addr - base
                            if rva not in var_rvas:
                                var_rvas.append(rva)
                        break
                i += 15
            else:
                i += 1

        if not var_rvas:
            pe.close()
            continue

        # Allocate a shared buffer at the end of .xpat for all TLS variables
        sec_hdr_off = xpat_sec.get_file_offset()
        old_vsize = xpat_sec.Misc_VirtualSize
        old_raw = xpat_sec.SizeOfRawData

        buf_voffset = (old_vsize + 3) & ~3
        total_buf_size = SLOT_SIZE * len(var_rvas)
        new_vsize = buf_voffset + total_buf_size
        new_raw = _align(new_vsize, 0x1000)

        # Check if there's room to grow .xpat without overlapping next section
        next_sec_va = None
        for sec in pe.sections:
            if sec.VirtualAddress > xpat_sec.VirtualAddress:
                if next_sec_va is None or sec.VirtualAddress < next_sec_va:
                    next_sec_va = sec.VirtualAddress
        available_va = (next_sec_va - xpat_sec.VirtualAddress) if next_sec_va else 0x7FFFFFFF
        if new_vsize > available_va:
            pe.close()
            log.warning(f"  {fname}: skipping TLS init (need 0x{new_vsize:X}, "
                        f"available 0x{available_va:X} before next section)")
            continue

        # Expand raw data if needed
        sec_file_start = xpat_sec.PointerToRawData
        if new_raw > old_raw:
            insert_point = sec_file_start + old_raw
            extra = new_raw - old_raw
            dll_data[insert_point:insert_point] = b'\x00' * extra
            # Update subsequent sections' PointerToRawData
            sec_table_off = (pe.FILE_HEADER.get_file_offset() + 20 +
                             pe.FILE_HEADER.SizeOfOptionalHeader)
            for si in range(pe.FILE_HEADER.NumberOfSections):
                s_off = sec_table_off + si * 40
                s_prd = struct.unpack_from("<I", dll_data, s_off + 20)[0]
                if s_prd > sec_file_start:
                    struct.pack_into("<I", dll_data, s_off + 20, s_prd + extra)

        # Update .xpat section header
        struct.pack_into("<I", dll_data, sec_hdr_off + 8, new_vsize)
        struct.pack_into("<I", dll_data, sec_hdr_off + 16, new_raw)

        # Update SizeOfImage if needed
        new_soi = _align(xpat_sec.VirtualAddress + new_vsize,
                         pe.OPTIONAL_HEADER.SectionAlignment)
        if new_soi > soi:
            soi_off = pe.OPTIONAL_HEADER.get_file_offset() + 56
            struct.pack_into("<I", dll_data, soi_off, new_soi)

        pe.close()

        # Initialize each static variable to point to its buffer slot
        reloc_rvas = []
        for idx, var_rva in enumerate(var_rvas):
            slot_rva = xpat_sec.VirtualAddress + buf_voffset + idx * SLOT_SIZE
            slot_abs = base + slot_rva
            # Write the slot address into the static variable
            var_file_off = None
            for sec in pefile.PE(data=bytes(dll_data), fast_load=True).sections:
                if sec.VirtualAddress <= var_rva < sec.VirtualAddress + max(
                        sec.Misc_VirtualSize, sec.SizeOfRawData):
                    var_file_off = sec.PointerToRawData + (var_rva - sec.VirtualAddress)
                    break
            if var_file_off is not None and var_file_off + 4 <= len(dll_data):
                struct.pack_into("<I", dll_data, var_file_off, slot_abs)
                reloc_rvas.append(var_rva)

        # Add relocation entries for the initialized variables
        if reloc_rvas:
            dll_data = rebuild_relocs(dll_data, reloc_rvas)

        with open(path, "wb") as f:
            f.write(dll_data)
        log.info(f"  {fname}: initialized {len(reloc_rvas)} TLS static variables "
                 f"with buffer slots ({total_buf_size}B total)")
