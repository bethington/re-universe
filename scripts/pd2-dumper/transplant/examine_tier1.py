"""Examine the Tier 1 functions in detail before transplanting."""
import json
import struct
import os
import pefile

backup_dir = r"C:\Diablo2\ProjectD2_backup"
output_dir = r"C:\Users\benam\source\docker\re-universe\scripts\pd2-dumper\output_exe"
report_path = os.path.join(output_dir, "_metadata", "dump_report.json")

with open(report_path) as f:
    report = json.load(f)

modules = {}
for m in report["modules"]:
    modules[m["name"].lower()] = int(m["base_address"], 16)


def hexdump(data, base_addr, max_bytes=64):
    for i in range(0, min(len(data), max_bytes), 16):
        hex_part = " ".join(f"{data[i+j]:02X}" if i+j < len(data) else "  " for j in range(16))
        ascii_part = "".join(chr(data[i+j]) if 32 <= data[i+j] < 127 else "." for j in range(16) if i+j < len(data))
        print(f"  0x{base_addr + i:08X}:  {hex_part}  {ascii_part}")


def disasm_simple(data, base_addr, max_bytes=64):
    """Very basic x86 disassembly for common patterns."""
    i = 0
    while i < min(len(data), max_bytes):
        addr = base_addr + i
        b = data[i]

        if b == 0xC3:
            print(f"  0x{addr:08X}:  C3                    RET")
            i += 1; continue
        if b == 0xC2 and i + 2 < len(data):
            imm = struct.unpack_from("<H", data, i+1)[0]
            print(f"  0x{addr:08X}:  C2 {imm:04X}               RET {imm}")
            i += 3; continue
        if b == 0xE8 and i + 4 < len(data):
            rel = struct.unpack_from("<i", data, i+1)[0]
            target = addr + 5 + rel
            print(f"  0x{addr:08X}:  E8 {data[i+1]:02X}{data[i+2]:02X}{data[i+3]:02X}{data[i+4]:02X}          CALL 0x{target:08X}")
            i += 5; continue
        if b == 0xE9 and i + 4 < len(data):
            rel = struct.unpack_from("<i", data, i+1)[0]
            target = addr + 5 + rel
            print(f"  0x{addr:08X}:  E9 {data[i+1]:02X}{data[i+2]:02X}{data[i+3]:02X}{data[i+4]:02X}          JMP  0x{target:08X}")
            i += 5; continue
        if b == 0x90:
            print(f"  0x{addr:08X}:  90                    NOP")
            i += 1; continue
        if b == 0xCC:
            print(f"  0x{addr:08X}:  CC                    INT3")
            i += 1; continue

        # Unknown - print raw bytes
        chunk = min(6, len(data) - i)
        raw = " ".join(f"{data[i+j]:02X}" for j in range(chunk))
        print(f"  0x{addr:08X}:  {raw:<18s}  (raw)")
        i += 1


# ── Function 1: SGD2FreeRes.dll+0x001410 (4 bytes) ──
print("=" * 70)
print("TIER 1, FUNCTION 1: SGD2FreeRes.dll+0x001410")
print("Hooked from: D2CLIENT.dll+0x065407 (CALL)")
print("=" * 70)

pe = pefile.PE(os.path.join(backup_dir, "SGD2FreeRes.dll"), fast_load=True)
pe.parse_data_directories()
base = modules["sgd2freeres.dll"]
rva = 0x001410
off = pe.get_offset_from_rva(rva)
with open(os.path.join(backup_dir, "SGD2FreeRes.dll"), "rb") as f:
    f.seek(off)
    func_bytes = f.read(64)
print(f"\nFunction at RVA 0x{rva:06X} (abs 0x{base+rva:08X}), file offset 0x{off:X}:")
print("\nHexdump:")
hexdump(func_bytes, base + rva)
print("\nDisassembly:")
disasm_simple(func_bytes, base + rva)
pe.close()

# Also show the hook site in D2CLIENT.dll
print("\nHook site in D2CLIENT.dll:")
d2c_pe = pefile.PE(os.path.join(backup_dir, "D2CLIENT.dll"), fast_load=True)
d2c_pe.parse_data_directories()
d2c_base = modules["d2client.dll"]
hook_rva = 0x065407
hook_off = d2c_pe.get_offset_from_rva(hook_rva)
with open(os.path.join(backup_dir, "D2CLIENT.dll"), "rb") as f:
    f.seek(hook_off - 5)
    orig_bytes = f.read(20)
with open(os.path.join(output_dir, "D2CLIENT.dll"), "rb") as f:
    f.seek(hook_off - 5)
    patched_bytes = f.read(20)
print(f"  Original (at 0x{d2c_base+hook_rva-5:08X}):")
hexdump(orig_bytes, d2c_base + hook_rva - 5, 20)
print(f"  Patched:")
hexdump(patched_bytes, d2c_base + hook_rva - 5, 20)
d2c_pe.close()

# ── Function 2: ProjectDiablo.dll+0x1987C0 (5 bytes) ──
print("\n" + "=" * 70)
print("TIER 1, FUNCTION 2: ProjectDiablo.dll+0x1987C0")
print("Hooked from: D2CLIENT.dll+0x0BDEF6 (CALL)")
print("=" * 70)

pe = pefile.PE(os.path.join(backup_dir, "ProjectDiablo.dll"), fast_load=True)
pe.parse_data_directories()
base = modules["projectdiablo.dll"]
rva = 0x1987C0
off = pe.get_offset_from_rva(rva)
with open(os.path.join(backup_dir, "ProjectDiablo.dll"), "rb") as f:
    f.seek(off)
    func_bytes = f.read(64)
print(f"\nFunction at RVA 0x{rva:06X} (abs 0x{base+rva:08X}), file offset 0x{off:X}:")
print("\nHexdump:")
hexdump(func_bytes, base + rva)
print("\nDisassembly:")
disasm_simple(func_bytes, base + rva)
pe.close()

# Hook site
print("\nHook site in D2CLIENT.dll:")
d2c_pe = pefile.PE(os.path.join(backup_dir, "D2CLIENT.dll"), fast_load=True)
d2c_pe.parse_data_directories()
hook_rva = 0x0BDEF6
hook_off = d2c_pe.get_offset_from_rva(hook_rva)
with open(os.path.join(backup_dir, "D2CLIENT.dll"), "rb") as f:
    f.seek(hook_off - 5)
    orig_bytes = f.read(20)
with open(os.path.join(output_dir, "D2CLIENT.dll"), "rb") as f:
    f.seek(hook_off - 5)
    patched_bytes = f.read(20)
print(f"  Original (at 0x{d2c_base+hook_rva-5:08X}):")
hexdump(orig_bytes, d2c_base + hook_rva - 5, 20)
print(f"  Patched:")
hexdump(patched_bytes, d2c_base + hook_rva - 5, 20)
d2c_pe.close()
