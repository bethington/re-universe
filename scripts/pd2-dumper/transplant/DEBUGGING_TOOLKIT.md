# PD2 Transplant Debugging Toolkit

Reference guide for tools and workflows used to debug the PD2-to-vanilla DLL transplant process.

---

## The Problem We're Solving

Transplanted PD2 code runs inside vanilla D2 DLLs but PD2's global state (BSS, globals, TLS) is never initialized. Functions return garbage values that vanilla code uses as pointers → crash. We need tools that let us:

1. **Snapshot** the game right before a crash and replay it
2. **Compare** memory state between a working PD2 game and the transplanted version
3. **Trace** exactly which function wrote a bad value and why
4. **Iterate** rapidly — fix, test, fix, test — without full restart cycles

---

## Core Tools

### WinDbg Time Travel Debugging (TTD)

**What**: Records full process execution into a `.run` file. Replay forward and backward. Query memory writes retroactively.

**Cost**: Free (Microsoft Store → "WinDbg Preview", or Windows SDK)

**Why it's a game-changer**:
- Record the crash ONCE, then debug it forever without reproducing
- Rewind from crash site to find exact instruction that wrote the bad value
- Query all writes to any address across the entire trace
- Supports 32-bit processes natively

**Key commands**:
```
# Record a process
# File → Start debugging → Launch executable (with "Record with Time Travel Debugging" checked)
# Or from CLI:
ttd.exe -launch "C:\Diablo2\ProjectD2\Game.exe" -out C:\tmp\traces

# Replay basics
g-          # run backward
p-          # step backward
!tt 50      # jump to 50% through the trace

# Find all writes to an address (THE killer feature)
dx @$cursession.TTD.Memory(0x6FAB1234, 0x6FAB1238, "w")

# Find all calls to a function
dx @$cursession.TTD.Calls(0x6FAB5678)

# Break on access (works in replay too)
ba w4 0x6FAB1234    # break on 4-byte write to address

# Dump memory at current replay position
dd 0x6FAB1234 L10   # 16 DWORDs starting at address
db 0x6FAB1234 L40   # 64 bytes as hex+ASCII

# Module info
lm                  # list loaded modules
!dh D2Common        # dump PE headers
```

**Practical workflow for our transplant crashes**:
1. Launch transplanted Game.exe under TTD recording
2. Let it crash at D2Common+0x0386A9
3. In replay: `dx @$cursession.TTD.Memory(address_of_bad_value, address_of_bad_value+4, "w")`
4. This shows every instruction that ever wrote to that address, with timestamps
5. Jump to the write event: see which transplanted PD2 function wrote `0x29A`
6. Trace backward from THAT function to see what input it was working with
7. Now we know exactly what data needs to be initialized

---

### x64dbg (use x32dbg for 32-bit)

**What**: Interactive debugger for live debugging. Hardware breakpoints, conditional tracing, log breakpoints.

**Cost**: Free, open-source — https://x64dbg.com/

**Why it matters**: Best for interactive live debugging when you need to poke at a running process.

**Key features**:
```
# Hardware write breakpoint (up to 4 simultaneous)
# Right-click address in dump → Breakpoint → Hardware, Write → DWORD

# Conditional breakpoint (break only when condition is true)
# Edit breakpoint → Condition: [eax]==0x0000029A

# Log breakpoint (log without stopping)
# Edit breakpoint → Log Text: "EAX={eax} [ESP+4]={[esp+4]}" → Break: Never

# Conditional trace (log every instruction until condition)
# Debug → Trace over until condition → Condition: eip==0x6FAB1234

# Memory map
# View → Memory Map (shows all mapped sections per DLL)

# Patch and test in-place
# Right-click instruction → Assemble → type new instruction
# File → Patch file → save patched DLL
```

**When to use over WinDbg TTD**:
- Quick interactive exploration
- Patching instructions on the fly to test fixes
- When you want to modify memory/registers and continue execution
- Attaching to already-running process

---

### Frida — Dynamic Instrumentation

**What**: Inject JavaScript hooks into a running process. No compilation, hot-reload.

**Cost**: Free, open-source — https://frida.re/

**Install**: `pip install frida-tools frida`

**Why it matters**: Fastest way to instrument a WORKING PD2 game to see what correct behavior looks like.

**Example scripts**:
```javascript
// Attach to running Game.exe
// frida -p <pid> -l script.js

// Log return value of a specific PD2 function
Interceptor.attach(ptr("0x6FAB1234"), {
    onEnter(args) {
        console.log("Called with arg0=" + args[0] + " arg1=" + args[1]);
    },
    onLeave(retval) {
        console.log("Returned: " + retval);
    }
});

// Monitor all writes to a global variable
MemoryAccessMonitor.enable([{
    base: ptr("0x6FAC0000"),
    size: 0x1000
}], {
    onAccess(details) {
        if (details.operation === 'write') {
            console.log(details.from + " wrote " + details.address);
        }
    }
});

// Read a struct from memory
var base = Module.findBaseAddress("D2Common.dll");
var data = ptr(base).add(0xA0000);  // .data section
console.log(hexdump(data, { length: 64 }));

// Hook by export name
var func = Module.findExportByName("D2Common.dll", "Ordinal10001");
Interceptor.attach(func, { ... });
```

**Practical workflow**:
1. Launch game normally WITH PD2 DLLs
2. `frida -n Game.exe -l monitor_globals.js`
3. Script dumps D2Common's .data section after initialization
4. Save that dump → compare against transplanted version's .data section
5. Differences reveal which globals need initialization

---

### ReClass.NET — Live Structure Viewer

**What**: Point at a memory address, see it as a live-updating C struct. Define field types interactively.

**Cost**: Free, open-source — https://github.com/ReClassNET/ReClass.NET

**Why it matters**: Visual, real-time comparison of data structures between two game instances.

**Workflow**:
1. Open two ReClass.NET instances
2. Instance A → attach to PD2 game, navigate to D2Common.dll .data + offset
3. Instance B → attach to transplanted game, same offset
4. See live values side by side
5. Define struct fields (int, pointer, float, array) as you discover them
6. Export C struct definitions for use in scripts

---

### pymem — Python Memory Access

**What**: Python library for reading/writing process memory. Build custom diffing tools.

**Cost**: Free — `pip install pymem`

**Example: Diff .data sections between two game instances**:
```python
import pymem
import struct

def diff_dll_data(pid_pd2, pid_transplant, dll_name, data_rva, data_size):
    """Compare a DLL's .data section between two running game instances."""
    pm1 = pymem.Pymem(pid_pd2)
    pm2 = pymem.Pymem(pid_transplant)

    mod1 = pymem.process.module_from_name(pm1.process_handle, dll_name)
    mod2 = pymem.process.module_from_name(pm2.process_handle, dll_name)

    mem1 = pm1.read_bytes(mod1.lpBaseOfDll + data_rva, data_size)
    mem2 = pm2.read_bytes(mod2.lpBaseOfDll + data_rva, data_size)

    diffs = []
    for i in range(0, data_size, 4):
        v1 = struct.unpack_from('<I', mem1, i)[0]
        v2 = struct.unpack_from('<I', mem2, i)[0]
        if v1 != v2:
            diffs.append((i, v1, v2))
            print(f"  +0x{i:06X}: PD2=0x{v1:08X}  TRANSPLANT=0x{v2:08X}")

    print(f"\n{len(diffs)} differing DWORDs out of {data_size // 4} total")
    return diffs

# Usage:
# diff_dll_data(1234, 5678, "D2Common.dll", 0xA0000, 0x20000)
```

---

### Cheat Engine

**What**: Memory scanner / editor. Find values, track changes, attach to processes.

**Cost**: Free, open-source — https://cheatengine.org/

**Key features for our use case**:
- "First scan" → "Changed value" / "Unchanged value" scanning to track which globals get modified during game init
- Memory viewer with real-time hex display
- Pointer scanner (find what points to an address)
- Structure dissector (like ReClass but built-in)
- Lua scripting for automation

---

## Support Tools

### ProcDump (Sysinternals)

**What**: Capture full process dump (.dmp) on crash or on demand.

**Cost**: Free — https://learn.microsoft.com/en-us/sysinternals/downloads/procdump

```bash
# Dump on crash
procdump.exe -e -ma Game.exe C:\tmp\crash.dmp

# Dump on demand
procdump.exe -ma <pid> C:\tmp\snapshot.dmp
```

### Process Dump (glmcdona)

**What**: Dump all loaded DLL images from a running process to disk.

**Cost**: Free — https://github.com/glmcdona/Process-Dump

```bash
# Dump all modules from process
pd.exe -p <pid> -o C:\tmp\dumped_dlls\
```

Useful for extracting the in-memory version of DLLs after PD2 has modified them.

### VirtualBox / VMware Snapshots

**What**: Run the game in a VM. Snapshot with game running, restore in ~10 seconds.

**Cost**: VirtualBox is free. VMware Workstation ~$200.

**When to use**: Brute-force snapshot/restore when TTD isn't practical (e.g., testing full game sessions, not just crash reproduction).

---

## Integrated Debugging Suite — The Ideal Workflow

### What Claude Code Would Need (MCP/CLI Integration Wishlist)

To make this debugging loop tight and efficient, the ideal setup is a suite of
scripts and tool connections that Claude Code can drive directly:

#### 1. TTD Controller (CLI/MCP)

A wrapper around WinDbg/TTD that Claude Code can invoke:

```
ttd-tool record --exe "C:\Diablo2\ProjectD2\Game.exe" --args "-w" --out C:\tmp\traces\
ttd-tool query-writes --trace latest --addr 0x6FAB1234 --size 4
ttd-tool query-calls --trace latest --addr 0x6FAB5678
ttd-tool get-memory --trace latest --time <position> --addr 0x6FAB1234 --size 256
ttd-tool get-registers --trace latest --time <position>
ttd-tool list-modules --trace latest
ttd-tool get-stack --trace latest --time <position>
```

This would let Claude Code:
- Launch recordings
- Query the trace for memory writes, function calls
- Inspect memory/registers at any point in the trace
- All without manual WinDbg interaction

#### 2. Live Process Inspector (Python/MCP)

A Python service that attaches to running game processes:

```
proc-inspect attach --name Game.exe --tag pd2
proc-inspect attach --name Game.exe --tag transplant
proc-inspect read-memory --tag pd2 --module D2Common.dll --rva 0xA0000 --size 0x20000
proc-inspect diff --tag1 pd2 --tag2 transplant --module D2Common.dll --section .data
proc-inspect watch --tag transplant --module D2Common.dll --rva 0x386A0 --size 16 --poll 1s
proc-inspect dump-section --tag pd2 --module D2Common.dll --section .data --out C:\tmp\d2common_data_pd2.bin
proc-inspect list-modules --tag pd2
```

This would let Claude Code:
- Attach to both PD2 and transplanted game instances
- Diff memory sections on demand
- Watch specific addresses for changes
- Dump initialized data for embedding in transplanted DLLs

#### 3. Frida Bridge (MCP)

A bridge that lets Claude Code inject and manage Frida scripts:

```
frida-bridge attach --pid 1234
frida-bridge hook --module D2Common.dll --rva 0x12345 --log-args --log-retval
frida-bridge hook --address 0x6FAB1234 --on-enter "console.log(hexdump(args[0], {length:32}))"
frida-bridge read-memory --address 0x6FAB1234 --size 64
frida-bridge unhook --id <hook-id>
frida-bridge list-hooks
```

This would let Claude Code:
- Instrument a working PD2 game to observe correct behavior
- Compare function return values between PD2 and transplanted
- Dynamically add/remove hooks as investigation progresses

#### 4. Game Launcher + Crash Analyzer (CLI)

An enhanced version of our existing debug_launch.py:

```
game-debug launch --config transplant --timeout 120
game-debug launch --config pd2 --timeout 120
game-debug get-crash-info          # returns crash addr, registers, stack, loaded modules
game-debug get-dll-bases            # returns base address of every loaded DLL
game-debug wait-for-load            # blocks until all DLLs are loaded, returns status
game-debug terminate
```

#### 5. PE Analysis Tool (CLI)

Quick PE inspection without needing to write Python:

```
pe-tool sections D2Common.dll          # list sections with RVA, size, characteristics
pe-tool relocs D2Common.dll            # list relocation entries
pe-tool imports D2Common.dll           # list imports
pe-tool diff-sections old.dll new.dll  # diff section contents
pe-tool validate D2Common.dll          # check for corrupt relocs, bad RVAs, etc.
```

### The Dream Loop

With all of the above integrated, the debugging cycle becomes:

```
1. Claude Code launches transplanted game via game-debug
2. Game crashes → crash info returned automatically
3. Claude Code queries TTD trace: "who wrote the bad value?"
4. Claude Code attaches to working PD2 game: "what's the correct value?"
5. Claude Code diffs .data sections: "which globals are wrong?"
6. Claude Code patches transplant_v2.py to initialize those globals
7. Claude Code rebuilds DLLs, deploys, launches again
8. Repeat from step 2 until no crash
```

Each iteration takes minutes instead of hours. Claude Code drives every step
programmatically — no manual debugger interaction needed.

---

## Quick Reference: Which Tool When

| Situation | Tool |
|-----------|------|
| Game crashes, need to find root cause | WinDbg TTD (record → replay → query) |
| Need to compare memory between PD2 and transplanted | pymem diff script or ReClass.NET |
| Need to see what a PD2 function returns in normal operation | Frida |
| Need to patch an instruction and test immediately | x64dbg (assemble in place) |
| Need to track which globals change during game init | Cheat Engine (changed value scan) |
| Need to iterate on crashes without full restart | VirtualBox snapshot (or TTD replay) |
| Need to dump PD2's initialized .data for embedding | pymem or dump_pd2_data.py |
| Need to validate transplanted PE structure | pe-tool or pefile in Python |
