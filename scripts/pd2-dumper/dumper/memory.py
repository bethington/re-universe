"""Safe process memory reading with page-walking."""

from __future__ import annotations

import ctypes.wintypes as wt

from . import winapi


def read_process_memory(
    handle: wt.HANDLE, address: int, size: int
) -> bytearray:
    """Read *size* bytes from *address* in the target process.

    Uses VirtualQueryEx to walk memory regions page-by-page.
    Unreadable regions (guard pages, decommitted, PAGE_NOACCESS) are
    filled with 0x00 so the returned buffer is always exactly *size* bytes.
    """
    result = bytearray(size)
    offset = 0

    while offset < size:
        current_addr = address + offset
        remaining = size - offset

        try:
            mbi = winapi.virtual_query_ex(handle, current_addr)
        except OSError:
            # Cannot query — fill rest with zeros and stop
            break

        # How many bytes of this region overlap with our requested range?
        region_start = mbi.BaseAddress or 0
        region_end = region_start + mbi.RegionSize
        chunk_end = min(address + size, region_end)
        chunk_size = chunk_end - current_addr
        if chunk_size <= 0:
            # Shouldn't happen, but guard against infinite loop
            offset += 0x1000
            continue

        # Only read committed, accessible pages
        readable = (
            mbi.State == winapi.MEM_COMMIT
            and not (mbi.Protect & winapi.PAGE_NOACCESS)
            and not (mbi.Protect & winapi.PAGE_GUARD)
        )

        if readable:
            try:
                data, n_read = winapi.read_process_memory_raw(
                    handle, current_addr, chunk_size
                )
                result[offset : offset + n_read] = data
                # Any shortfall is already zero in the bytearray
            except OSError:
                pass  # Leave zeros

        offset += chunk_size

    return result
