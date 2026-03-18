"""Transplant v2: Recursive transplant of hook functions from PD2 DLLs.

Recursively follows internal CALL/JMP instructions within transplanted
functions to capture the entire dependency tree, eliminating the need
for PD2 DLLs at runtime.

Data references are handled by:
1. Using PE relocation tables to precisely identify absolute addresses
2. Copying referenced data ranges from PD2 DLLs into .xdat sections
3. Patching all absolute addresses in transplanted code to point to .xdat
"""
import logging

logging.basicConfig(level=logging.INFO, format="%(message)s")

from .main import main  # noqa: E402

__all__ = ["main"]
