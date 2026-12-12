"""Pure-Python core of Patch Ledger (standard library only, no Binary Ninja imports)."""

from __future__ import annotations

from .address import file_to_va, resolve, resolve_from_file, resolve_from_va, va_to_file
from .differ import apply_patches, coalesce, diff_bytes, merge_runs
from .errors import (
    AddressError,
    FormatError,
    LedgerError,
    NewerVersionError,
    ParseError,
    PatchLedgerError,
    UnknownPatchError,
)
from .formats import DIF, FORMATS, IPS, IPS32, JSON, X64DBG, get_format
from .manager import PatchManager, ReconcileResult, detect_conflicts
from .models import UNMAPPED, Patch, Segment, WriteOp, new_patch_id

__all__ = [
    "DIF",
    "FORMATS",
    "IPS",
    "IPS32",
    "JSON",
    "UNMAPPED",
    "X64DBG",
    "AddressError",
    "FormatError",
    "LedgerError",
    "NewerVersionError",
    "ParseError",
    "Patch",
    "PatchLedgerError",
    "PatchManager",
    "ReconcileResult",
    "Segment",
    "UnknownPatchError",
    "WriteOp",
    "apply_patches",
    "coalesce",
    "detect_conflicts",
    "diff_bytes",
    "file_to_va",
    "get_format",
    "merge_runs",
    "new_patch_id",
    "resolve",
    "resolve_from_file",
    "resolve_from_va",
    "va_to_file",
]
