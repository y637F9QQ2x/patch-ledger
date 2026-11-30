"""Glue between Binary Ninja views and the pure core.

This module (and ``plugin.py``) are the only places that touch Binary Ninja objects.
Views are used through a small duck-typed surface: ``read``, ``write``,
``parent_view``, ``segments``, ``length``, ``start``, ``file``, metadata and undo
methods.
"""

from __future__ import annotations

import contextlib
import os
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Iterator

import binaryninja

from .core.address import resolve, resolve_from_file
from .core.differ import coalesce, diff_bytes
from .core.errors import ParseError, PatchLedgerError
from .core.formats import MAX_INPUT_SIZE, PatchFormat
from .core.manager import PatchManager, ReconcileResult
from .core.models import UNMAPPED, Patch, Segment, WriteOp, new_patch_id

__all__ = [
    "CORRUPT_METADATA_KEY",
    "LOGGER_NAME",
    "METADATA_KEY",
    "AdapterError",
    "ExportSummary",
    "ImportSummary",
    "ScanCancelled",
    "apply_ops",
    "commit",
    "data_view",
    "default_module_name",
    "export_patches",
    "export_options",
    "get_logger",
    "image_base_of",
    "import_patches",
    "load_ledger",
    "load_synced",
    "original_file_path",
    "peek_ledger",
    "read_location",
    "read_patch",
    "read_patch_file",
    "reconcile",
    "save_ledger",
    "scan_view",
    "segments_of",
    "session_lock",
    "undo_group",
]

METADATA_KEY = "patch_ledger.state"
CORRUPT_METADATA_KEY = "patch_ledger.state.corrupt"
LOGGER_NAME = "Patch Ledger"
SCAN_CHUNK = 4 * 1024 * 1024

_PEEK_CACHE: dict[tuple[int, str], tuple[str, tuple[Segment, ...], PatchManager]] = {}
_PEEK_CACHE_LIMIT = 64
_PEEK_LOCK = threading.Lock()
_SESSION_LOCKS: dict[int, threading.Lock] = {}
_SESSION_LOCKS_GUARD = threading.Lock()
_LOGGERS: dict[int, Any] = {}
_LOGGERS_GUARD = threading.Lock()


class AdapterError(PatchLedgerError):
    """The view does not allow the requested operation."""


class ScanCancelled(PatchLedgerError):
    """The user cancelled a running scan."""


# --------------------------------------------------------------------- logging


class _ModuleLogger:
    """Fallback that prefixes messages and uses the module-level log functions."""

    def __init__(self, bn: Any) -> None:
        self._bn = bn

    def _emit(self, name: str, message: str) -> None:
        func = getattr(self._bn, name, None)
        if callable(func):
            func(f"[{LOGGER_NAME}] {message}")

    def log_info(self, message: str) -> None:
        self._emit("log_info", message)

    def log_warn(self, message: str) -> None:
        self._emit("log_warn", message)

    def log_error(self, message: str) -> None:
        self._emit("log_error", message)


def _session_id(bv: Any) -> int:
    try:
        value = bv.file.session_id
    except Exception:
        return 0
    return value if isinstance(value, int) else 0


def get_logger(bv: Any = None) -> Any:
    """Per-session ``binaryninja.log.Logger`` named "Patch Ledger" (cached)."""
    session = _session_id(bv) if bv is not None else 0
    with _LOGGERS_GUARD:
        cached = _LOGGERS.get(session)
        if cached is not None:
            return cached
        try:
            from binaryninja.log import Logger

            created: Any = Logger(session, LOGGER_NAME)
        except Exception:
            created = _ModuleLogger(binaryninja)
        _LOGGERS[session] = created
        return created


def session_lock(bv: Any) -> threading.Lock:
    """Lock serialising ledger operations on one file session."""
    key = _session_id(bv)
    with _SESSION_LOCKS_GUARD:
        lock = _SESSION_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _SESSION_LOCKS[key] = lock
        return lock


# ------------------------------------------------------------------ geometry


def data_view(bv: Any) -> Any:
    """The view holding the bytes ``bv`` is built on (its parent, or itself if raw)."""
    parent = bv.parent_view
    return bv if parent is None else parent


def segments_of(bv: Any) -> list[Segment]:
    """File-backed segments of ``bv`` as core :class:`Segment` objects.

    A view without a parent is raw data, so addresses and offsets are identical.
    """
    if bv.parent_view is None:
        start = int(bv.start)
        length = int(bv.length)
        return [Segment(start, start, length)] if length > 0 else []
    result: list[Segment] = []
    for segment in bv.segments:
        size = min(int(segment.data_length), int(segment.length))
        if size > 0:
            result.append(Segment(int(segment.start), int(segment.data_offset), size))
    return result


def image_base_of(bv: Any) -> int:
    value = getattr(bv, "image_base", None)
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    return int(bv.start)


def default_module_name(bv: Any) -> str:
    """Base name of the analysed file (used for DIF headers and x64dbg sections).

    Inside a project the project file's name is used, because the file on disk is a
    staged copy with a generated name.
    """
    file = bv.file
    candidates: list[Any] = []
    try:
        project_file = getattr(file, "project_file", None)
        if project_file is not None:
            candidates.append(project_file.name)
    except Exception:
        pass
    candidates += [getattr(file, "original_filename", ""), getattr(file, "filename", "")]
    for candidate in candidates:
        if isinstance(candidate, str) and candidate.strip():
            name = os.path.basename(candidate.strip().replace("\\", "/"))
            if name:
                return name
    return "input"


# ------------------------------------------------------------------- byte I/O


def read_location(bv: Any, addr: int, file_offset: int, size: int) -> bytes | None:
    """Read ``size`` bytes by virtual address, or by file offset when unmapped."""
    if size <= 0:
        return b""
    if addr != UNMAPPED:
        data = bv.read(addr, size)
    elif file_offset != UNMAPPED:
        data = data_view(bv).read(file_offset, size)
    else:
        return None
    data = bytes(data or b"")
    return data if len(data) == size else None


def read_patch(bv: Any, patch: Patch) -> bytes | None:
    """Bytes currently present in ``patch``'s range, or None when unreadable."""
    return read_location(bv, patch.addr, patch.file_offset, patch.size)


def _write(bv: Any, op: WriteOp) -> None:
    if op.addr != UNMAPPED:
        written = bv.write(op.addr, op.data, except_on_relocation=False)
        where = f"{op.addr:#x}"
    else:
        written = data_view(bv).write(op.file_offset, op.data, except_on_relocation=False)
        where = f"file offset {op.file_offset:#x}"
    if written != len(op.data):
        raise AdapterError(f"only {written} of {len(op.data)} bytes could be written at {where}")


def apply_ops(bv: Any, ops: Iterable[WriteOp]) -> int:
    """Perform write operations; returns how many were applied."""
    count = 0
    for op in ops:
        _write(bv, op)
        count += 1
    return count


@contextlib.contextmanager
def undo_group(bv: Any) -> Iterator[None]:
    """Group all changes into one undo step; changes are reverted on an exception."""
    transaction = getattr(bv, "undoable_transaction", None)
    if callable(transaction):
        with transaction():
            yield
        return
    begin = getattr(bv, "begin_undo_actions", None)
    if not callable(begin):
        yield
        return
    state = begin()
    try:
        yield
    except Exception:
        bv.revert_undo_actions(state)
        raise
    bv.commit_undo_actions(state)


# --------------------------------------------------------------- persistence


def _quarantine(bv: Any, stored: Any, reason: str) -> None:
    try:
        copy = stored if isinstance(stored, str) else repr(stored)[: 1 << 20]
        bv.store_metadata(CORRUPT_METADATA_KEY, copy)
        kept = f"a copy was kept in metadata key '{CORRUPT_METADATA_KEY}'"
    except Exception:
        kept = "a copy could not be kept"
    get_logger(bv).log_error(
        f"the stored ledger could not be read ({reason}); {kept} and an empty ledger is used instead"
    )


def load_ledger(bv: Any) -> PatchManager:
    """Load the ledger stored in ``bv``'s metadata (empty when absent or corrupt)."""
    try:
        stored = bv.query_metadata(METADATA_KEY)
    except KeyError:
        return PatchManager()
    if not isinstance(stored, str):
        _quarantine(bv, stored, f"unexpected {type(stored).__name__} value")
        return PatchManager()
    try:
        return PatchManager.from_json(stored)
    except ParseError as exc:
        _quarantine(bv, stored, str(exc))
        return PatchManager()


def peek_ledger(bv: Any) -> PatchManager | None:
    """Read-only, cached ledger for ``is_valid`` callbacks; never writes metadata.

    Addresses are re-derived for the view's current segments (see
    :meth:`PatchManager.remap`).  The returned manager is shared: callers must not
    modify it.
    """
    try:
        stored = bv.query_metadata(METADATA_KEY)
    except KeyError:
        return None
    if not isinstance(stored, str):
        return None
    segments = tuple(segments_of(bv))
    key = (_session_id(bv), str(getattr(bv, "view_type", "")))
    with _PEEK_LOCK:
        cached = _PEEK_CACHE.get(key)
        if cached is not None and cached[0] == stored and cached[1] == segments:
            return cached[2]
    try:
        manager = PatchManager.from_json(stored)
    except ParseError:
        return None
    if segments:
        manager.remap(segments)
    with _PEEK_LOCK:
        if len(_PEEK_CACHE) >= _PEEK_CACHE_LIMIT:
            _PEEK_CACHE.clear()
        _PEEK_CACHE[key] = (stored, segments, manager)
    return manager


def save_ledger(bv: Any, manager: PatchManager) -> None:
    bv.store_metadata(METADATA_KEY, manager.to_json())


def reconcile(bv: Any, manager: PatchManager) -> ReconcileResult:
    """Sync enabled flags with the bytes in ``bv`` (e.g. after an undo)."""
    return manager.reconcile(lambda patch: read_patch(bv, patch))


def load_synced(bv: Any) -> tuple[PatchManager, ReconcileResult]:
    """Load the ledger, re-derive stale addresses from the current segments and
    update enabled flags from the bytes in the view; saves when anything changed."""
    manager = load_ledger(bv)
    segments = segments_of(bv)
    moved = manager.remap(segments) if segments else []
    result = reconcile(bv, manager)
    if moved or result.changed:
        save_ledger(bv, manager)
    return manager, result


def commit(bv: Any, manager: PatchManager, ops: Iterable[WriteOp]) -> int:
    """Apply ``ops`` and store the ledger as one undo step; returns writes applied."""
    pending = list(ops)
    if not pending:
        save_ledger(bv, manager)
        return 0
    with undo_group(bv):
        count = apply_ops(bv, pending)
        save_ledger(bv, manager)
    return count


# ---------------------------------------------------------------------- scan


def original_file_path(bv: Any) -> str | None:
    """Path of the unmodified input file on disk, if it can be found."""
    file = bv.file
    for candidate in (getattr(file, "original_filename", ""), getattr(file, "filename", "")):
        if not isinstance(candidate, str) or not candidate:
            continue
        if candidate.lower().endswith(".bndb"):
            continue
        if os.path.isfile(candidate):
            return candidate
    return None


def scan_view(
    bv: Any,
    manager: PatchManager,
    path: str,
    *,
    progress: Callable[[int, int], None] | None = None,
    is_cancelled: Callable[[], bool] | None = None,
    chunk_size: int | None = None,
) -> list[Patch]:
    """Compare the view's file data with the file at ``path``.

    Bytes already explained by enabled ledger patches are ignored; every other
    difference is returned as a new patch (not yet added to ``manager``) whose
    ``original`` holds the expected bytes.  The data is compared in chunks of
    ``chunk_size`` bytes (default :data:`SCAN_CHUNK`); ``is_cancelled`` is polled
    before each chunk.
    """
    view = data_view(bv)
    if view.parent_view is not None:
        raise AdapterError(
            "this view is not backed directly by a file (for example a container "
            "entry), so it cannot be compared with a file on disk"
        )
    if chunk_size is None:
        chunk_size = SCAN_CHUNK
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    length = int(view.length)
    size = os.path.getsize(path)
    if size != length:
        raise AdapterError(
            f"{os.path.basename(path)} has {size} bytes but the view's file data has "
            f"{length}; choose the unmodified original file"
        )
    found: list[Patch] = []
    with open(path, "rb") as handle:
        offset = 0
        while offset < length:
            if is_cancelled is not None and is_cancelled():
                raise ScanCancelled("scan cancelled")
            count = min(chunk_size, length - offset)
            original = handle.read(count)
            if len(original) != count:
                raise AdapterError("the original file changed while it was being read")
            current = bytes(view.read(offset, count) or b"")
            if len(current) != count:
                raise AdapterError(f"could not read {count} bytes at file offset {offset:#x}")
            expected = bytearray(original)
            manager.overlay(expected, offset)
            found.extend(diff_bytes(expected, current, UNMAPPED, base_offset=offset))
            offset += count
            if progress is not None:
                progress(offset, length)
    return resolve_from_file(coalesce(found), segments_of(bv))


# ----------------------------------------------------------- import / export


@dataclass
class ImportSummary:
    added: list[Patch] = field(default_factory=list)
    written: int = 0
    already_applied: int = 0
    duplicates: int = 0
    mismatched: list[Patch] = field(default_factory=list)
    unreadable: list[Patch] = field(default_factory=list)


def import_patches(
    bv: Any,
    manager: PatchManager,
    patches: Iterable[Patch],
    *,
    apply: bool = True,
    verify_original: bool = True,
) -> ImportSummary:
    """Add parsed patches to the ledger and (optionally) apply them, as one undo step.

    Missing locations are resolved through the view's segments and missing original
    bytes are read from the view.  Patches already in the ledger before the import
    are skipped; patches of the same import may be layered on each other (a JSON
    file can hold an identical patch on top of a disabled one).  With
    ``verify_original``, a patch with recorded original bytes is skipped when the view
    holds neither its patched bytes nor its original bytes; bytes already covered by
    tracked patches are left out of that comparison, because the ledger defines them.
    The ledger is saved.
    """
    summary = ImportSummary()
    resolved = resolve(patches, segments_of(bv))
    tracked = PatchManager(manager)  # the ledger before the import (read only)
    with undo_group(bv):
        for patch in resolved:
            if tracked.find_same(patch) is not None:
                summary.duplicates += 1
                continue
            current = read_patch(bv, patch)
            if current is None:
                summary.unreadable.append(patch)
                continue
            if not patch.original:
                patch = patch.copy(original=current)
            elif verify_original and current != patch.patched:
                covered = manager.coverage(patch)
                if any(
                    not known and seen != expected
                    for known, seen, expected in zip(covered, current, patch.original)
                ):
                    summary.mismatched.append(patch)
                    continue
            changes: dict[str, Any] = {"enabled": patch.enabled and apply}
            if patch.patch_id in manager:
                changes["patch_id"] = new_patch_id()
            patch = patch.copy(**changes)
            ops = manager.add(patch)
            if patch.enabled and current == patch.patched:
                summary.already_applied += 1
            else:
                summary.written += apply_ops(bv, ops)
            summary.added.append(patch)
        save_ledger(bv, manager)
    return summary


def read_patch_file(path: str) -> bytes:
    """Read a patch file from disk with the parsers' size limit."""
    with open(path, "rb") as handle:
        data = handle.read(MAX_INPUT_SIZE + 1)
    if len(data) > MAX_INPUT_SIZE:
        raise ParseError(f"{os.path.basename(path)} is larger than {MAX_INPUT_SIZE} bytes")
    return data


@dataclass
class ExportSummary:
    path: str
    exported: int
    skipped: int


def _read_data_byte(bv: Any, offset: int) -> int | None:
    if offset < 0:
        return None
    data = data_view(bv).read(offset, 1)
    return data[0] if data and len(data) == 1 else None


def export_options(bv: Any, fmt: PatchFormat, *, rle: bool = True) -> dict[str, Any]:
    """Format-specific writer options derived from the view."""
    if fmt.name in ("ips", "ips32"):
        return {"rle": rle, "read_byte": lambda offset: _read_data_byte(bv, offset)}
    if fmt.name == "dif":
        return {"filename": default_module_name(bv)}
    if fmt.name == "x64dbg":
        size = getattr(bv, "address_size", 8)
        width = 2 * size if isinstance(size, int) and not isinstance(size, bool) and size > 0 else 16
        return {
            "module": default_module_name(bv),
            "image_base": image_base_of(bv),
            "width": max(1, min(16, width)),
        }
    return {}


def export_patches(
    bv: Any,
    manager: PatchManager,
    fmt: PatchFormat,
    path: str,
    *,
    enabled_only: bool = True,
    rle: bool = True,
) -> ExportSummary:
    """Write the ledger to ``path`` in ``fmt``.

    JSON always contains every patch.  Other formats contain enabled patches only
    (unless ``enabled_only`` is false) and skip patches lacking what the format needs:
    a file offset for IPS/IPS32/DIF, a virtual address for x64dbg, and known
    original bytes for DIF/x64dbg.  DIF and x64dbg get the original bytes the ledger
    would restore (those of the oldest patch covering each byte), so a patch
    recorded on top of a lower layer that is not exported still gets the file's
    bytes as old values.
    """
    if fmt.name == "json":
        selected = list(manager)
        usable = selected
    else:
        selected = manager.enabled_patches() if enabled_only else list(manager)
        if fmt.name == "x64dbg":
            usable = [patch for patch in selected if patch.addr != UNMAPPED]
        else:
            usable = [patch for patch in selected if patch.file_offset != UNMAPPED]
        if fmt.name in ("dif", "x64dbg"):
            usable = [patch for patch in manager.with_base_originals(usable) if patch.original]
    data = fmt.dumps(usable, **export_options(bv, fmt, rle=rle))
    with open(path, "wb") as handle:
        handle.write(data)
    return ExportSummary(path=path, exported=len(usable), skipped=len(selected) - len(usable))
