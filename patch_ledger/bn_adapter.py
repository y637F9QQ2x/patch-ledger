"""Glue between Binary Ninja views and the pure core.

This module (and ``plugin.py``) are the only places that touch Binary Ninja objects.
Views are used through a small duck-typed surface: ``read``, ``write``,
``parent_view``, ``segments``, ``length``, ``start``, ``file``, metadata and undo
methods.
"""

from __future__ import annotations

import collections
import contextlib
import os
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Iterator

import binaryninja

from .core.address import resolve, resolve_from_file
from .core.differ import coalesce, diff_bytes
from .core.errors import LedgerError, NewerVersionError, ParseError, PatchLedgerError
from .core.formats import (
    MAX_INPUT_SIZE,
    MAX_PATCHES,
    MAX_RECORDS,
    MAX_TOTAL_BYTES,
    IPSFormat,
    PatchFormat,
)
from .core.manager import AddressIndex, CoverageIndex, PatchManager, ReconcileResult, layer_key
from .core.models import UNMAPPED, Patch, Segment, WriteOp, new_patch_id

__all__ = [
    "CORRUPT_METADATA_KEY",
    "LOGGER_NAME",
    "METADATA_KEY",
    "REVISION_METADATA_KEY",
    "AdapterError",
    "Cancelled",
    "ExportSummary",
    "ImportSummary",
    "LedgerSummary",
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
    "peek_summary",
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
REVISION_METADATA_KEY = "patch_ledger.state.revision"
"""A short random token that :func:`save_ledger` stores after each ledger, so
``is_valid`` callbacks can tell an unchanged ledger without fetching its text."""
LOGGER_NAME = "Patch Ledger"
SCAN_CHUNK = 1024 * 1024
_MAX_REASON = 1000
"""Most characters of an error text that a stored-ledger log line repeats."""

_PEEK_CACHE: collections.OrderedDict[
    tuple[int, str],
    tuple[tuple[str, str], tuple[Segment, ...], PatchManager | None, LedgerSummary | None],
] = collections.OrderedDict()
"""Least recently used ledgers parsed for ``is_valid`` callbacks (oldest first), keyed
by session and view type.  Each entry holds the stamp it is valid for (``("revision",
token)``, or ``("text", stored ledger)`` for a ledger stored without a revision), the
segments it was mapped for, the manager and its summary; None marks a stored ledger
that could not be parsed."""
_PEEK_CACHE_LIMIT = 8
_PEEK_LOCK = threading.Lock()
_SESSION_LOCKS: dict[int, threading.Lock] = {}
_SESSION_LOCKS_GUARD = threading.Lock()
_LOGGERS: dict[int, Any] = {}
_LOGGERS_GUARD = threading.Lock()


class AdapterError(PatchLedgerError):
    """The view does not allow the requested operation."""


class Cancelled(PatchLedgerError):
    """The user cancelled a running operation; its changes were not applied."""


class ScanCancelled(Cancelled):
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


def _clip(text: str) -> str:
    """``text`` cut to :data:`_MAX_REASON` characters for a log line."""
    return text if len(text) <= _MAX_REASON else text[:_MAX_REASON] + "..."


def _quarantine(bv: Any, stored: Any, reason: str) -> None:
    try:
        copy = stored if isinstance(stored, str) else repr(stored)[: 1 << 20]
        bv.store_metadata(CORRUPT_METADATA_KEY, copy)
        kept = f"a copy was kept in metadata key '{CORRUPT_METADATA_KEY}'"
    except Exception:
        kept = "a copy could not be kept"
    get_logger(bv).log_error(
        f"the stored ledger could not be read ({_clip(reason)}); {kept} and an empty ledger is used instead"
    )


def load_ledger(bv: Any) -> PatchManager:
    """Load the ledger stored in ``bv``'s metadata (empty when absent or corrupt).

    A ledger written by a newer release raises :class:`LedgerError` instead, so it is
    neither quarantined nor overwritten.
    """
    try:
        stored = bv.query_metadata(METADATA_KEY)
    except KeyError:
        return PatchManager()
    except Exception as exc:  # e.g. RecursionError or TypeError from a damaged database
        reason = _clip(f"{type(exc).__name__}: {exc}")
        get_logger(bv).log_error(
            f"the stored ledger could not be read ({reason}); an empty ledger is used instead"
        )
        return PatchManager()
    if not isinstance(stored, str):
        _quarantine(bv, stored, f"unexpected {type(stored).__name__} value")
        return PatchManager()
    try:
        return PatchManager.from_json(stored)
    except NewerVersionError:
        raise LedgerError(
            "the ledger in this database was written by a newer Patch Ledger; "
            "update the plugin to use or change it"
        ) from None
    except ParseError as exc:
        _quarantine(bv, stored, str(exc))
        return PatchManager()


@dataclass(frozen=True)
class LedgerSummary:
    """What the ``is_valid`` callbacks need to know about a stored ledger."""

    count: int
    has_groups: bool
    addresses: AddressIndex

    @classmethod
    def of(cls, manager: PatchManager) -> LedgerSummary:
        patches = list(manager)
        return cls(len(patches), any(patch.group for patch in patches), AddressIndex(patches))

    def covers(self, addr: int) -> bool:
        """True when a tracked patch covers virtual address ``addr``."""
        return self.addresses.covers(addr)


def _peek_key(bv: Any) -> tuple[int, str]:
    return (_session_id(bv), str(getattr(bv, "view_type", "")))


def _stored_revision(bv: Any) -> str | None:
    try:
        value = bv.query_metadata(REVISION_METADATA_KEY)
    except Exception:
        return None
    return value if isinstance(value, str) and value else None


def _remember(
    key: tuple[int, str],
    stamp: tuple[str, str],
    segments: tuple[Segment, ...],
    manager: PatchManager | None,
) -> LedgerSummary | None:
    summary = None if manager is None else LedgerSummary.of(manager)
    with _PEEK_LOCK:
        _PEEK_CACHE[key] = (stamp, segments, manager, summary)
        _PEEK_CACHE.move_to_end(key)
        while len(_PEEK_CACHE) > _PEEK_CACHE_LIMIT:
            _PEEK_CACHE.popitem(last=False)
    return summary


def _cached(
    key: tuple[int, str], stamp: tuple[str, str], segments: tuple[Segment, ...]
) -> tuple[PatchManager | None, LedgerSummary | None] | None:
    with _PEEK_LOCK:
        cached = _PEEK_CACHE.get(key)
        if cached is None or cached[0] != stamp or cached[1] != segments:
            return None
        _PEEK_CACHE.move_to_end(key)
        return cached[2], cached[3]


def _peek(bv: Any) -> tuple[PatchManager | None, LedgerSummary | None]:
    segments = tuple(segments_of(bv))
    key = _peek_key(bv)
    revision = _stored_revision(bv)
    if revision is not None:
        # The common case: only the short revision token is fetched, not the ledger.
        hit = _cached(key, ("revision", revision), segments)
        if hit is not None:
            return hit
    try:
        stored = bv.query_metadata(METADATA_KEY)
    except Exception:
        return None, None
    if not isinstance(stored, str):
        return None, None
    stamp = ("revision", revision) if revision is not None else ("text", stored)
    if revision is None:
        hit = _cached(key, stamp, segments)
        if hit is not None:
            return hit
    manager: PatchManager | None
    try:
        manager = PatchManager.from_json(stored)
    except ParseError:
        manager = None
    if manager is not None and segments:
        manager.remap(segments)
    return manager, _remember(key, stamp, segments, manager)


def peek_ledger(bv: Any) -> PatchManager | None:
    """Read-only, cached ledger for ``is_valid`` callbacks; never writes metadata.

    Addresses are re-derived for the view's current segments (see
    :meth:`PatchManager.remap`).  The returned manager is shared: callers must not
    modify it.  The cache keeps the :data:`_PEEK_CACHE_LIMIT` most recently used
    ledgers; a stored ledger that cannot be parsed is remembered as well (as None),
    so it is not parsed again for every check until the stored ledger changes.

    A ledger stored by :func:`save_ledger` carries a revision token
    (:data:`REVISION_METADATA_KEY`): while the token and the segments are unchanged
    the cached manager is returned without fetching the ledger text at all.  A ledger
    stored without a token (by an older release, or written directly) is compared by
    its full text instead.
    """
    return _peek(bv)[0]


def peek_summary(bv: Any) -> LedgerSummary | None:
    """Cached :class:`LedgerSummary` of the stored ledger (see :func:`peek_ledger`);
    None when there is no readable ledger."""
    return _peek(bv)[1]


def save_ledger(bv: Any, manager: PatchManager) -> None:
    """Store the ledger; raises :class:`LedgerError` (storing nothing) when it holds
    more than a later load would accept.

    A fresh revision token is stored after the ledger, and the ``is_valid`` cache is
    filled with a copy of ``manager`` (this runs in background tasks), so the next
    menu check neither fetches nor parses the ledger.
    """
    manager.check_capacity()
    key = _peek_key(bv)
    with _PEEK_LOCK:
        _PEEK_CACHE.pop(key, None)  # until the new revision is stored
    bv.store_metadata(METADATA_KEY, manager.to_json())
    revision = new_patch_id()
    bv.store_metadata(REVISION_METADATA_KEY, revision)
    try:
        segments = tuple(segments_of(bv))
        snapshot = manager.copy()
        if segments:
            snapshot.remap(segments)
    except Exception:  # only a cache fill: the next check parses the stored ledger
        return
    _remember(key, ("revision", revision), segments, snapshot)


def reconcile(
    bv: Any, manager: PatchManager, *, checkpoint: Callable[[], None] | None = None
) -> ReconcileResult:
    """Sync enabled flags with the bytes in ``bv`` (e.g. after an undo).

    ``checkpoint`` is called regularly (see :meth:`PatchManager.reconcile`); an
    exception it raises, such as :class:`Cancelled`, propagates and leaves
    ``manager`` unchanged.
    """
    return manager.reconcile(lambda patch: read_patch(bv, patch), checkpoint=checkpoint)


def load_synced(
    bv: Any, *, checkpoint: Callable[[], None] | None = None
) -> tuple[PatchManager, ReconcileResult]:
    """Load the ledger, re-derive stale addresses from the current segments and
    update enabled flags from the bytes in the view; saves when anything changed.

    ``checkpoint`` is passed on to :func:`reconcile`; when it raises, nothing is saved.
    """
    manager = load_ledger(bv)
    segments = segments_of(bv)
    moved = manager.remap(segments) if segments else []
    result = reconcile(bv, manager, checkpoint=checkpoint)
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
    """Path of the unmodified input file on disk, if it can be found.

    UNC and other network paths stored in the database are ignored without touching
    them: checking one would already open a network connection.
    """
    file = bv.file
    for candidate in (getattr(file, "original_filename", ""), getattr(file, "filename", "")):
        if not isinstance(candidate, str) or not candidate:
            continue
        if candidate.startswith(("\\\\", "//")):
            continue
        if candidate.lower().endswith(".bndb"):
            continue
        if os.path.isfile(candidate):
            return candidate
    return None


def _too_many_differences(path: str) -> str:
    return (
        f"more than {MAX_PATCHES} differences (or {MAX_TOTAL_BYTES} differing bytes) compared "
        f"with {os.path.basename(path)}; is this the unmodified original?"
    )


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
    before each chunk.  More differences than the ledger can hold
    (:data:`~.core.formats.MAX_PATCHES` runs or :data:`~.core.formats.MAX_TOTAL_BYTES`
    bytes) raise :class:`AdapterError` as soon as they are seen.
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
    total = 0
    chunks = 0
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
            # A run split at each chunk boundary so far is joined again by coalesce().
            try:
                differences = diff_bytes(
                    expected,
                    current,
                    UNMAPPED,
                    base_offset=offset,
                    max_patches=MAX_PATCHES + chunks - len(found),
                )
            except LedgerError:
                raise AdapterError(_too_many_differences(path)) from None
            total += sum(patch.size for patch in differences)
            if total > MAX_TOTAL_BYTES:
                raise AdapterError(_too_many_differences(path))
            found.extend(differences)
            chunks += 1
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
    original_unknown: list[Patch] = field(default_factory=list)
    """Added patches without recorded original bytes whose patched bytes the view
    already held, so their original bytes stay unknown."""


def import_patches(
    bv: Any,
    manager: PatchManager,
    patches: Iterable[Patch],
    *,
    apply: bool = True,
    verify_original: bool = True,
    progress: Callable[[int, int], None] | None = None,
    is_cancelled: Callable[[], bool] | None = None,
) -> ImportSummary:
    """Add parsed patches to the ledger and (optionally) apply them, as one undo step.

    Missing locations are resolved through the view's segments, and a patch whose
    address no longer maps onto its file offset (it was recorded at another base) is
    relocated by its file offset.  Missing original bytes are read from the view,
    unless the view already holds the patched bytes: the original bytes then stay
    unknown (listed in ``original_unknown``).  Patches already in the ledger before the import
    are skipped; patches of the same import may be layered on each other (a JSON
    file can hold an identical patch on top of a disabled one).  With
    ``verify_original``, a patch with recorded original bytes is skipped when the view
    holds neither its patched bytes nor its original bytes; bytes already covered by
    tracked patches are left out of that comparison, because the ledger defines them.
    The ledger is saved.

    An import that would let more than :data:`~.core.manager.MAX_CLUSTER_SIZE` patches
    overlap raises :class:`LedgerError` before anything is written.  ``progress`` is
    called with ``(done, total)`` and ``is_cancelled`` is polled before each patch;
    cancelling raises :class:`Cancelled` and reverts every write of the import.
    """
    summary = ImportSummary()
    resolved = resolve(patches, segments_of(bv), recheck=True)
    same = {layer_key(patch) for patch in manager}  # the ledger before the import
    candidates = [patch for patch in resolved if layer_key(patch) not in same]
    summary.duplicates = len(resolved) - len(candidates)
    manager.check_cluster_size(candidates)
    covered = CoverageIndex(manager)
    total = len(candidates)
    with undo_group(bv):
        for done, patch in enumerate(candidates):
            if is_cancelled is not None and is_cancelled():
                raise Cancelled("import cancelled")
            if progress is not None:
                progress(done, total)
            current = read_patch(bv, patch)
            if current is None:
                summary.unreadable.append(patch)
                continue
            # Bytes that already hold the patch tell nothing about the original.
            unknown = not patch.original and current == patch.patched
            if not patch.original:
                if not unknown:
                    patch = patch.copy(original=current)
            elif verify_original and current != patch.patched:
                mask = covered.mask(patch)
                if any(
                    not known and seen != expected
                    for known, seen, expected in zip(mask, current, patch.original)
                ):
                    summary.mismatched.append(patch)
                    continue
            changes: dict[str, Any] = {"enabled": patch.enabled and apply}
            if patch.patch_id in manager:
                changes["patch_id"] = new_patch_id()
            patch = patch.copy(**changes)
            ops = manager.add(patch)
            covered.add(patch)
            if patch.enabled and current == patch.patched:
                summary.already_applied += 1
            else:
                summary.written += apply_ops(bv, ops)
            summary.added.append(patch)
            if unknown:
                summary.original_unknown.append(patch)
        if progress is not None:
            progress(total, total)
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
    exceeds_import_limits: bool = False
    """True when Patch Ledger's own reader would reject the file (it is still valid)."""


def _record_count(fmt: PatchFormat, data: bytes) -> int:
    """Records in ``data`` as ``fmt``'s reader counts them against MAX_RECORDS."""
    if fmt.name == "dif":
        return max(0, data.count(b"\n") - 3)  # header, blank line and file name
    if fmt.name == "x64dbg":
        return max(0, data.count(b"\n") - 1)  # the module line
    if isinstance(fmt, IPSFormat):
        size = fmt.offset_size
        position = len(fmt.magic)
        count = 0
        while position + size <= len(data) and data[position : position + size] != fmt.eof:
            length = int.from_bytes(data[position + size : position + size + 2], "big")
            position += size + 2 + (length if length else 3)
            count += 1
        return count
    return 0


def _exceeds_import_limits(fmt: PatchFormat, data: bytes, patches: int) -> bool:
    if len(data) > MAX_INPUT_SIZE or patches > MAX_PATCHES:
        return True
    return _record_count(fmt, data) > MAX_RECORDS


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
    bytes as old values.  ``exceeds_import_limits`` in the result tells whether
    Patch Ledger could read the file back.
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
    return ExportSummary(
        path=path,
        exported=len(usable),
        skipped=len(selected) - len(usable),
        exceeds_import_limits=_exceeds_import_limits(fmt, data, len(usable)),
    )
