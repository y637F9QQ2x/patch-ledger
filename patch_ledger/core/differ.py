"""Byte-level diffing, patch coalescing and patch application."""

from __future__ import annotations

from typing import Iterable, Sequence

from .errors import LedgerError
from .models import ADDRESS_LIMIT, MAX_NOTE_LENGTH, UNMAPPED, Patch

__all__ = ["apply_patches", "coalesce", "diff_bytes", "merge_runs"]

_CHUNK = 4096


def _check_base(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int")
    if value != UNMAPPED and not 0 <= value < ADDRESS_LIMIT:
        raise ValueError(f"{name} is out of range")
    return value


def _as_buffer(value: object, name: str) -> bytes | bytearray:
    if isinstance(value, (bytes, bytearray)):
        return value
    if isinstance(value, memoryview):
        return value.tobytes()
    raise TypeError(f"{name} must be bytes-like, not {type(value).__name__}")


def diff_bytes(
    original: bytes,
    modified: bytes,
    base_addr: int = 0,
    *,
    base_offset: int = 0,
    max_patches: int | None = None,
) -> list[Patch]:
    """Return one :class:`Patch` per maximal run of differing bytes.

    Byte ``i`` of the buffers is placed at virtual address ``base_addr + i`` and file
    offset ``base_offset + i``.  Either base may be :data:`UNMAPPED` (but not both) to
    produce patches without that location.  Both buffers must have the same length.
    With ``max_patches``, :class:`~.errors.LedgerError` is raised as soon as more than
    that many runs would be returned.
    """
    old = _as_buffer(original, "original")
    new = _as_buffer(modified, "modified")
    base_addr = _check_base(base_addr, "base_addr")
    base_offset = _check_base(base_offset, "base_offset")
    if base_addr == UNMAPPED and base_offset == UNMAPPED:
        raise ValueError("base_addr and base_offset cannot both be UNMAPPED")
    if len(old) != len(new):
        raise ValueError(f"buffers differ in length ({len(old)} != {len(new)})")

    patches: list[Patch] = []

    def emit(start: int, end: int) -> None:
        if max_patches is not None and len(patches) >= max_patches:
            raise LedgerError(f"more than {max_patches} differing runs")
        patches.append(
            Patch(
                addr=UNMAPPED if base_addr == UNMAPPED else base_addr + start,
                file_offset=UNMAPPED if base_offset == UNMAPPED else base_offset + start,
                original=bytes(old[start:end]),
                patched=bytes(new[start:end]),
            )
        )

    length = len(old)
    run_start = -1
    for chunk_start in range(0, length, _CHUNK):
        chunk_end = min(chunk_start + _CHUNK, length)
        if run_start < 0 and old[chunk_start:chunk_end] == new[chunk_start:chunk_end]:
            continue
        for index in range(chunk_start, chunk_end):
            if old[index] != new[index]:
                if run_start < 0:
                    run_start = index
            elif run_start >= 0:
                emit(run_start, index)
                run_start = -1
    if run_start >= 0:
        emit(run_start, length)
    return patches


def merge_runs(records: Iterable[tuple[int, bytes]]) -> list[tuple[int, bytes]]:
    """Merge ``(offset, data)`` records into sorted, disjoint, non-adjacent runs.

    Overlapping bytes take the value from the record that appears last in
    ``records`` (application order); touching records are joined.
    """
    entries: list[tuple[int, int, bytes]] = []
    for index, (offset, data) in enumerate(records):
        if data:
            entries.append((offset, index, bytes(data)))
    entries.sort(key=lambda entry: (entry[0], entry[1]))
    runs: list[tuple[int, bytes]] = []
    cluster: list[tuple[int, int, bytes]] = []
    start = end = 0
    for entry in entries:
        offset, _, data = entry
        if cluster and offset <= end:
            cluster.append(entry)
            end = max(end, offset + len(data))
            continue
        if cluster:
            runs.append((start, _flatten(cluster, start, end)))
        cluster = [entry]
        start, end = offset, offset + len(data)
    if cluster:
        runs.append((start, _flatten(cluster, start, end)))
    return runs


def _flatten(cluster: Sequence[tuple[int, int, bytes]], start: int, end: int) -> bytes:
    if len(cluster) == 1:
        return cluster[0][2]
    buffer = bytearray(end - start)
    for offset, _, data in sorted(cluster, key=lambda entry: entry[1]):
        buffer[offset - start : offset - start + len(data)] = data
    return bytes(buffer)


def _space(patch: Patch) -> tuple[tuple[str, int | None], int]:
    """Bucket key and start position used by :func:`coalesce`."""
    if patch.addr != UNMAPPED:
        delta = None if patch.file_offset == UNMAPPED else patch.addr - patch.file_offset
        return ("va", delta), patch.addr
    return ("file", None), patch.file_offset


def _sort_key(patch: Patch) -> tuple[int, int, int]:
    if patch.addr != UNMAPPED:
        return (0, patch.addr, patch.file_offset)
    return (1, patch.file_offset, 0)


def _covers(intervals: list[tuple[int, int]], length: int) -> bool:
    reach = 0
    for lo, hi in sorted(intervals):
        if lo > reach:
            return False
        reach = max(reach, hi)
    return reach >= length


def coalesce(patches: Iterable[Patch]) -> list[Patch]:
    """Merge overlapping or touching patches.

    Two patches are merged only when they share the same address mapping: both have
    a virtual address with the same ``addr - file_offset`` delta (or both lack a file
    offset), or both lack a virtual address and touch in file-offset space.

    Within a merged patch, ``patched`` bytes come from the patch that appears last in
    the input (application order) and ``original`` bytes from the first patch that
    covers each byte; the merged ``original`` is empty unless every byte is covered by
    a patch with known original bytes.  ``group``, ``enabled`` and ``patch_id`` come
    from the first patch of the cluster in input order and distinct non-empty notes
    are joined with ``"; "``.  The result is sorted by address, then file offset.
    Patches that need no merging are returned unchanged (same objects).
    """
    items = list(patches)
    for item in items:
        if not isinstance(item, Patch):
            raise TypeError(f"expected Patch, got {type(item).__name__}")
    buckets: dict[tuple[str, int | None], list[tuple[int, int, Patch]]] = {}
    for index, patch in enumerate(items):
        key, start = _space(patch)
        buckets.setdefault(key, []).append((start, index, patch))

    result: list[Patch] = []
    for key, entries in buckets.items():
        entries.sort(key=lambda entry: (entry[0], entry[1]))
        cluster: list[tuple[int, int, Patch]] = []
        end = 0
        for entry in entries:
            start, _, patch = entry
            if cluster and start <= end:
                cluster.append(entry)
                end = max(end, start + patch.size)
                continue
            if cluster:
                result.append(_merge_cluster(key, cluster, end))
            cluster = [entry]
            end = start + patch.size
        if cluster:
            result.append(_merge_cluster(key, cluster, end))
    result.sort(key=_sort_key)
    return result


def _join_notes(notes: Sequence[str]) -> str:
    """Join distinct notes with ``"; "``; when the result exceeds
    :data:`~.models.MAX_NOTE_LENGTH`, cut it and end with an explicit marker that
    stays within the limit (never a silent cut)."""
    joined = "; ".join(notes)
    if len(joined) <= MAX_NOTE_LENGTH:
        return joined
    marker = f" ... (shortened from {len(joined)} characters in {len(notes)} notes)"
    return joined[: MAX_NOTE_LENGTH - len(marker)] + marker


def _merge_cluster(
    key: tuple[str, int | None], cluster: list[tuple[int, int, Patch]], end: int
) -> Patch:
    if len(cluster) == 1:
        return cluster[0][2]
    start = cluster[0][0]
    length = end - start
    ordered = sorted(cluster, key=lambda entry: entry[1])
    patched = bytearray(length)
    for offset, _, patch in ordered:
        patched[offset - start : offset - start + patch.size] = patch.patched
    original = bytearray(length)
    known: list[tuple[int, int]] = []
    for offset, _, patch in reversed(ordered):
        if patch.original:
            original[offset - start : offset - start + patch.size] = patch.original
            known.append((offset - start, offset - start + patch.size))
    first = ordered[0][2]
    notes: list[str] = []
    for _, _, patch in ordered:
        if patch.note and patch.note not in notes:
            notes.append(patch.note)
    space, delta = key
    if space == "va":
        addr = start
        file_offset = UNMAPPED if delta is None else start - delta
    else:
        addr = UNMAPPED
        file_offset = start
    return Patch(
        addr=addr,
        file_offset=file_offset,
        original=bytes(original) if _covers(known, length) else b"",
        patched=bytes(patched),
        group=first.group,
        note=_join_notes(notes),
        enabled=first.enabled,
        patch_id=first.patch_id,
    )


def apply_patches(
    data: bytes, patches: Iterable[Patch], *, space: str = "file", base: int = 0
) -> bytes:
    """Return a copy of ``data`` with every patch's ``patched`` bytes written in order.

    ``space`` selects whether patches are positioned by ``"file"`` offset or by
    virtual ``"addr"``; ``base`` is the location of ``data[0]`` in that space.
    Raises :class:`ValueError` when a patch lacks that location or falls outside
    ``data``.
    """
    if space not in ("file", "addr"):
        raise ValueError("space must be 'file' or 'addr'")
    buffer = bytearray(_as_buffer(data, "data"))
    for patch in patches:
        location = patch.file_offset if space == "file" else patch.addr
        if location == UNMAPPED:
            raise ValueError(f"patch {patch.patch_id} has no {space} location")
        start = location - base
        if start < 0 or start + patch.size > len(buffer):
            raise ValueError(f"patch {patch.patch_id} lies outside the buffer")
        buffer[start : start + patch.size] = patch.patched
    return bytes(buffer)
