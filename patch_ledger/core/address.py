"""Translation between virtual addresses and file offsets.

Segments are searched in the order given; when segments overlap, the first segment
that contains a location wins.  Only the file-backed part of a segment is described
by a :class:`~.models.Segment`, so zero-fill regions (``.bss``) map to no file offset.
"""

from __future__ import annotations

from typing import Iterable

from .errors import AddressError
from .models import UNMAPPED, Patch, Segment, new_patch_id

__all__ = [
    "file_to_va",
    "resolve",
    "resolve_from_file",
    "resolve_from_va",
    "split_file_range",
    "split_va_range",
    "va_to_file",
]

_MISSING = object()


def _segment_list(segments: Iterable[Segment]) -> list[Segment]:
    result = list(segments)
    for segment in result:
        if not isinstance(segment, Segment):
            raise TypeError(f"expected Segment, got {type(segment).__name__}")
    return result


def _check_int(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int")
    return value


def va_to_file(addr: int, segments: Iterable[Segment], *, default: object = _MISSING) -> int:
    """Return the file offset that backs virtual address ``addr``.

    Raises :class:`AddressError` when no segment maps ``addr`` unless ``default`` is
    given, in which case ``default`` is returned instead.
    """
    addr = _check_int(addr, "addr")
    for segment in _segment_list(segments):
        if segment.contains_va(addr):
            return segment.file_offset + (addr - segment.vaddr)
    if default is _MISSING:
        raise AddressError(f"virtual address {addr:#x} is not backed by file data")
    return default  # type: ignore[return-value]


def file_to_va(offset: int, segments: Iterable[Segment], *, default: object = _MISSING) -> int:
    """Return the virtual address at which file offset ``offset`` is mapped.

    Raises :class:`AddressError` when no segment maps ``offset`` unless ``default`` is
    given, in which case ``default`` is returned instead.
    """
    offset = _check_int(offset, "offset")
    for segment in _segment_list(segments):
        if segment.contains_file(offset):
            return segment.vaddr + (offset - segment.file_offset)
    if default is _MISSING:
        raise AddressError(f"file offset {offset:#x} is not mapped by any segment")
    return default  # type: ignore[return-value]


def _split(
    start: int, size: int, spans: list[tuple[int, int, int]]
) -> list[tuple[int, int, int]]:
    """Split ``[start, start + size)`` along ``spans`` of ``(lo, hi, target_lo)``."""
    end = start + size
    pieces: list[tuple[int, int, int]] = []
    position = start
    while position < end:
        winner = -1
        for index, (lo, hi, _) in enumerate(spans):
            if lo <= position < hi:
                winner = index
                break
        if winner >= 0:
            lo, hi, target = spans[winner]
            cut = min(end, hi)
            for other_lo, _, _ in spans[:winner]:
                if position < other_lo < cut:
                    cut = other_lo
            pieces.append((position, target + (position - lo), cut - position))
        else:
            cut = end
            for other_lo, _, _ in spans:
                if position < other_lo < cut:
                    cut = other_lo
            pieces.append((position, UNMAPPED, cut - position))
        position = cut
    merged: list[tuple[int, int, int]] = []
    for piece in pieces:
        if merged:
            prev_start, prev_target, prev_length = merged[-1]
            piece_start, piece_target, piece_length = piece
            contiguous = prev_start + prev_length == piece_start and (
                (prev_target == UNMAPPED and piece_target == UNMAPPED)
                or (
                    prev_target != UNMAPPED
                    and piece_target != UNMAPPED
                    and prev_target + prev_length == piece_target
                )
            )
            if contiguous:
                merged[-1] = (prev_start, prev_target, prev_length + piece_length)
                continue
        merged.append(piece)
    return merged


def _check_range(start: int, size: int) -> None:
    _check_int(start, "start")
    _check_int(size, "size")
    if start < 0:
        raise ValueError("start must not be negative")
    if size <= 0:
        raise ValueError("size must be positive")


def split_va_range(
    addr: int, size: int, segments: Iterable[Segment]
) -> list[tuple[int, int, int]]:
    """Split a virtual range into ``(addr, file_offset, length)`` pieces.

    ``file_offset`` is :data:`UNMAPPED` for pieces that no segment backs.  Each byte
    maps exactly as :func:`va_to_file` would map it.
    """
    _check_range(addr, size)
    spans = [(s.vaddr, s.vend, s.file_offset) for s in _segment_list(segments) if s.size]
    return _split(addr, size, spans)


def split_file_range(
    offset: int, size: int, segments: Iterable[Segment]
) -> list[tuple[int, int, int]]:
    """Split a file range into ``(file_offset, addr, length)`` pieces.

    ``addr`` is :data:`UNMAPPED` for pieces that no segment maps.  Each byte maps
    exactly as :func:`file_to_va` would map it.
    """
    _check_range(offset, size)
    spans = [(s.file_offset, s.file_end, s.vaddr) for s in _segment_list(segments) if s.size]
    return _split(offset, size, spans)


def _split_patch(patch: Patch, pieces: list[tuple[int, int, int]], from_va: bool) -> list[Patch]:
    base = patch.addr if from_va else patch.file_offset
    result: list[Patch] = []
    for index, (source, target, length) in enumerate(pieces):
        relative = source - base
        changes: dict[str, object] = {
            "original": patch.original[relative : relative + length] if patch.original else b"",
            "patched": patch.patched[relative : relative + length],
            "patch_id": patch.patch_id if index == 0 else new_patch_id(),
        }
        if from_va:
            changes["addr"] = source
            changes["file_offset"] = target
        else:
            changes["addr"] = target
            changes["file_offset"] = source
        result.append(patch.copy(**changes))
    return result


def resolve_from_va(patches: Iterable[Patch], segments: Iterable[Segment]) -> list[Patch]:
    """Recompute every patch's file offset from its virtual address.

    Patches that cross a mapping boundary are split; the first piece keeps the
    original id and later pieces get fresh ids.  Pieces without file backing get
    :data:`UNMAPPED` as file offset.
    """
    segment_list = _segment_list(segments)
    result: list[Patch] = []
    for patch in patches:
        if patch.addr == UNMAPPED:
            raise ValueError(f"patch {patch.patch_id} has no virtual address")
        result.extend(_split_patch(patch, split_va_range(patch.addr, patch.size, segment_list), True))
    return result


def resolve_from_file(patches: Iterable[Patch], segments: Iterable[Segment]) -> list[Patch]:
    """Recompute every patch's virtual address from its file offset.

    Patches that cross a mapping boundary are split; the first piece keeps the
    original id and later pieces get fresh ids.  Unmapped pieces get
    :data:`UNMAPPED` as virtual address.
    """
    segment_list = _segment_list(segments)
    result: list[Patch] = []
    for patch in patches:
        if patch.file_offset == UNMAPPED:
            raise ValueError(f"patch {patch.patch_id} has no file offset")
        result.extend(
            _split_patch(patch, split_file_range(patch.file_offset, patch.size, segment_list), False)
        )
    return result


def resolve(patches: Iterable[Patch], segments: Iterable[Segment]) -> list[Patch]:
    """Fill in whichever location each patch lacks; complete patches are kept as-is."""
    segment_list = _segment_list(segments)
    result: list[Patch] = []
    for patch in patches:
        if patch.addr != UNMAPPED and patch.file_offset != UNMAPPED:
            result.append(patch)
        elif patch.addr != UNMAPPED:
            result.extend(resolve_from_va([patch], segment_list))
        else:
            result.extend(resolve_from_file([patch], segment_list))
    return result
