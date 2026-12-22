"""The ledger: a pure state machine over a set of patches.

The manager never touches a binary itself.  Every operation that changes which bytes
should be visible returns a list of :class:`~.models.WriteOp` that the caller applies
to the view.

Overlapping patches are treated as layers in insertion order.  For every byte the
visible value is the ``patched`` byte of the most recently added *enabled* patch that
covers it; when no enabled patch covers it, the value is the ``original`` byte of the
earliest patch that covers it (the "base").  Layers are compared by file offset when
it is known, otherwise by virtual address.
"""

from __future__ import annotations

import bisect
import heapq
import itertools
from dataclasses import dataclass, field
from typing import Callable, Iterable, Iterator

from .address import _file_map, _segment_list, _va_map
from .errors import LedgerError, ParseError, UnknownPatchError
from .formats import MAX_PATCHES, MAX_TOTAL_BYTES, patches_from_json, patches_to_json
from .models import UNMAPPED, Patch, Segment, WriteOp, new_patch_id

__all__ = [
    "MAX_CLUSTER_SIZE",
    "AddressIndex",
    "CoverageIndex",
    "PatchManager",
    "ReconcileResult",
    "detect_conflicts",
    "layer_key",
]

MAX_CLUSTER_SIZE = 64
"""Most patches that commands let overlap in one cluster (see :meth:`PatchManager.check_cluster_size`)."""

_SEARCH_LIMIT = 10
"""Most readable patches of one overlap cluster whose flags reconcile searches exhaustively."""

_SEARCH_BUDGET = 1 << 20
"""Most member evaluations one reconcile spends searching flag assignments for overlap
clusters (each candidate assignment costs readable members x cluster members)."""

_SEARCH_CHECKPOINT = 64
"""Candidate assignments the cluster search tries between two calls of ``checkpoint``."""

_CHECKPOINT_INTERVAL = 1024
"""Patches handled between two calls of reconcile's ``checkpoint``."""

_CHECKPOINT_BYTES = 1 << 22
"""Work units (about one per byte read or compared) reconcile does between two extra
calls of ``checkpoint``, so a few large patches cannot delay a cancellation either."""

_SEGMENT_OVERHEAD = 64
"""Work units charged per member and segment of a cluster view besides its bytes."""

_BASE = -1
"""Source index of a segment's base (original) bytes in a :class:`_ClusterView`."""


def _canon(patch: Patch) -> tuple[str, int]:
    """Location space and start used for layering (file offset preferred)."""
    if patch.file_offset != UNMAPPED:
        return "file", patch.file_offset
    return "va", patch.addr


def layer_key(patch: Patch) -> tuple[str, int, bytes]:
    """Layering space, start and patched bytes of ``patch``.

    Two patches have equal keys exactly when :meth:`PatchManager.find_same` would
    match them (equal patched bytes imply equal sizes), so a set of keys finds
    duplicates in constant time.
    """
    space, start = _canon(patch)
    return space, start, patch.patched


def _describe(patch: Patch) -> str:
    if patch.addr != UNMAPPED:
        return f"{patch.addr:#x}"
    return f"file offset {patch.file_offset:#x}"


def _segments(ranges: list[tuple[int, int]]) -> list[tuple[int, int, list[int]]]:
    """Cut the union of ``ranges`` (half-open, non-empty) at every range boundary.

    Returns ``(low, high, covering)`` for every piece that some range covers, in
    ascending order; ``covering`` lists the indices of the ranges covering the whole
    piece in ascending order (no range covers only part of a piece).
    """
    bounds = sorted({point for pair in ranges for point in pair})
    order = sorted(range(len(ranges)), key=lambda index: ranges[index][0])
    pieces: list[tuple[int, int, list[int]]] = []
    active: list[int] = []
    cursor = 0
    for low, high in zip(bounds, bounds[1:]):
        active = [index for index in active if ranges[index][1] > low]
        while cursor < len(order) and ranges[order[cursor]][0] <= low:
            active.append(order[cursor])
            cursor += 1
        if active:
            pieces.append((low, high, sorted(active)))
    return pieces


class _ClusterView:
    """The observed bytes of one overlap cluster, matched against every layer once.

    The cluster's range is cut at every member boundary (:func:`_segments`), so the
    same members cover each segment throughout.  Under any flags a segment shows the
    patched bytes of its last enabled covering member, else the original bytes of its
    first covering member (unknown when that one has none), exactly as
    :meth:`PatchManager._effective` builds them.  For every readable member and segment
    the view records which of those sources equal the observed bytes (the original
    bytes only when they are known), so testing a flag assignment does no byte work,
    however large the patches are.
    """

    __slots__ = ("_covering", "_parts")

    def __init__(
        self,
        members: list[Patch],
        observed: dict[str, bytes | None],
        charge: Callable[[int], None] | None = None,
    ) -> None:
        starts = [_canon(member)[1] for member in members]
        ranges = [(start, start + member.size) for start, member in zip(starts, members)]
        self._covering: list[list[str]] = []
        self._parts: dict[str, list[tuple[int, frozenset[int]]]] = {}
        for low, high, indices in _segments(ranges):
            segment = len(self._covering)
            self._covering.append([members[index].patch_id for index in indices])
            units = high - low + _SEGMENT_OVERHEAD
            groups: dict[bytes, list[str]] = {}
            for index in indices:
                seen = observed[members[index].patch_id]
                if seen is not None:
                    piece = seen[low - starts[index] : high - starts[index]]
                    groups.setdefault(piece, []).append(members[index].patch_id)
                if charge is not None:
                    charge(units)
            if not groups:
                continue
            found: dict[str, set[int]] = {patch_id: set() for group in groups.values() for patch_id in group}
            for position, index in enumerate(indices):
                piece = members[index].patched[low - starts[index] : high - starts[index]]
                for patch_id in groups.get(piece, ()):
                    found[patch_id].add(position)
                if charge is not None:
                    charge(units)
            first, shift = members[indices[0]], starts[indices[0]]
            if first.original:
                for patch_id in groups.get(first.original[low - shift : high - shift], ()):
                    found[patch_id].add(_BASE)
            for patch_id, sources in found.items():
                self._parts.setdefault(patch_id, []).append((segment, frozenset(sources)))

    def _source(self, segment: int, flags: dict[str, bool]) -> int:
        """Covering position whose patched bytes ``segment`` shows under ``flags``, or
        :data:`_BASE` for its original bytes."""
        covering = self._covering[segment]
        for position in range(len(covering) - 1, -1, -1):
            if flags[covering[position]]:
                return position
        return _BASE

    def shows(self, patch_id: str, flags: dict[str, bool]) -> bool:
        """True when ``flags`` make the readable member ``patch_id`` show exactly the
        bytes observed in its range."""
        return all(self._source(segment, flags) in sources for segment, sources in self._parts[patch_id])

    def explains(self, patch_ids: Iterable[str], flags: dict[str, bool]) -> bool:
        """True when ``flags`` explain the observed bytes of every member in ``patch_ids``."""
        chosen: dict[int, int] = {}
        for patch_id in patch_ids:
            for segment, sources in self._parts[patch_id]:
                if segment not in chosen:
                    chosen[segment] = self._source(segment, flags)
                if chosen[segment] not in sources:
                    return False
        return True


class _Views:
    """Cluster views built during one reconcile, keyed by cluster list identity."""

    __slots__ = ("_charge", "_views", "observed")

    def __init__(
        self, observed: dict[str, bytes | None], charge: Callable[[int], None] | None
    ) -> None:
        self.observed = observed
        self._charge = charge
        self._views: dict[int, tuple[list[Patch], _ClusterView]] = {}

    def get(self, members: list[Patch]) -> _ClusterView:
        entry = self._views.get(id(members))
        if entry is None or entry[0] is not members:
            entry = (members, _ClusterView(members, self.observed, self._charge))
            self._views[id(members)] = entry
        return entry[1]


def detect_conflicts(
    patches: Iterable[Patch], *, limit: int | None = None
) -> list[tuple[Patch, Patch]]:
    """Return every pair of patches whose virtual-address or file-offset ranges overlap.

    Pairs are ordered ``(earlier, later)`` by input position and sorted.  Touching
    ranges do not conflict.  With ``limit``, collecting stops as soon as that many
    distinct pairs were found (so at most ``limit`` pairs are returned).
    """
    items = list(patches)
    pairs: set[tuple[int, int]] = set()
    if limit is not None and limit <= 0:
        return []
    for attribute in ("addr", "file_offset"):
        entries: list[tuple[int, int, int]] = []
        for index, patch in enumerate(items):
            start = getattr(patch, attribute)
            if start != UNMAPPED:
                entries.append((start, start + patch.size, index))
        entries.sort()
        active: list[tuple[int, int]] = []  # heap of (end, index)
        for start, end, index in entries:
            while active and active[0][0] <= start:
                heapq.heappop(active)
            for _, other in active:
                pairs.add((min(other, index), max(other, index)))
                if limit is not None and len(pairs) >= limit:
                    return [(items[first], items[second]) for first, second in sorted(pairs)]
            heapq.heappush(active, (end, index))
    return [(items[first], items[second]) for first, second in sorted(pairs)]


class AddressIndex:
    """Virtual-address ranges of a set of patches, sorted for point queries.

    :meth:`covers` gives ``bool(PatchManager.find_at(addr))`` in logarithmic time
    instead of looking at every patch.
    """

    def __init__(self, patches: Iterable[Patch] = ()) -> None:
        ranges = sorted(
            (patch.addr, patch.addr + patch.size)
            for patch in patches
            if patch.addr != UNMAPPED and patch.size > 0
        )
        self._starts = [start for start, _ in ranges]
        self._reach: list[int] = []  # highest end among the ranges up to each index
        for _, end in ranges:
            self._reach.append(max(end, self._reach[-1]) if self._reach else end)

    def __len__(self) -> int:
        return len(self._starts)

    def covers(self, addr: int) -> bool:
        """True when a patch of the set covers virtual address ``addr``."""
        index = bisect.bisect_right(self._starts, addr)
        return index > 0 and self._reach[index - 1] > addr


class CoverageIndex:
    """Union of the ranges covered by a set of patches, per layering space.

    The covered ranges are kept as sorted, disjoint, non-touching intervals, so
    :meth:`mask` gives the same result as :meth:`PatchManager.coverage` for a patch
    that is not in the set, without looking at every patch.
    """

    def __init__(self, patches: Iterable[Patch] = ()) -> None:
        ranges: dict[str, list[tuple[int, int]]] = {}
        for patch in patches:
            space, start = _canon(patch)
            ranges.setdefault(space, []).append((start, start + patch.size))
        self._starts: dict[str, list[int]] = {}
        self._ends: dict[str, list[int]] = {}
        for space, items in ranges.items():
            items.sort()
            starts: list[int] = []
            ends: list[int] = []
            for start, end in items:
                if starts and start <= ends[-1]:
                    ends[-1] = max(ends[-1], end)
                else:
                    starts.append(start)
                    ends.append(end)
            self._starts[space] = starts
            self._ends[space] = ends

    def mask(self, patch: Patch) -> bytearray:
        """0/1 mask over ``patch``'s range: 1 where a patch of the set covers the byte."""
        space, start = _canon(patch)
        end = start + patch.size
        mask = bytearray(patch.size)
        starts = self._starts.get(space, [])
        ends = self._ends.get(space, [])
        index = bisect.bisect_right(ends, start)
        while index < len(starts) and starts[index] < end:
            low, high = max(start, starts[index]), min(end, ends[index])
            mask[low - start : high - start] = b"\x01" * (high - low)
            index += 1
        return mask

    def add(self, patch: Patch) -> None:
        """Add ``patch``'s range to the covered ranges."""
        space, start = _canon(patch)
        end = start + patch.size
        starts = self._starts.setdefault(space, [])
        ends = self._ends.setdefault(space, [])
        first = bisect.bisect_left(ends, start)  # first interval that reaches ``start``
        last = bisect.bisect_right(starts, end)  # intervals from ``first`` up to here touch
        if first < last:
            start = min(start, starts[first])
            end = max(end, ends[last - 1])
        starts[first:last] = [start]
        ends[first:last] = [end]


@dataclass
class ReconcileResult:
    """Outcome of :meth:`PatchManager.reconcile`."""

    enabled: list[str] = field(default_factory=list)
    disabled: list[str] = field(default_factory=list)
    drifted: list[str] = field(default_factory=list)
    unreadable: list[str] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        """True when at least one patch's enabled flag was updated."""
        return bool(self.enabled or self.disabled)


class PatchManager:
    """Ordered collection of patches with grouping, toggling and persistence."""

    _views: _Views | None = None
    """Cluster views of the reconcile in progress (None outside of :meth:`reconcile`)."""

    def __init__(self, patches: Iterable[Patch] = ()) -> None:
        self._patches: dict[str, Patch] = {}
        for patch in patches:
            if not isinstance(patch, Patch):
                raise TypeError(f"expected Patch, got {type(patch).__name__}")
            if patch.patch_id in self._patches:
                raise LedgerError(f"duplicate patch id {patch.patch_id!r}")
            self._patches[patch.patch_id] = patch

    # ------------------------------------------------------------------ queries

    def __len__(self) -> int:
        return len(self._patches)

    def __iter__(self) -> Iterator[Patch]:
        return iter(list(self._patches.values()))

    def __contains__(self, item: object) -> bool:
        if isinstance(item, Patch):
            return self._patches.get(item.patch_id) is item
        return item in self._patches

    @property
    def patches(self) -> dict[str, Patch]:
        """Copy of the id -> patch mapping, in insertion order."""
        return dict(self._patches)

    @property
    def groups(self) -> dict[str, list[str]]:
        """Group name -> patch ids (insertion order); ungrouped patches are omitted."""
        result: dict[str, list[str]] = {}
        for patch_id, patch in self._patches.items():
            if patch.group:
                result.setdefault(patch.group, []).append(patch_id)
        return result

    def get(self, patch_id: str) -> Patch:
        try:
            return self._patches[patch_id]
        except (KeyError, TypeError):
            raise UnknownPatchError(f"no patch with id {patch_id!r}") from None

    def index_of(self, patch_id: str) -> int:
        """Zero-based insertion position of a patch."""
        self.get(patch_id)
        return list(self._patches).index(patch_id)

    def group_members(self, group: str) -> list[Patch]:
        """Patches whose group equals ``group`` (``""`` selects ungrouped patches)."""
        return [patch for patch in self._patches.values() if patch.group == group]

    def enabled_patches(self) -> list[Patch]:
        return [patch for patch in self._patches.values() if patch.enabled]

    def find_at(self, addr: int) -> list[Patch]:
        """Patches covering virtual address ``addr``, in insertion order."""
        return [patch for patch in self._patches.values() if patch.covers_addr(addr)]

    def find_at_file_offset(self, offset: int) -> list[Patch]:
        """Patches covering file offset ``offset``, in insertion order."""
        return [patch for patch in self._patches.values() if patch.covers_file_offset(offset)]

    def find_same(self, patch: Patch) -> Patch | None:
        """An existing patch with the same layering location, size and patched bytes."""
        key = _canon(patch)
        for existing in self._patches.values():
            if _canon(existing) == key and existing.patched == patch.patched:
                return existing
        return None

    def detect_conflicts(self, *, limit: int | None = None) -> list[tuple[Patch, Patch]]:
        return detect_conflicts(self._patches.values(), limit=limit)

    def largest_cluster(self, extra: Iterable[Patch] = ()) -> int:
        """Number of patches in the largest overlap cluster of the tracked patches plus
        ``extra`` (compared in their layering space; a patch on its own counts as 1)."""
        return self._largest_cluster(extra)[0]

    def check_cluster_size(self, extra: Iterable[Patch] = ()) -> None:
        """Raise :class:`LedgerError` when adding ``extra`` would let more than
        :data:`MAX_CLUSTER_SIZE` patches overlap in one cluster."""
        size, first = self._largest_cluster(extra)
        if size > MAX_CLUSTER_SIZE and first is not None:
            raise LedgerError(
                f"more than {MAX_CLUSTER_SIZE} patches would overlap at {_describe(first)}"
            )

    def check_capacity(self) -> None:
        """Raise :class:`LedgerError` when the ledger exceeds the limits applied when it
        is loaded again (:data:`~.formats.MAX_PATCHES` patches,
        :data:`~.formats.MAX_TOTAL_BYTES` patched bytes and :data:`MAX_CLUSTER_SIZE`
        overlapping patches)."""
        if len(self._patches) > MAX_PATCHES:
            raise LedgerError(
                f"the ledger can hold at most {MAX_PATCHES} patches; this change was not applied"
            )
        if sum(patch.size for patch in self._patches.values()) > MAX_TOTAL_BYTES:
            raise LedgerError(
                f"the ledger can hold at most {MAX_TOTAL_BYTES} patched bytes; "
                "this change was not applied"
            )
        self.check_cluster_size()

    def coverage(self, patch: Patch) -> bytearray:
        """0/1 mask over ``patch``'s range: 1 where another tracked patch covers the
        byte (compared in the same layering space).  ``patch`` need not be tracked."""
        space, start = _canon(patch)
        end = start + patch.size
        mask = bytearray(patch.size)
        for other in self._patches.values():
            if other is patch:
                continue
            other_space, other_start = _canon(other)
            low, high = max(start, other_start), min(end, other_start + other.size)
            if other_space == space and low < high:
                mask[low - start : high - start] = b"\x01" * (high - low)
        return mask

    def effective_bytes(self, patch_id: str) -> bytes | None:
        """Bytes the patch's range should currently hold, or None if unknown."""
        patch = self.get(patch_id)
        flags = {pid: item.enabled for pid, item in self._patches.items()}
        return self._effective(patch, self._clusters().get(patch_id), flags)

    def with_base_originals(self, patches: Iterable[Patch]) -> list[Patch]:
        """Tracked ``patches`` with ``original`` set to the base of their range.

        The base is what the range shows with every patch disabled, so a patch
        recorded on top of a lower layer gets that layer's original bytes instead of
        the bytes it recorded.  ``original`` becomes empty where the base is not fully
        known.  Patches outside any overlap are returned unchanged.
        """
        clusters = self._clusters()
        flags = dict.fromkeys(self._patches, False)
        result: list[Patch] = []
        for patch in patches:
            self.get(patch.patch_id)
            members = clusters.get(patch.patch_id)
            if not members:
                result.append(patch)
                continue
            result.append(patch.copy(original=self._effective(patch, members, flags) or b""))
        return result

    def overlay(self, buffer: bytearray, base_offset: int = 0) -> int:
        """Write enabled patches (by file offset, insertion order) into ``buffer``.

        ``buffer[0]`` corresponds to file offset ``base_offset``.  Returns the number
        of patches that touched the buffer.
        """
        end = base_offset + len(buffer)
        touched = 0
        for patch in self._patches.values():
            if not patch.enabled or patch.file_offset == UNMAPPED:
                continue
            low = max(base_offset, patch.file_offset)
            high = min(end, patch.file_offset + patch.size)
            if low < high:
                buffer[low - base_offset : high - base_offset] = patch.patched[
                    low - patch.file_offset : high - patch.file_offset
                ]
                touched += 1
        return touched

    # ---------------------------------------------------------------- mutations

    def add(self, patch: Patch, *, renumber: bool = False) -> list[WriteOp]:
        """Add one patch; returns the write needed to show it (empty if disabled)."""
        return self.add_many([patch], renumber=renumber)

    def add_many(self, patches: Iterable[Patch], *, renumber: bool = False) -> list[WriteOp]:
        """Add patches atomically.  Duplicate ids raise unless ``renumber`` is set,
        in which case colliding patches are stored as copies with fresh ids."""
        batch: set[str] = set()
        prepared: list[Patch] = []
        for patch in patches:
            if not isinstance(patch, Patch):
                raise TypeError(f"expected Patch, got {type(patch).__name__}")
            if patch.patch_id in self._patches or patch.patch_id in batch:
                if not renumber:
                    raise LedgerError(f"duplicate patch id {patch.patch_id!r}")
                patch = patch.copy(patch_id=new_patch_id())
            batch.add(patch.patch_id)
            prepared.append(patch)
        ops: list[WriteOp] = []
        for patch in prepared:
            self._patches[patch.patch_id] = patch
            if patch.enabled:
                ops.append(WriteOp(patch.addr, patch.file_offset, patch.patched, patch.patch_id))
        return ops

    def remove(self, patch_id: str) -> Patch:
        """Stop tracking a patch without changing any bytes ("forget").

        Original bytes the patch provided as base for later overlapping patches are
        handed over to them, so disabling those later restores the true originals.
        """
        patch = self.get(patch_id)
        self._remove_many([patch.patch_id])
        return patch

    def set_enabled(self, patch_id: str, enabled: bool) -> list[WriteOp]:
        if not isinstance(enabled, bool):
            raise TypeError("enabled must be a bool")
        return self._set_flags({patch_id: enabled})

    def toggle(self, patch_id: str) -> list[WriteOp]:
        patch = self.get(patch_id)
        return self._set_flags({patch_id: not patch.enabled})

    def set_group_enabled(self, group: str, enabled: bool) -> list[WriteOp]:
        members = self._members_or_raise(group)
        return self._set_flags({patch.patch_id: enabled for patch in members})

    def toggle_group(self, group: str) -> list[WriteOp]:
        """Enable the whole group unless every member is enabled, then disable it."""
        members = self._members_or_raise(group)
        target = not all(patch.enabled for patch in members)
        return self._set_flags({patch.patch_id: target for patch in members})

    def set_all(self, enabled: bool) -> list[WriteOp]:
        if not isinstance(enabled, bool):
            raise TypeError("enabled must be a bool")
        return self._set_flags({patch_id: enabled for patch_id in self._patches})

    def toggle_all(self) -> list[WriteOp]:
        """Enable everything unless everything is enabled, in which case disable all."""
        if not self._patches:
            return []
        return self.set_all(not all(patch.enabled for patch in self._patches.values()))

    def revert(self, patch_id: str) -> list[WriteOp]:
        """Restore a patch's original bytes and remove it from the ledger."""
        ops = self._set_flags({patch_id: False})
        self.remove(patch_id)
        return ops

    def revert_group(self, group: str) -> list[WriteOp]:
        members = self._members_or_raise(group)
        ops = self._set_flags({patch.patch_id: False for patch in members})
        self._remove_many(patch.patch_id for patch in members)
        return ops

    def revert_all(self) -> list[WriteOp]:
        """Restore every original byte and empty the ledger."""
        ops = self.set_all(False)
        self._patches.clear()
        return ops

    def set_group(self, patch_id: str, group: str) -> None:
        patch = self.get(patch_id)
        patch.group = patch.copy(group=group).group

    def set_note(self, patch_id: str, note: str) -> None:
        patch = self.get(patch_id)
        patch.note = patch.copy(note=note).note

    def rename_group(self, old: str, new: str) -> int:
        """Move every member of group ``old`` to ``new``; returns how many moved."""
        members = self._members_or_raise(old)
        for patch in members:
            self.set_group(patch.patch_id, new)
        return len(members)

    def remap(self, segments: Iterable[Segment]) -> list[str]:
        """Re-derive virtual addresses from file offsets where the mapping changed.

        A patch keeps its address while ``segments`` still map its whole address range
        onto its file offsets (so a recorded alias stays as it is).  Otherwise the
        address is recomputed from the file offset, or becomes :data:`UNMAPPED` when
        the file range is not mapped contiguously; this keeps the ledger usable after
        the view was rebased.  Patches without a file offset are left alone.  Returns
        the ids of the patches whose address changed.
        """
        segment_list = _segment_list(segments)
        va_map = _va_map(segment_list)
        file_map = _file_map(segment_list)
        changed: list[str] = []
        for patch in self._patches.values():
            if patch.file_offset == UNMAPPED:
                continue
            if patch.addr != UNMAPPED and va_map.split(patch.addr, patch.size) == [
                (patch.addr, patch.file_offset, patch.size)
            ]:
                continue
            pieces = file_map.split(patch.file_offset, patch.size)
            addr = pieces[0][1] if len(pieces) == 1 else UNMAPPED
            if addr != patch.addr:
                patch.addr = addr
                changed.append(patch.patch_id)
        return changed

    def reconcile(
        self,
        read: Callable[[Patch], bytes | None],
        *,
        checkpoint: Callable[[], None] | None = None,
    ) -> ReconcileResult:
        """Update enabled flags from the bytes actually present.

        ``read(patch)`` returns the bytes currently stored in the patch's range, or
        ``None`` when they cannot be read.  A patch whose flag explains the observed
        bytes keeps it; otherwise flipping the flag is tried.  When overlapping
        patches can only be explained by flipping several flags together (as after
        undoing "Enable All" or a group toggle), the explaining assignment with the
        fewest changes is searched for, within :data:`_SEARCH_BUDGET` for the whole
        call.  Patches that match neither state are reported as drifted and keep their
        flag.  This keeps the ledger consistent after an external undo/redo.

        The observed bytes of each overlap cluster are matched against its layers once
        (:class:`_ClusterView`), so trying a flag assignment costs no byte work and
        large overlapping patches do not slow the passes or the search down.

        ``checkpoint`` is called every :data:`_CHECKPOINT_INTERVAL` patches of each
        pass, once per searched cluster, every :data:`_SEARCH_CHECKPOINT` candidates
        of the search and after every :data:`_CHECKPOINT_BYTES` bytes read or
        compared.  An exception it raises (such as a cancellation) propagates; flags
        are only updated at the very end, so the ledger is then left unchanged.
        """
        work = [0]

        def charge(units: int) -> None:
            if checkpoint is None:
                return
            work[0] += units
            if work[0] >= _CHECKPOINT_BYTES:
                work[0] = 0
                checkpoint()

        observed: dict[str, bytes | None] = {}
        for index, (patch_id, patch) in enumerate(self._patches.items()):
            if checkpoint is not None and not index % _CHECKPOINT_INTERVAL:
                checkpoint()
            data = read(patch)
            if data is not None:
                if not isinstance(data, (bytes, bytearray, memoryview)):
                    raise TypeError("read() must return bytes or None")
                data = bytes(data)
                if len(data) != patch.size:
                    data = None
            observed[patch_id] = data
            charge(patch.size)
        clusters = self._clusters()
        initial = {patch_id: patch.enabled for patch_id, patch in self._patches.items()}
        flags = dict(initial)
        order = list(self._patches)
        self._views = _Views(observed, charge)
        try:
            for _ in range(2):
                flipped = False
                for index, patch_id in enumerate(reversed(order)):
                    if checkpoint is not None and not index % _CHECKPOINT_INTERVAL:
                        checkpoint()
                    if observed[patch_id] is None:
                        continue
                    patch = self._patches[patch_id]
                    members = clusters.get(patch_id)
                    if self._shows(patch, members, observed, flags):
                        continue
                    flags[patch_id] = not flags[patch_id]
                    if self._shows(patch, members, observed, flags):
                        flipped = True
                        continue
                    flags[patch_id] = not flags[patch_id]
                if not flipped:
                    break
            self._search_clusters(clusters, observed, flags, initial, checkpoint)
            result = ReconcileResult()
            for index, patch_id in enumerate(order):
                if checkpoint is not None and not index % _CHECKPOINT_INTERVAL:
                    checkpoint()
                patch = self._patches[patch_id]
                if observed[patch_id] is None:
                    result.unreadable.append(patch_id)
                    continue
                if flags[patch_id] != patch.enabled:
                    (result.enabled if flags[patch_id] else result.disabled).append(patch_id)
                if not self._shows(patch, clusters.get(patch_id), observed, flags):
                    result.drifted.append(patch_id)
        finally:
            self._views = None
        for patch_id in result.enabled + result.disabled:
            self._patches[patch_id].enabled = flags[patch_id]
        return result

    # -------------------------------------------------------------- persistence

    def to_json(self) -> str:
        """Compact JSON (the Patch Ledger JSON format) for database metadata."""
        return patches_to_json(self._patches.values())

    @classmethod
    def from_json(cls, text: str) -> PatchManager:
        """Inverse of :meth:`to_json`; raises :class:`~.errors.ParseError` when invalid.

        The text is already in memory, so the patch count and patched-byte limits are
        applied, not the input size limit for files.  A ledger in which more than
        :data:`MAX_CLUSTER_SIZE` patches overlap is rejected too: no command creates
        one, and reconciling it would take time quadratic in the cluster size.  Every
        ledger that passes :meth:`check_capacity` can be loaded again.
        """
        manager = cls(patches_from_json(text, max_chars=None))
        size, first = manager._largest_cluster(())
        if size > MAX_CLUSTER_SIZE and first is not None:
            raise ParseError(f"more than {MAX_CLUSTER_SIZE} patches overlap at {_describe(first)}")
        return manager

    def copy(self) -> PatchManager:
        """Deep copy (patch objects are copied, ids are kept)."""
        return PatchManager(patch.copy() for patch in self._patches.values())

    # ---------------------------------------------------------------- internals

    def _members_or_raise(self, group: str) -> list[Patch]:
        members = self.group_members(group)
        if not members:
            raise LedgerError(f"no patches in group {group!r}")
        return members

    def _set_flags(self, changes: dict[str, bool]) -> list[WriteOp]:
        for patch_id in changes:
            self.get(patch_id)
        changed = [
            patch_id
            for patch_id, patch in self._patches.items()
            if patch_id in changes and patch.enabled != changes[patch_id]
        ]
        if not changed:
            return []
        flags = {patch_id: patch.enabled for patch_id, patch in self._patches.items()}
        flags.update(changes)
        clusters = self._clusters()
        ops: list[WriteOp] = []
        for patch_id in changed:
            patch = self._patches[patch_id]
            data = self._effective(patch, clusters.get(patch_id), flags)
            if data is None:
                raise LedgerError(
                    f"cannot restore the bytes at {_describe(patch)}: "
                    "the original bytes are unknown"
                )
            ops.append(WriteOp(patch.addr, patch.file_offset, data, patch_id))
        for patch_id in changed:
            self._patches[patch_id].enabled = flags[patch_id]
        return ops

    def _clusters(self) -> dict[str, list[Patch]]:
        """Map patch id -> overlapping cluster (insertion order) for clusters of 2+."""
        position = {patch_id: index for index, patch_id in enumerate(self._patches)}
        spaces: dict[str, list[tuple[int, int, int, Patch]]] = {}
        for patch_id, patch in self._patches.items():
            space, start = _canon(patch)
            spaces.setdefault(space, []).append((start, start + patch.size, position[patch_id], patch))
        index: dict[str, list[Patch]] = {}

        def flush(cluster: list[tuple[int, int, int, Patch]]) -> None:
            if len(cluster) > 1:
                members = [entry[3] for entry in sorted(cluster, key=lambda entry: entry[2])]
                for member in members:
                    index[member.patch_id] = members

        for entries in spaces.values():
            entries.sort(key=lambda entry: (entry[0], entry[2]))
            cluster: list[tuple[int, int, int, Patch]] = []
            reach = 0
            for entry in entries:
                if cluster and entry[0] < reach:
                    cluster.append(entry)
                    reach = max(reach, entry[1])
                else:
                    flush(cluster)
                    cluster = [entry]
                    reach = entry[1]
            flush(cluster)
        return index

    def _largest_cluster(self, extra: Iterable[Patch]) -> tuple[int, Patch | None]:
        """Size and lowest patch of the largest overlap cluster (same sweep as
        :meth:`_clusters`) over the tracked patches plus ``extra``."""
        spaces: dict[str, list[tuple[int, int, Patch]]] = {}
        for patch in itertools.chain(self._patches.values(), extra):
            if not isinstance(patch, Patch):
                raise TypeError(f"expected Patch, got {type(patch).__name__}")
            space, start = _canon(patch)
            spaces.setdefault(space, []).append((start, start + patch.size, patch))
        best: tuple[int, Patch | None] = (0, None)
        for entries in spaces.values():
            entries.sort(key=lambda entry: entry[0])
            count = 0
            reach = 0
            first: Patch | None = None
            for start, end, patch in entries:
                if count and start < reach:
                    count += 1
                    reach = max(reach, end)
                else:
                    count, reach, first = 1, end, patch
                if count > best[0]:
                    best = (count, first)
        return best

    def _remove_many(self, patch_ids: Iterable[str]) -> list[Patch]:
        """Stop tracking several patches (in the given order), handing over their
        original bytes as :meth:`remove` does one at a time.

        Only patches overlapping a removed patch can receive its bytes, and those all
        belong to its overlap cluster, so the clusters are computed once up front
        (removing patches only shrinks them).
        """
        targets: list[Patch] = []
        seen: set[str] = set()
        for patch_id in patch_ids:
            patch = self.get(patch_id)
            if patch.patch_id not in seen:
                seen.add(patch.patch_id)
                targets.append(patch)
        clusters = self._clusters()
        position = {patch_id: index for index, patch_id in enumerate(self._patches)}
        for patch in targets:
            members = clusters.get(patch.patch_id)
            if members and patch.original:
                self._hand_over_base(patch, members, position)
            del self._patches[patch.patch_id]
        return targets

    def _effective(
        self, patch: Patch, members: list[Patch] | None, flags: dict[str, bool]
    ) -> bytes | None:
        """Bytes that ``patch``'s range shows under ``flags`` (None if unknown).

        Each byte shows the patched byte of the last enabled layer covering it, else
        the original byte of the first layer covering it; it is unknown when that layer
        has no original bytes (or no layer covers it).  The range is assembled per
        segment (:func:`_segments`), so each byte is copied once whatever the depth.
        """
        if not members:
            if flags[patch.patch_id]:
                return patch.patched
            return patch.original or None
        _, start = _canon(patch)
        end = start + patch.size
        layers: list[tuple[Patch, int]] = []
        ranges: list[tuple[int, int]] = []
        for member in members:
            _, member_start = _canon(member)
            low = max(start, member_start)
            high = min(end, member_start + member.size)
            if low < high:
                layers.append((member, member_start))
                ranges.append((low, high))
        result = bytearray(patch.size)
        reached = start
        for low, high, indices in _segments(ranges):
            if low != reached:
                return None  # bytes that no layer covers
            reached = high
            for index in reversed(indices):
                member, member_start = layers[index]
                if flags[member.patch_id]:
                    source = member.patched
                    break
            else:
                member, member_start = layers[indices[0]]
                if not member.original:
                    return None
                source = member.original
            result[low - start : high - start] = source[low - member_start : high - member_start]
        if reached != end:
            return None
        return bytes(result)

    def _shows(
        self,
        patch: Patch,
        members: list[Patch] | None,
        observed: dict[str, bytes | None],
        flags: dict[str, bool],
    ) -> bool:
        """True when ``flags`` explain the observed bytes of the readable ``patch``
        (the same test as comparing them with :meth:`_effective`)."""
        if not members:
            return observed[patch.patch_id] == self._effective(patch, None, flags)
        return self._view(members, observed).shows(patch.patch_id, flags)

    def _view(self, members: list[Patch], observed: dict[str, bytes | None]) -> _ClusterView:
        """The view of cluster ``members`` for ``observed``, reused within a reconcile."""
        views = self._views
        if views is None or views.observed is not observed:
            return _ClusterView(members, observed)
        return views.get(members)

    def _explains(
        self,
        members: list[Patch],
        readable: list[Patch],
        observed: dict[str, bytes | None],
        flags: dict[str, bool],
    ) -> bool:
        """True when ``flags`` explain the observed bytes of every readable member."""
        return self._view(members, observed).explains(
            (member.patch_id for member in readable), flags
        )

    def _search_clusters(
        self,
        clusters: dict[str, list[Patch]],
        observed: dict[str, bytes | None],
        flags: dict[str, bool],
        initial: dict[str, bool],
        checkpoint: Callable[[], None] | None = None,
    ) -> None:
        """Re-solve overlap clusters that single flag flips left unexplained.

        For each such cluster with at most ``_SEARCH_LIMIT`` readable members, the
        readable members' flags become the assignment that explains them all with
        the fewest differences from ``initial``.  When no assignment does, or the
        candidates tried for all clusters together would exceed
        :data:`_SEARCH_BUDGET`, ``flags`` is left unchanged for that cluster.
        Unreadable members keep their flags.  ``checkpoint`` is called once per
        cluster and every :data:`_SEARCH_CHECKPOINT` candidates.
        """
        searched: set[int] = set()
        budget = [_SEARCH_BUDGET]
        for members in clusters.values():
            if id(members) in searched:
                continue
            searched.add(id(members))
            if checkpoint is not None:
                checkpoint()
            readable = [member for member in members if observed[member.patch_id] is not None]
            if len(readable) > _SEARCH_LIMIT or self._explains(members, readable, observed, flags):
                continue
            ids = [member.patch_id for member in readable]
            fallback = {patch_id: flags[patch_id] for patch_id in ids}
            if not self._closest_explanation(
                members, readable, observed, flags, initial, budget, checkpoint
            ):
                flags.update(fallback)

    def _closest_explanation(
        self,
        members: list[Patch],
        readable: list[Patch],
        observed: dict[str, bytes | None],
        flags: dict[str, bool],
        initial: dict[str, bool],
        budget: list[int],
        checkpoint: Callable[[], None] | None = None,
    ) -> bool:
        """Set the readable members' flags to the explaining assignment closest to
        ``initial`` (fewest flips first); False when there is none (flags then hold
        the last candidate tried).

        ``budget[0]`` holds the member evaluations still allowed.  Each candidate
        costs ``len(readable) * len(members)``; the search gives up (returning False)
        as soon as the next candidate would cost more than what is left.
        ``checkpoint`` is called every :data:`_SEARCH_CHECKPOINT` candidates.
        """
        ids = [member.patch_id for member in readable]
        cost = len(readable) * len(members)
        tried = 0
        for count in range(len(ids) + 1):
            for chosen in itertools.combinations(ids, count):
                if budget[0] < cost:
                    return False
                if checkpoint is not None and tried and not tried % _SEARCH_CHECKPOINT:
                    checkpoint()
                tried += 1
                budget[0] -= cost
                for patch_id in ids:
                    flags[patch_id] = initial[patch_id] != (patch_id in chosen)
                if self._explains(members, readable, observed, flags):
                    return True
        return False

    def _hand_over_base(
        self, patch: Patch, members: list[Patch], position: dict[str, int]
    ) -> None:
        """Give later overlapping layers the original bytes ``patch`` was the base for.

        ``members`` is ``patch``'s overlap cluster in insertion order (it may still list
        patches that were removed since; they are skipped) and ``position`` maps patch
        ids to their insertion position.
        """
        if not patch.original:
            return
        space, start = _canon(patch)
        end = start + patch.size
        pending = bytearray(b"\x01") * patch.size
        own = position[patch.patch_id]
        for other in members:
            if other is patch or self._patches.get(other.patch_id) is not other:
                continue
            other_space, other_start = _canon(other)
            low, high = max(start, other_start), min(end, other_start + other.size)
            if other_space != space or low >= high:
                continue
            if position[other.patch_id] < own:
                # An earlier layer is the base of these bytes, not this patch.
                pending[low - start : high - start] = bytes(high - low)
                continue
            if other.original:
                updated = bytearray(other.original)
                shift = start - other_start
                cursor, stop = low - start, high - start
                while True:
                    first = pending.find(1, cursor, stop)
                    if first < 0:
                        break
                    last = pending.find(0, first, stop)
                    if last < 0:
                        last = stop
                    updated[first + shift : last + shift] = patch.original[first:last]
                    cursor = last
                other.original = bytes(updated)
            elif (
                low == other_start
                and high == other_start + other.size
                and b"\x00" not in pending[low - start : high - start]
            ):
                # The later patch had no original bytes of its own but lies entirely on
                # bytes this patch was the base for: give it those originals.
                other.original = patch.original[low - start : high - start]
            pending[low - start : high - start] = bytes(high - low)
