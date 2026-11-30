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

import itertools
import re
from dataclasses import dataclass, field
from typing import Callable, Iterable, Iterator

from .address import split_file_range, split_va_range
from .errors import LedgerError, UnknownPatchError
from .formats import patches_from_json, patches_to_json
from .models import UNMAPPED, Patch, Segment, WriteOp, new_patch_id

__all__ = ["PatchManager", "ReconcileResult", "detect_conflicts"]

_ONES = re.compile(rb"\x01+")

_SEARCH_LIMIT = 10
"""Most readable patches of one overlap cluster whose flags reconcile searches exhaustively."""


def _canon(patch: Patch) -> tuple[str, int]:
    """Location space and start used for layering (file offset preferred)."""
    if patch.file_offset != UNMAPPED:
        return "file", patch.file_offset
    return "va", patch.addr


def _describe(patch: Patch) -> str:
    if patch.addr != UNMAPPED:
        return f"{patch.addr:#x}"
    return f"file offset {patch.file_offset:#x}"


def _all_set(first: bytearray, second: bytearray) -> bool:
    """True when every position is 1 in ``first`` or ``second`` (0/1 byte masks)."""
    if not first:
        return True
    merged = int.from_bytes(first, "little") | int.from_bytes(second, "little")
    return b"\x00" not in merged.to_bytes(len(first), "little")


def detect_conflicts(patches: Iterable[Patch]) -> list[tuple[Patch, Patch]]:
    """Return every pair of patches whose virtual-address or file-offset ranges overlap.

    Pairs are ordered ``(earlier, later)`` by input position and sorted.  Touching
    ranges do not conflict.
    """
    items = list(patches)
    pairs: set[tuple[int, int]] = set()
    for attribute in ("addr", "file_offset"):
        entries: list[tuple[int, int, int]] = []
        for index, patch in enumerate(items):
            start = getattr(patch, attribute)
            if start != UNMAPPED:
                entries.append((start, start + patch.size, index))
        entries.sort()
        active: list[tuple[int, int]] = []
        for start, end, index in entries:
            active = [entry for entry in active if entry[0] > start]
            for _, other in active:
                pairs.add((min(other, index), max(other, index)))
            active.append((end, index))
    return [(items[first], items[second]) for first, second in sorted(pairs)]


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

    def detect_conflicts(self) -> list[tuple[Patch, Patch]]:
        return detect_conflicts(self._patches.values())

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
        taken = set(self._patches)
        prepared: list[Patch] = []
        for patch in patches:
            if not isinstance(patch, Patch):
                raise TypeError(f"expected Patch, got {type(patch).__name__}")
            if patch.patch_id in taken:
                if not renumber:
                    raise LedgerError(f"duplicate patch id {patch.patch_id!r}")
                patch = patch.copy(patch_id=new_patch_id())
            taken.add(patch.patch_id)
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
        self._hand_over_base(patch)
        del self._patches[patch_id]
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
        for patch in members:
            self.remove(patch.patch_id)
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
        segment_list = list(segments)
        changed: list[str] = []
        for patch in self._patches.values():
            if patch.file_offset == UNMAPPED:
                continue
            if patch.addr != UNMAPPED and split_va_range(patch.addr, patch.size, segment_list) == [
                (patch.addr, patch.file_offset, patch.size)
            ]:
                continue
            pieces = split_file_range(patch.file_offset, patch.size, segment_list)
            addr = pieces[0][1] if len(pieces) == 1 else UNMAPPED
            if addr != patch.addr:
                patch.addr = addr
                changed.append(patch.patch_id)
        return changed

    def reconcile(self, read: Callable[[Patch], bytes | None]) -> ReconcileResult:
        """Update enabled flags from the bytes actually present.

        ``read(patch)`` returns the bytes currently stored in the patch's range, or
        ``None`` when they cannot be read.  A patch whose flag explains the observed
        bytes keeps it; otherwise flipping the flag is tried.  When overlapping
        patches can only be explained by flipping several flags together (as after
        undoing "Enable All" or a group toggle), the explaining assignment with the
        fewest changes is searched for.  Patches that match neither state are
        reported as drifted and keep their flag.  This keeps the ledger consistent
        after an external undo/redo.
        """
        observed: dict[str, bytes | None] = {}
        for patch_id, patch in self._patches.items():
            data = read(patch)
            if data is not None:
                if not isinstance(data, (bytes, bytearray, memoryview)):
                    raise TypeError("read() must return bytes or None")
                data = bytes(data)
                if len(data) != patch.size:
                    data = None
            observed[patch_id] = data
        clusters = self._clusters()
        initial = {patch_id: patch.enabled for patch_id, patch in self._patches.items()}
        flags = dict(initial)
        order = list(self._patches)
        for _ in range(2):
            flipped = False
            for patch_id in reversed(order):
                seen = observed[patch_id]
                if seen is None:
                    continue
                patch = self._patches[patch_id]
                members = clusters.get(patch_id)
                if seen == self._effective(patch, members, flags):
                    continue
                flags[patch_id] = not flags[patch_id]
                if seen == self._effective(patch, members, flags):
                    flipped = True
                    continue
                flags[patch_id] = not flags[patch_id]
            if not flipped:
                break
        self._search_clusters(clusters, observed, flags, initial)
        result = ReconcileResult()
        for patch_id in order:
            patch = self._patches[patch_id]
            seen = observed[patch_id]
            if seen is None:
                result.unreadable.append(patch_id)
                continue
            if flags[patch_id] != patch.enabled:
                (result.enabled if flags[patch_id] else result.disabled).append(patch_id)
            if seen != self._effective(patch, clusters.get(patch_id), flags):
                result.drifted.append(patch_id)
        for patch_id in result.enabled + result.disabled:
            self._patches[patch_id].enabled = flags[patch_id]
        return result

    # -------------------------------------------------------------- persistence

    def to_json(self) -> str:
        """Compact JSON (the Patch Ledger JSON format) for database metadata."""
        return patches_to_json(self._patches.values())

    @classmethod
    def from_json(cls, text: str) -> PatchManager:
        """Inverse of :meth:`to_json`; raises :class:`~.errors.ParseError` when invalid."""
        return cls(patches_from_json(text))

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

    def _effective(
        self, patch: Patch, members: list[Patch] | None, flags: dict[str, bool]
    ) -> bytes | None:
        """Bytes that ``patch``'s range shows under ``flags`` (None if unknown)."""
        if not members:
            if flags[patch.patch_id]:
                return patch.patched
            return patch.original or None
        _, start = _canon(patch)
        size = patch.size
        end = start + size
        layers: list[tuple[Patch, int, int, int]] = []
        for member in members:
            _, member_start = _canon(member)
            low = max(start, member_start)
            high = min(end, member_start + member.size)
            if low < high:
                layers.append((member, member_start, low, high))
        result = bytearray(size)
        base_known = bytearray(size)
        for member, member_start, low, high in reversed(layers):
            if member.original:
                result[low - start : high - start] = member.original[
                    low - member_start : high - member_start
                ]
                base_known[low - start : high - start] = b"\x01" * (high - low)
            else:
                base_known[low - start : high - start] = bytes(high - low)
        covered = bytearray(size)
        for member, member_start, low, high in layers:
            if flags[member.patch_id]:
                result[low - start : high - start] = member.patched[
                    low - member_start : high - member_start
                ]
                covered[low - start : high - start] = b"\x01" * (high - low)
        if not _all_set(base_known, covered):
            return None
        return bytes(result)

    def _explains(
        self,
        members: list[Patch],
        readable: list[Patch],
        observed: dict[str, bytes | None],
        flags: dict[str, bool],
    ) -> bool:
        """True when ``flags`` explain the observed bytes of every readable member."""
        return all(
            self._effective(member, members, flags) == observed[member.patch_id] for member in readable
        )

    def _search_clusters(
        self,
        clusters: dict[str, list[Patch]],
        observed: dict[str, bytes | None],
        flags: dict[str, bool],
        initial: dict[str, bool],
    ) -> None:
        """Re-solve overlap clusters that single flag flips left unexplained.

        For each such cluster with at most ``_SEARCH_LIMIT`` readable members, the
        readable members' flags become the assignment that explains them all with
        the fewest differences from ``initial``.  When no assignment does, ``flags``
        is left unchanged.  Unreadable members keep their flags.
        """
        searched: set[int] = set()
        for members in clusters.values():
            if id(members) in searched:
                continue
            searched.add(id(members))
            readable = [member for member in members if observed[member.patch_id] is not None]
            if len(readable) > _SEARCH_LIMIT or self._explains(members, readable, observed, flags):
                continue
            ids = [member.patch_id for member in readable]
            fallback = {patch_id: flags[patch_id] for patch_id in ids}
            if not self._closest_explanation(members, readable, observed, flags, initial):
                flags.update(fallback)

    def _closest_explanation(
        self,
        members: list[Patch],
        readable: list[Patch],
        observed: dict[str, bytes | None],
        flags: dict[str, bool],
        initial: dict[str, bool],
    ) -> bool:
        """Set the readable members' flags to the explaining assignment closest to
        ``initial`` (fewest flips first); False when there is none (flags then hold
        the last candidate tried)."""
        ids = [member.patch_id for member in readable]
        for count in range(len(ids) + 1):
            for chosen in itertools.combinations(ids, count):
                for patch_id in ids:
                    flags[patch_id] = initial[patch_id] != (patch_id in chosen)
                if self._explains(members, readable, observed, flags):
                    return True
        return False

    def _hand_over_base(self, patch: Patch) -> None:
        if not patch.original:
            return
        space, start = _canon(patch)
        end = start + patch.size
        pending = bytearray(b"\x01") * patch.size
        order = list(self._patches)
        position = order.index(patch.patch_id)
        for patch_id in order[:position]:
            other = self._patches[patch_id]
            other_space, other_start = _canon(other)
            low, high = max(start, other_start), min(end, other_start + other.size)
            if other_space == space and low < high:
                pending[low - start : high - start] = bytes(high - low)
        for patch_id in order[position + 1 :]:
            other = self._patches[patch_id]
            other_space, other_start = _canon(other)
            low, high = max(start, other_start), min(end, other_start + other.size)
            if other_space != space or low >= high:
                continue
            if other.original:
                updated = bytearray(other.original)
                for match in _ONES.finditer(pending, low - start, high - start):
                    first, last = match.span()
                    updated[first + start - other_start : last + start - other_start] = (
                        patch.original[first:last]
                    )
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
