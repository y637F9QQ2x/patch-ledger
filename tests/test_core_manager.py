from __future__ import annotations

import itertools
import os
import random
import re
import time

import pytest

from patch_ledger.core import formats
from patch_ledger.core import manager as manager_module
from patch_ledger.core.errors import LedgerError, ParseError, UnknownPatchError
from patch_ledger.core.manager import (
    MAX_CLUSTER_SIZE,
    AddressIndex,
    CoverageIndex,
    PatchManager,
    ReconcileResult,
    detect_conflicts,
    layer_key,
)
from patch_ledger.core.models import UNMAPPED, Patch, Segment, WriteOp

REGRESSION_BOUND = 30.0
"""Seconds; only catches algorithmic regressions (the operations take well under a second)."""


class Memory:
    """Identity-mapped byte store that applies WriteOps the way the adapter does."""

    def __init__(self, data: bytes) -> None:
        self.data = bytearray(data)

    @staticmethod
    def _location(addr: int, file_offset: int) -> int:
        return addr if addr != UNMAPPED else file_offset

    def apply(self, ops: list[WriteOp]) -> None:
        for op in ops:
            start = self._location(op.addr, op.file_offset)
            self.data[start : start + len(op.data)] = op.data

    def read(self, patch: Patch) -> bytes:
        start = self._location(patch.addr, patch.file_offset)
        return bytes(self.data[start : start + patch.size])

    def record(self, manager: PatchManager, start: int, patched: bytes, **kwargs) -> Patch:
        original = bytes(self.data[start : start + len(patched)])
        patch = Patch(start, start, original, patched, **kwargs)
        self.apply(manager.add(patch))
        return patch

    def __getitem__(self, item):
        return bytes(self.data[item])


def assert_consistent(manager: PatchManager, memory: Memory, initial: bytes) -> None:
    expected = bytearray(initial)
    manager.overlay(expected)
    assert memory.data == expected
    for patch in manager:
        assert manager.effective_bytes(patch.patch_id) == memory.read(patch)
    result = manager.reconcile(memory.read)
    assert not result.changed and not result.drifted and not result.unreadable


# ------------------------------------------------------------------ basics


def test_add_returns_the_write_for_enabled_patches():
    manager = PatchManager()
    patch = Patch(0x10, 0x10, b"\x00", b"\x01")
    assert manager.add(patch) == [WriteOp(0x10, 0x10, b"\x01", patch.patch_id)]
    disabled = Patch(0x20, 0x20, b"\x00", b"\x02", enabled=False)
    assert manager.add(disabled) == []
    assert len(manager) == 2 and list(manager) == [patch, disabled]
    assert patch.patch_id in manager and patch in manager
    assert patch.copy() not in manager  # same id, different object
    assert 5 not in manager


def test_duplicate_ids():
    patch = Patch(1, 1, b"\x00", b"\x01")
    manager = PatchManager([patch])
    with pytest.raises(LedgerError):
        manager.add(patch.copy())
    other = Patch(2, 2, b"\x00", b"\x02")
    with pytest.raises(LedgerError):
        manager.add_many([other, patch.copy(addr=3, file_offset=3)])
    assert len(manager) == 1  # add_many is atomic
    (op,) = manager.add(patch.copy(addr=9, file_offset=9), renumber=True)
    assert op.patch_id != patch.patch_id and len(manager) == 2
    with pytest.raises(LedgerError):
        PatchManager([patch, patch.copy()])
    with pytest.raises(TypeError):
        PatchManager([object()])  # type: ignore[list-item]
    with pytest.raises(TypeError):
        manager.add("patch")  # type: ignore[arg-type]


def test_unknown_ids():
    manager = PatchManager()
    for call in (
        lambda: manager.get("nope"),
        lambda: manager.toggle("nope"),
        lambda: manager.revert("nope"),
        lambda: manager.remove("nope"),
        lambda: manager.set_enabled("nope", True),
        lambda: manager.index_of("nope"),
        lambda: manager.get(["unhashable"]),
    ):
        with pytest.raises(UnknownPatchError) as excinfo:
            call()
        assert isinstance(excinfo.value, KeyError) and isinstance(excinfo.value, LedgerError)
        assert "no patch with id" in str(excinfo.value)
    assert str(UnknownPatchError()) == "unknown patch"


def test_toggle_round_trip():
    memory = Memory(b"\x74\x05\x00\x00")
    manager = PatchManager()
    patch = memory.record(manager, 0, b"\xeb\x05")
    assert memory[0:2] == b"\xeb\x05"
    ops = manager.toggle(patch.patch_id)
    assert ops == [WriteOp(0, 0, b"\x74\x05", patch.patch_id)] and not patch.enabled
    memory.apply(ops)
    assert memory[0:2] == b"\x74\x05"
    memory.apply(manager.toggle(patch.patch_id))
    assert memory[0:2] == b"\xeb\x05" and patch.enabled


def test_disable_without_original_fails_without_changes():
    manager = PatchManager([Patch(UNMAPPED, 5, b"", b"\x90")])
    (patch,) = manager
    with pytest.raises(LedgerError, match="original bytes are unknown"):
        manager.toggle(patch.patch_id)
    assert patch.enabled
    with pytest.raises(LedgerError):
        manager.revert(patch.patch_id)
    assert len(manager) == 1


def test_set_enabled():
    manager = PatchManager([Patch(1, 1, b"\x00", b"\x01")])
    (patch,) = manager
    assert manager.set_enabled(patch.patch_id, True) == []
    assert manager.set_enabled(patch.patch_id, False)[0].data == b"\x00"
    with pytest.raises(TypeError):
        manager.set_enabled(patch.patch_id, 1)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        manager.set_all("yes")  # type: ignore[arg-type]


def test_toggle_group_semantics():
    memory = Memory(bytes(32))
    manager = PatchManager()
    first = memory.record(manager, 0, b"\x01", group="g")
    second = memory.record(manager, 4, b"\x02", group="g")
    other = memory.record(manager, 8, b"\x03", group="h")
    loose = memory.record(manager, 12, b"\x04")
    memory.apply(manager.toggle(first.patch_id))  # g is now mixed
    memory.apply(manager.toggle_group("g"))  # mixed -> all enabled
    assert first.enabled and second.enabled
    memory.apply(manager.toggle_group("g"))  # all enabled -> all disabled
    assert not first.enabled and not second.enabled and other.enabled
    assert memory[0:13] == bytes(8) + b"\x03" + bytes(3) + b"\x04"
    memory.apply(manager.toggle_group(""))  # the ungrouped patches
    assert not loose.enabled
    memory.apply(manager.set_group_enabled("g", True))
    assert first.enabled and second.enabled
    with pytest.raises(LedgerError):
        manager.toggle_group("missing")
    assert manager.groups == {"g": [first.patch_id, second.patch_id], "h": [other.patch_id]}
    assert manager.group_members("") == [loose]


def test_toggle_all_and_set_all():
    memory = Memory(bytes(16))
    manager = PatchManager()
    assert manager.toggle_all() == []
    patches = [memory.record(manager, offset, b"\xff") for offset in (0, 2, 4)]
    memory.apply(manager.toggle(patches[0].patch_id))
    memory.apply(manager.toggle_all())  # not everything enabled -> enable all
    assert all(p.enabled for p in patches)
    memory.apply(manager.toggle_all())
    assert not any(p.enabled for p in patches) and memory.data == bytes(16)
    memory.apply(manager.set_all(True))
    assert memory[0:6] == b"\xff\x00\xff\x00\xff\x00"
    assert manager.set_all(True) == []
    assert manager.enabled_patches() == patches


def test_revert_restores_and_removes():
    memory = Memory(b"\x10\x20\x30\x40")
    manager = PatchManager()
    patch = memory.record(manager, 1, b"\xaa\xbb")
    memory.apply(manager.revert(patch.patch_id))
    assert memory.data == b"\x10\x20\x30\x40" and len(manager) == 0
    disabled = memory.record(manager, 0, b"\x99")
    memory.apply(manager.toggle(disabled.patch_id))
    assert manager.revert(disabled.patch_id) == [] and len(manager) == 0


def test_revert_group_and_revert_all():
    initial = bytes(range(32))
    memory = Memory(initial)
    manager = PatchManager()
    memory.record(manager, 0, b"\xff\xff", group="a")
    memory.record(manager, 1, b"\xee\xee", group="a")
    kept = memory.record(manager, 10, b"\xdd", group="b")
    memory.apply(manager.revert_group("a"))
    assert list(manager) == [kept]
    assert memory[0:4] == initial[0:4]
    with pytest.raises(LedgerError):
        manager.revert_group("a")
    memory.record(manager, 20, b"\xcc\xcc")
    memory.apply(manager.revert_all())
    assert memory.data == initial and len(manager) == 0


def test_remove_forgets_without_writing():
    memory = Memory(bytes(4))
    manager = PatchManager()
    patch = memory.record(manager, 0, b"\x01")
    assert manager.remove(patch.patch_id) is patch
    assert memory[0:1] == b"\x01" and len(manager) == 0
    unknown = Patch(UNMAPPED, 0, b"", b"\x02")
    above = Patch(UNMAPPED, 0, b"\x02", b"\x03")
    manager.add_many([unknown, above])
    manager.remove(unknown.patch_id)  # nothing to hand over
    assert above.original == b"\x02" and list(manager) == [above]


def test_unknown_original_error_names_the_address():
    manager = PatchManager([Patch(0x401000, UNMAPPED, b"", b"\x90")])
    (patch,) = manager
    with pytest.raises(LedgerError, match="0x401000"):
        manager.toggle(patch.patch_id)


# ----------------------------------------------------------- overlapping


def test_overlapping_layers():
    initial = bytes(12)
    memory = Memory(initial)
    manager = PatchManager()
    bottom = memory.record(manager, 0, b"\x11" * 8)
    top = memory.record(manager, 4, b"\x22" * 8)
    assert top.original == b"\x11" * 4 + bytes(4)
    assert memory.data == b"\x11" * 4 + b"\x22" * 8
    ops = manager.toggle(bottom.patch_id)  # the top layer keeps covering [4, 8)
    assert ops == [WriteOp(0, 0, bytes(4) + b"\x22" * 4, bottom.patch_id)]
    memory.apply(ops)
    assert_consistent(manager, memory, initial)
    memory.apply(manager.toggle(top.patch_id))  # nothing enabled: the true originals return
    assert memory.data == initial
    assert_consistent(manager, memory, initial)
    memory.apply(manager.toggle(bottom.patch_id))
    assert memory.data == b"\x11" * 8 + bytes(4)
    assert_consistent(manager, memory, initial)
    assert manager.detect_conflicts() == [(bottom, top)]


def test_revert_of_the_bottom_layer_hands_over_the_base():
    initial = bytes(12)
    memory = Memory(initial)
    manager = PatchManager()
    bottom = memory.record(manager, 0, b"\x11" * 8)
    top = memory.record(manager, 4, b"\x22" * 8)
    memory.apply(manager.revert(bottom.patch_id))
    assert top.original == bytes(8)
    assert memory.data == bytes(4) + b"\x22" * 8
    memory.apply(manager.toggle(top.patch_id))
    assert memory.data == initial


def test_forget_hands_original_bytes_to_later_layers():
    memory = Memory(bytes(6))
    manager = PatchManager()
    bottom = memory.record(manager, 0, b"\x11\x11\x11")
    top = memory.record(manager, 1, b"\x22\x22\x22")
    assert top.original == b"\x11\x11\x00"
    manager.remove(bottom.patch_id)
    assert top.original == b"\x00\x00\x00"
    memory.apply(manager.toggle(top.patch_id))
    assert memory.data == b"\x11" + bytes(5)  # the forgotten patch's own byte stays


def test_forget_fills_a_contained_layer_without_original():
    manager = PatchManager()
    outer = Patch(0, 0, b"\x00" * 4, b"\x11" * 4)
    inner = Patch(1, 1, b"", b"\x22\x22")
    manager.add_many([outer, inner])
    manager.remove(outer.patch_id)
    assert inner.original == b"\x00\x00"
    partial = Patch(10, 10, b"\x00\x00", b"\x11\x11")
    straddling = Patch(11, 11, b"", b"\x33\x33")
    manager.add_many([partial, straddling])
    manager.remove(partial.patch_id)
    assert straddling.original == b""  # only partly covered: cannot be completed


def test_earlier_layer_without_original_means_unknown_base():
    manager = PatchManager()
    unknown = Patch(UNMAPPED, 0, b"", b"\x11\x11")
    known = Patch(UNMAPPED, 0, b"\x11\x11", b"\x22\x22")
    manager.add_many([unknown, known])
    with pytest.raises(LedgerError):
        manager.set_all(False)
    assert unknown.enabled and known.enabled
    ops = manager.toggle(known.patch_id)  # the unknown layer still covers these bytes
    assert ops[0].data == b"\x11\x11"


def test_va_only_patches_layer_by_address():
    manager = PatchManager()
    first = Patch(0x500, UNMAPPED, b"\x00\x00", b"\x01\x01")
    second = Patch(0x501, UNMAPPED, b"\x01\x00", b"\x02\x02")
    manager.add_many([first, second])
    (op,) = manager.toggle(second.patch_id)
    assert (op.addr, op.file_offset, op.data) == (0x501, UNMAPPED, b"\x01\x00")


def test_random_state_machine():
    rng = random.Random(0x5747E)
    for _ in range(60):
        initial = bytes(rng.getrandbits(8) for _ in range(256))
        memory = Memory(initial)
        manager = PatchManager()
        for _ in range(60):
            action = rng.random()
            patches = list(manager)
            if action < 0.35 or not patches:
                start = rng.randrange(0, 250)
                size = rng.randrange(1, min(24, 256 - start) + 1)
                patched = bytes(rng.getrandbits(8) for _ in range(size))
                memory.record(manager, start, patched, group=rng.choice(("", "a", "b")))
            elif action < 0.6:
                memory.apply(manager.toggle(rng.choice(patches).patch_id))
            elif action < 0.7:
                group = rng.choice(("", "a", "b"))
                if manager.group_members(group):
                    memory.apply(manager.toggle_group(group))
            elif action < 0.78:
                memory.apply(manager.toggle_all())
            elif action < 0.86:
                memory.apply(manager.set_all(rng.random() < 0.5))
            elif action < 0.96:
                memory.apply(manager.revert(rng.choice(patches).patch_id))
            else:
                group = rng.choice(("a", "b"))
                if manager.group_members(group):
                    memory.apply(manager.revert_group(group))
            assert_consistent(manager, memory, initial)
        memory.apply(manager.revert_all())
        assert memory.data == initial


# --------------------------------------------------------------- reconcile


def test_reconcile_singletons():
    memory = Memory(bytes(16))
    manager = PatchManager()
    patch = memory.record(manager, 0, b"\xaa\xbb")
    memory.data[0:2] = b"\x00\x00"  # e.g. an undo outside the ledger
    result = manager.reconcile(memory.read)
    assert result.disabled == [patch.patch_id] and result.changed and not patch.enabled
    memory.data[0:2] = b"\xaa\xbb"  # redo
    assert manager.reconcile(memory.read).enabled == [patch.patch_id] and patch.enabled
    memory.data[0:2] = b"\x12\x34"
    drift = manager.reconcile(memory.read)
    assert drift.drifted == [patch.patch_id] and not drift.changed and patch.enabled
    no_op = memory.record(manager, 4, b"\x00")  # patched == original: either flag fits
    assert manager.reconcile(memory.read).drifted == [patch.patch_id]
    assert no_op.enabled


def test_reconcile_after_an_external_undo_of_an_overlapping_toggle():
    memory = Memory(bytes(16))
    manager = PatchManager()
    bottom = memory.record(manager, 0, b"\x11" * 8)
    top = memory.record(manager, 4, b"\x22" * 8)
    memory.apply(manager.toggle(top.patch_id))
    assert memory[4:12] == b"\x11" * 4 + bytes(4)
    memory.data[4:12] = b"\x22" * 8  # undo restores the top layer's bytes
    result = manager.reconcile(memory.read)
    assert (result.enabled, result.disabled, result.drifted) == ([top.patch_id], [], [])
    assert top.enabled and bottom.enabled


def test_reconcile_after_an_external_undo_of_enable_all_on_stacked_patches():
    """No single flip explains the bytes: both stacked patches must flip together."""
    memory = Memory(bytes(16))
    manager = PatchManager()
    first = memory.record(manager, 4, b"\x90")
    second = memory.record(manager, 4, b"\x6f")  # the same byte patched again
    memory.apply(manager.set_all(False))
    before = bytes(memory.data)
    memory.apply(manager.set_all(True))
    memory.data[:] = before  # an undo of 'Enable All' outside the ledger
    result = manager.reconcile(memory.read)
    assert (result.enabled, result.disabled, result.drifted) == ([], [first.patch_id, second.patch_id], [])
    assert not first.enabled and not second.enabled
    assert_consistent(manager, memory, bytes(16))


def test_reconcile_after_an_external_undo_and_redo_of_a_group_toggle():
    initial = bytes(range(32))
    memory = Memory(initial)
    manager = PatchManager()
    patches = [
        memory.record(manager, 0, b"\xaa" * 8, group="g"),
        memory.record(manager, 4, b"\xbb" * 8, group="g"),
        memory.record(manager, 6, b"\xcc" * 2, group="g"),
    ]
    memory.apply(manager.set_group_enabled("g", False))
    disabled = bytes(memory.data)
    memory.apply(manager.toggle_group("g"))
    enabled = bytes(memory.data)
    memory.data[:] = disabled  # undo
    result = manager.reconcile(memory.read)
    assert result.drifted == [] and not any(patch.enabled for patch in patches)
    assert_consistent(manager, memory, initial)
    memory.data[:] = enabled  # redo
    result = manager.reconcile(memory.read)
    assert result.drifted == [] and all(patch.enabled for patch in patches)
    assert_consistent(manager, memory, initial)


def test_reconcile_search_is_bounded():
    memory = Memory(bytes(4))
    manager = PatchManager()
    stack = [memory.record(manager, 1, bytes([value])) for value in range(1, 12)]  # 11 layers
    memory.apply(manager.set_all(False))
    before = bytes(memory.data)
    memory.apply(manager.set_all(True))
    memory.data[:] = before  # an undo of 'Enable All'
    result = manager.reconcile(memory.read)
    assert result.drifted == [patch.patch_id for patch in stack]  # too many layers to search
    assert all(patch.enabled for patch in stack)
    manager.remove(stack[0].patch_id)  # ten layers are searched
    result = manager.reconcile(memory.read)
    assert result.drifted == [] and not any(patch.enabled for patch in stack[1:])
    assert_consistent(manager, memory, bytes(4))


def test_reconcile_keeps_flags_when_no_assignment_explains_a_cluster():
    memory = Memory(bytes(16))
    manager = PatchManager()
    bottom = memory.record(manager, 0, b"\x11" * 4)
    top = memory.record(manager, 2, b"\x22" * 4)
    memory.data[0:6] = b"\x77" * 6  # changed outside the ledger: no flags fit
    result = manager.reconcile(memory.read)
    assert (result.enabled, result.disabled) == ([], [])
    assert result.drifted == [bottom.patch_id, top.patch_id]
    assert bottom.enabled and top.enabled


def test_reconcile_unreadable_and_bad_reads():
    manager = PatchManager([Patch(0, 0, b"\x00", b"\x01"), Patch(5, 5, b"\x00\x00", b"\x01\x01")])
    first, second = manager
    result = manager.reconcile(lambda patch: None if patch is first else b"\x01")
    assert result.unreadable == [first.patch_id, second.patch_id]
    assert isinstance(result, ReconcileResult) and not result.changed
    with pytest.raises(TypeError):
        manager.reconcile(lambda patch: "text")  # type: ignore[arg-type,return-value]
    assert manager.reconcile(lambda patch: memoryview(patch.patched)).drifted == []


def test_reconcile_with_unknown_original():
    manager = PatchManager([Patch(UNMAPPED, 0, b"", b"\x01")])
    (patch,) = manager
    assert manager.reconcile(lambda p: b"\x01").drifted == []
    assert manager.reconcile(lambda p: b"\x07").drifted == [patch.patch_id]


def test_with_base_originals():
    memory = Memory(bytes(range(16)))
    manager = PatchManager()
    bottom = memory.record(manager, 2, b"\xaa" * 4)
    top = memory.record(manager, 4, b"\xbb" * 4)  # records the bottom layer's bytes
    alone = memory.record(manager, 12, b"\xcc")
    assert top.original == b"\xaa\xaa\x06\x07"
    based = manager.with_base_originals([top, alone, bottom])
    assert based[0].original == bytes([4, 5, 6, 7]) and based[0].patch_id == top.patch_id
    assert based[1] is alone and based[2].original == bottom.original
    assert top.original == b"\xaa\xaa\x06\x07"  # the ledger itself is unchanged
    unknown = Patch(UNMAPPED, 0, b"", b"\x01" * 4)
    partial = Patch(UNMAPPED, 2, bytes(4), b"\x02" * 4)
    assert PatchManager([unknown, partial]).with_base_originals([partial])[0].original == b""
    with pytest.raises(UnknownPatchError):
        manager.with_base_originals([Patch(0, 0, b"", b"\x00")])


def test_coverage_mask():
    first = Patch(0x10, 0x10, b"", b"\x00" * 4)
    va_only = Patch(0x20, UNMAPPED, b"", b"\x00" * 2)
    manager = PatchManager([first, va_only])
    assert manager.coverage(Patch(0x12, 0x12, b"", b"\x00" * 4)) == bytearray(b"\x01\x01\x00\x00")
    assert manager.coverage(Patch(0x1F, UNMAPPED, b"", b"\x00" * 3)) == bytearray(b"\x00\x01\x01")
    assert manager.coverage(Patch(UNMAPPED, 0x20, b"", b"\x00")) == bytearray(1)  # different space
    assert manager.coverage(first) == bytearray(4)  # a patch does not cover itself


# ------------------------------------------------------------------- remap


def test_remap_follows_a_rebased_layout():
    old = [Segment(0x400000, 0x0, 0x400), Segment(0x401000, 0x400, 0x1000)]
    new = [Segment(0x10000000, 0x0, 0x400), Segment(0x10001000, 0x400, 0x1000)]
    text = Patch(0x401010, 0x410, b"\x00", b"\x01")
    va_only = Patch(0x401234, UNMAPPED, b"", b"\x01")
    overlay = Patch(UNMAPPED, 0x1700, b"", b"\x01")
    manager = PatchManager([text, va_only, overlay])
    assert manager.remap(old) == []
    assert manager.remap(new) == [text.patch_id]
    assert (text.addr, va_only.addr, overlay.addr) == (0x10001010, 0x401234, UNMAPPED)
    assert manager.remap(new) == []
    assert manager.remap([Segment(0x5000, 0x1700, 0x100)] + new) == [overlay.patch_id]
    assert overlay.addr == 0x5000


def test_remap_drops_addresses_that_no_longer_map_contiguously():
    layout = [Segment(0x400000, 0x0, 0x400), Segment(0x401000, 0x400, 0x1000)]
    straddling = Patch(0x4003FE, 0x3FE, b"", b"\x00" * 4)
    manager = PatchManager([straddling])
    assert manager.remap(layout) == [straddling.patch_id]
    assert straddling.addr == UNMAPPED and straddling.file_offset == 0x3FE


def test_remap_keeps_valid_aliases():
    aliases = [Segment(0x1000, 0x0, 0x100), Segment(0x2000, 0x0, 0x100)]
    alias = Patch(0x2010, 0x10, b"", b"\x01")
    manager = PatchManager([alias])
    assert manager.remap(aliases) == [] and alias.addr == 0x2010
    assert manager.remap(aliases[:1]) == [alias.patch_id] and alias.addr == 0x1010


# --------------------------------------------------------------- conflicts


def test_detect_conflicts():
    a = Patch(0x10, 0x100, b"", b"\x00" * 4)
    b = Patch(0x12, 0x500, b"", b"\x00" * 4)  # overlaps a by address
    c = Patch(0x40, 0x102, b"", b"\x00")  # overlaps a by file offset
    d = Patch(0x14, 0x104, b"", b"\x00")  # touches a, overlaps b by address
    e = Patch(UNMAPPED, 0x12, b"", b"\x00" * 8)  # file-only: never meets VA-only patches
    f = Patch(0x13, UNMAPPED, b"", b"\x00")  # VA-only inside a and b
    assert detect_conflicts([a, b, c, d, e, f]) == [(a, b), (a, c), (a, f), (b, d), (b, f)]
    assert detect_conflicts([]) == []
    aliases = [Patch(0x1000, 0x10, b"", b"\x00"), Patch(0x2000, 0x10, b"", b"\x00")]
    assert detect_conflicts(aliases) == [tuple(aliases)]


# ---------------------------------------------------------- queries & misc


def test_queries():
    manager = PatchManager()
    first = Patch(0x401000, 0x400, b"\x00\x00", b"\x01\x01")
    second = Patch(0x401001, 0x401, b"\x01", b"\x02", enabled=False)
    va_only = Patch(0x500000, UNMAPPED, b"", b"\x03")
    manager.add_many([first, second, va_only])
    assert manager.find_at(0x401001) == [first, second]
    assert manager.find_at(0x401002) == []
    assert manager.find_at_file_offset(0x400) == [first]
    assert manager.find_same(Patch(0x9999, 0x400, b"", b"\x01\x01")) is first
    assert manager.find_same(Patch(0x401000, 0x400, b"", b"\x01\x02")) is None
    assert manager.find_same(Patch(0x500000, UNMAPPED, b"", b"\x03")) is va_only
    assert manager.index_of(va_only.patch_id) == 2
    assert manager.enabled_patches() == [first, va_only]
    snapshot = manager.patches
    snapshot.clear()
    assert len(manager) == 3
    assert manager.effective_bytes(second.patch_id) == b"\x01"
    assert manager.effective_bytes(va_only.patch_id) == b"\x03"


def test_groups_and_notes():
    manager = PatchManager([Patch(1, 1, b"\x00", b"\x01"), Patch(2, 2, b"\x00", b"\x02")])
    first, second = manager
    manager.set_group(first.patch_id, "keep")
    manager.set_group(second.patch_id, "keep")
    manager.set_note(first.patch_id, "why")
    assert manager.groups == {"keep": [first.patch_id, second.patch_id]}
    assert manager.rename_group("keep", "new") == 2
    assert first.group == second.group == "new" and first.note == "why"
    with pytest.raises(LedgerError):
        manager.rename_group("keep", "x")
    with pytest.raises(ValueError):
        manager.set_group(first.patch_id, "g" * 1000)
    with pytest.raises(TypeError):
        manager.set_note(first.patch_id, None)  # type: ignore[arg-type]
    assert first.group == "new"


def test_overlay_window():
    manager = PatchManager(
        [
            Patch(0, 10, b"", b"\x01\x02\x03"),
            Patch(0, 11, b"", b"\x09", enabled=False),
            Patch(5, UNMAPPED, b"", b"\x07"),
            Patch(0, 12, b"", b"\x0c\x0d"),
        ]
    )
    window = bytearray(4)
    assert manager.overlay(window, base_offset=11) == 2
    assert window == b"\x02\x0c\x0d\x00"
    assert manager.overlay(bytearray(4), base_offset=100) == 0


def test_json_round_trip_and_copy():
    manager = PatchManager()
    manager.add_many(
        [
            Patch(0x401000, 0x400, b"\x74", b"\xeb", group="g", note="n"),
            Patch(UNMAPPED, 0x1700, b"", b"\x00\x01", enabled=False),
        ]
    )
    restored = PatchManager.from_json(manager.to_json())
    assert list(restored) == list(manager)
    clone = manager.copy()
    assert list(clone) == list(manager)
    next(iter(clone)).note = "changed"
    assert next(iter(manager)).note == "n"
    for bad in ("", "{}", '{"version": 1, "patches": [1]}', "[]"):
        with pytest.raises(ParseError):
            PatchManager.from_json(bad)
    assert len(PatchManager.from_json(PatchManager().to_json())) == 0


# --------------------------------------------------------- capacity and limits


def test_stored_ledgers_are_not_limited_by_the_file_size_limit(monkeypatch):
    monkeypatch.setattr(formats, "MAX_INPUT_SIZE", 64)
    manager = PatchManager([Patch(1, 1, bytes(100), bytes(range(100)))])
    text = manager.to_json()
    assert len(text) > 64
    assert list(PatchManager.from_json(text)) == list(manager)
    with pytest.raises(ParseError, match="larger"):
        formats.patches_from_json(text)  # files keep the limit


def test_check_capacity_uses_the_load_limits(monkeypatch):
    monkeypatch.setattr(manager_module, "MAX_PATCHES", 2)
    monkeypatch.setattr(manager_module, "MAX_TOTAL_BYTES", 4)
    monkeypatch.setattr(formats, "MAX_PATCHES", 2)
    monkeypatch.setattr(formats, "MAX_TOTAL_BYTES", 4)
    manager = PatchManager([Patch(0, 0, b"\x00", b"\x01"), Patch(2, 2, b"\x00\x00\x00", b"\x01\x02\x03")])
    manager.check_capacity()  # exactly at both limits
    assert len(PatchManager.from_json(manager.to_json())) == 2
    manager.add(Patch(9, 9, b"\x00", b"\x01"))
    with pytest.raises(LedgerError, match="at most 2 patches; this change was not applied"):
        manager.check_capacity()
    with pytest.raises(ParseError):
        PatchManager.from_json(manager.to_json())
    heavy = PatchManager([Patch(0, 0, bytes(5), b"\x01" * 5)])
    with pytest.raises(LedgerError, match="at most 4 patched bytes"):
        heavy.check_capacity()
    with pytest.raises(ParseError):
        PatchManager.from_json(heavy.to_json())


def test_add_many_checks_ids_within_the_batch():
    manager = PatchManager([Patch(0, 0, b"\x00", b"\x01", patch_id="a")])
    twins = [Patch(1, 1, b"\x00", b"\x01", patch_id="b"), Patch(2, 2, b"\x00", b"\x01", patch_id="b")]
    with pytest.raises(LedgerError, match="duplicate patch id 'b'"):
        manager.add_many(twins)
    assert len(manager) == 1
    ops = manager.add_many(twins + [Patch(3, 3, b"\x00", b"\x01", patch_id="a")], renumber=True)
    ids = [op.patch_id for op in ops]
    assert len(manager) == 4 and len(set(ids)) == 3 and ids[0] == "b" and "a" not in ids


# ------------------------------------------------------------ cluster limits


def test_largest_cluster_of_stacked_chained_and_separate_patches():
    assert PatchManager().largest_cluster() == 0
    stacked = PatchManager([Patch(0x10, 0x10, b"", bytes([n])) for n in range(10)])
    assert stacked.largest_cluster() == 10
    chain = PatchManager([Patch(n * 2, n * 2, b"", b"\x00" * 3) for n in range(30)])  # neighbours overlap
    assert chain.largest_cluster() == 30
    touching = PatchManager([Patch(n * 2, n * 2, b"", b"\x00" * 2) for n in range(30)])
    assert touching.largest_cluster() == 1
    assert stacked.largest_cluster([Patch(0x10, 0x10, b"", b"\x01")] * 3) == 13
    assert stacked.largest_cluster([Patch(0x10, UNMAPPED, b"", b"\x01")] * 3) == 10  # another space
    with pytest.raises(TypeError):
        stacked.largest_cluster(["patch"])  # type: ignore[list-item]


def test_check_cluster_size():
    manager = PatchManager([Patch(0x401000, 0x400, b"", bytes([n % 256])) for n in range(MAX_CLUSTER_SIZE)])
    manager.check_cluster_size()
    manager.check_cluster_size([Patch(0x401001, 0x401, b"", b"\x00")])  # touches, does not overlap
    with pytest.raises(LedgerError, match=f"more than {MAX_CLUSTER_SIZE} patches would overlap at 0x401000"):
        manager.check_cluster_size([Patch(0x401000, 0x400, b"", b"\x00")])
    file_only = PatchManager([Patch(UNMAPPED, 0x20, b"", b"\x00")] * 1)
    with pytest.raises(LedgerError, match="file offset 0x20"):
        file_only.check_cluster_size([Patch(UNMAPPED, 0x20, b"", b"\x01") for _ in range(MAX_CLUSTER_SIZE)])


# ------------------------------------------------- hostile stored ledgers


def _stacked(count: int, addr: int = 0x401000, offset: int = 0x400) -> list[Patch]:
    """``count`` one-byte patches on the same byte (what no command lets a ledger hold)."""
    return [Patch(addr, offset, b"", bytes([n % 256])) for n in range(count)]


def test_from_json_rejects_an_oversized_overlap_cluster(monkeypatch):
    with pytest.raises(ParseError, match=f"more than {MAX_CLUSTER_SIZE} patches overlap at 0x401000"):
        PatchManager.from_json(formats.patches_to_json(_stacked(MAX_CLUSTER_SIZE + 1)))
    chain = [Patch(0x401000 + 2 * n, 0x400 + 2 * n, b"", b"\x00" * 3) for n in range(MAX_CLUSTER_SIZE + 1)]
    with pytest.raises(ParseError, match=f"more than {MAX_CLUSTER_SIZE} patches overlap at 0x401000"):
        PatchManager.from_json(formats.patches_to_json(chain))
    file_only = [Patch(UNMAPPED, 0x20, b"", bytes([n])) for n in range(MAX_CLUSTER_SIZE + 1)]
    with pytest.raises(ParseError, match="overlap at file offset 0x20"):
        PatchManager.from_json(formats.patches_to_json(file_only))
    at_the_limit = (
        _stacked(MAX_CLUSTER_SIZE)
        + _stacked(MAX_CLUSTER_SIZE, addr=0x402000, offset=0x800)
        + [Patch(0x401000, UNMAPPED, b"", bytes([n])) for n in range(MAX_CLUSTER_SIZE)]  # another space
        + [Patch(0x403000 + 2 * n, 0xC00 + 2 * n, b"", b"\x00" * 3) for n in range(MAX_CLUSTER_SIZE)]
    )
    loaded = PatchManager.from_json(formats.patches_to_json(at_the_limit))
    assert len(loaded) == 4 * MAX_CLUSTER_SIZE and loaded.largest_cluster() == MAX_CLUSTER_SIZE
    # A 4,000-patch stack (26 s of reconcile before the limit existed) is turned away
    # while loading, before any layer of it is ever evaluated.
    evaluated = []
    monkeypatch.setattr(PatchManager, "_effective", lambda *args: evaluated.append(args))
    with pytest.raises(ParseError, match=f"more than {MAX_CLUSTER_SIZE} patches overlap"):
        PatchManager.from_json(formats.patches_to_json(_stacked(4000)))
    assert evaluated == []


def test_check_capacity_refuses_what_from_json_would_reject():
    """Every ledger that can be saved can be loaded again, also for the cluster limit."""
    full = PatchManager(_stacked(MAX_CLUSTER_SIZE))
    full.check_capacity()
    assert len(PatchManager.from_json(full.to_json())) == MAX_CLUSTER_SIZE
    over = PatchManager(_stacked(MAX_CLUSTER_SIZE + 1))  # the constructor applies no limit
    with pytest.raises(LedgerError, match=f"more than {MAX_CLUSTER_SIZE} patches would overlap at 0x401000"):
        over.check_capacity()
    with pytest.raises(ParseError):
        PatchManager.from_json(over.to_json())


def _unexplained_stacks(clusters: int, depth: int) -> PatchManager:
    """``clusters`` separate stacks of ``depth`` one-byte patches; reading 0xFF matches
    no flag assignment, so reconcile searches every stack in vain."""
    return PatchManager(
        Patch(2 * k, 2 * k, b"\x00", bytes([v + 1])) for k in range(clusters) for v in range(depth)
    )


def test_reconcile_search_budget_spans_clusters(monkeypatch):
    """2,000 unexplained 10-patch stacks used to cost 2,000 full 1,024-candidate
    searches; one budget now bounds the search work of the whole reconcile."""
    manager = _unexplained_stacks(2000, 10)
    patches = list(manager)
    charged: list[int] = []
    real = PatchManager._explains

    def counting(self, members, readable, observed, flags):
        charged.append(len(readable) * len(members))
        return real(self, members, readable, observed, flags)

    monkeypatch.setattr(PatchManager, "_explains", counting)
    result = manager.reconcile(lambda patch: b"\xff")
    budget = manager_module._SEARCH_BUDGET
    first_checks = 2000 * 10 * 10  # whether each cluster is explained already: once per cluster
    assert sum(charged) <= first_checks + budget  # unbounded, it would be 2,000 x 1,024 x 100 more
    assert sum(charged) > first_checks + budget - 10 * 10  # the budget, not the input, ended the search
    assert not result.changed and result.drifted == [patch.patch_id for patch in patches]
    assert all(patch.enabled for patch in patches)


def _undone_enable_all(clusters: int) -> tuple[PatchManager, list[list[Patch]]]:
    """Stacked pairs whose bytes show the state before an undone 'Enable All': only
    flipping both flags of a pair together (the fourth candidate) explains them."""
    pairs = [
        [Patch(2 * k, 2 * k, b"\x00", b"\x90"), Patch(2 * k, 2 * k, b"\x00", b"\x6f")] for k in range(clusters)
    ]
    return PatchManager(patch for pair in pairs for patch in pair), pairs


def test_reconcile_keeps_fallback_flags_once_the_budget_is_spent(monkeypatch):
    manager, pairs = _undone_enable_all(5)
    result = manager.reconcile(lambda patch: b"\x00")
    assert not result.drifted and not any(patch.enabled for patch in manager)  # the full budget suffices
    manager, pairs = _undone_enable_all(5)
    cost = 2 * 2  # readable members x cluster members, per candidate
    monkeypatch.setattr(manager_module, "_SEARCH_BUDGET", 3 * 4 * cost + 2 * cost)
    result = manager.reconcile(lambda patch: b"\x00")
    solved = [patch.patch_id for pair in pairs[:3] for patch in pair]
    assert result.disabled == solved and not result.enabled
    # The fourth pair ran out of budget after two candidates and the fifth was not
    # searched: both keep the flags they had (no partial assignment) and are drifted.
    assert all(patch.enabled for pair in pairs[3:] for patch in pair)
    assert result.drifted == [patch.patch_id for pair in pairs[3:] for patch in pair]


class _Abort(Exception):
    pass


def test_reconcile_checkpoint_aborts_without_changes():
    memory = Memory(bytes(4000))
    singles = PatchManager([Patch(n, n, b"\x00", b"\x01") for n in range(0, 3000)])
    stacked, _ = _undone_enable_all(5)
    template = PatchManager([patch.copy(addr=patch.addr + 3500, file_offset=patch.file_offset + 3500) for patch in stacked])
    template.add_many(patch.copy() for patch in singles)  # 3,010 patches; every flag would flip
    polls: list[int] = []
    expected = template.copy().reconcile(memory.read)
    counted = template.copy()
    assert counted.reconcile(memory.read, checkpoint=lambda: polls.append(1)) == expected
    assert len(expected.disabled) == 3010 and not expected.drifted
    # 3 polls (3,010 patches, one per 1,024) per pass: read, two flip passes, result;
    # plus one per searched cluster.
    assert len(polls) == 4 * 3 + 5
    for stop in range(len(polls)):
        copy = template.copy()
        before = snapshot(copy)
        calls: list[int] = []

        def checkpoint() -> None:
            calls.append(1)
            if len(calls) > stop:
                raise _Abort()

        with pytest.raises(_Abort):
            copy.reconcile(memory.read, checkpoint=checkpoint)
        assert snapshot(copy) == before and all(patch.enabled for patch in copy)


def _drifted_large_stack(depth: int, size: int) -> tuple[PatchManager, bytes]:
    """``depth`` stacked ``size``-byte patches and bytes no flag assignment explains."""
    manager = PatchManager(Patch(0, 0, bytes(size), bytes([v + 1]) * size) for v in range(depth))
    return manager, b"\xee" + bytes([depth]) * (size - 1)


@pytest.mark.parametrize("size", [1, 0x1000, 0x4000])
def test_reconcile_after_an_undo_of_enable_all_on_large_stacked_patches(size):
    """Ten stacked patches, only the bottom one enabled, then 'Enable All' undone: the
    nine flags are reset whatever the patch size (a byte budget once gave up at 4 KiB
    and reported all ten patches as drifted)."""
    manager = PatchManager(Patch(0, 0, bytes(size), bytes([v + 1]) * size) for v in range(10))
    patches = list(manager)
    result = manager.reconcile(lambda patch: b"\x01" * size)
    assert result.disabled == [patch.patch_id for patch in patches[1:]]
    assert not result.enabled and not result.drifted
    assert patches[0].enabled and not any(patch.enabled for patch in patches[1:])


def test_reconcile_search_cost_does_not_grow_with_patch_size(monkeypatch):
    """Ten overlapping 64 KiB patches made the search rebuild 10 x 64 KiB for each of
    its 1,024 candidates (minutes for 1 MiB patches).  The observed bytes are now
    matched against the layers once, so the whole search still runs, byte-free."""
    manager, seen = _drifted_large_stack(10, 0x10000)
    calls: list[int] = []
    rebuilt: list[int] = []
    real_explains = PatchManager._explains
    real_effective = PatchManager._effective

    def counting(self, members, readable, observed, flags):
        calls.append(1)
        return real_explains(self, members, readable, observed, flags)

    def effective(self, patch, members, flags):
        if members:
            rebuilt.append(patch.size)
        return real_effective(self, patch, members, flags)

    monkeypatch.setattr(PatchManager, "_explains", counting)
    monkeypatch.setattr(PatchManager, "_effective", effective)
    result = manager.reconcile(lambda patch: seen)
    assert len(calls) == 1 + 1024  # the cluster check, then every candidate
    assert rebuilt == []  # no layer is rebuilt byte by byte while reconciling
    assert not result.changed and len(result.drifted) == 10
    assert all(patch.enabled for patch in manager)


def test_reconcile_of_the_largest_cluster_is_fast_and_cancellable():
    """64 stacked 1 MiB patches (the cluster and byte limits) with one drifted byte took
    68 s with a 47 s gap between two checkpoint calls."""
    manager, seen = _drifted_large_stack(MAX_CLUSTER_SIZE, 1 << 20)
    polls: list[float] = []
    started = time.perf_counter()
    result = manager.reconcile(lambda patch: seen, checkpoint=lambda: polls.append(time.perf_counter()))
    if os.environ.get("PATCH_LEDGER_PERF"):
        assert time.perf_counter() - started < REGRESSION_BOUND
    assert not result.changed and len(result.drifted) == MAX_CLUSTER_SIZE
    # 64 MiB read and 64 MiB matched: polled by bytes, not only once per 1,024 patches
    assert len(polls) >= 2 * MAX_CLUSTER_SIZE * (1 << 20) // manager_module._CHECKPOINT_BYTES
    top = bytes([MAX_CLUSTER_SIZE]) * (1 << 20)  # the drifted byte restored
    started = time.perf_counter()
    assert manager.reconcile(lambda patch: top) == ReconcileResult()
    if os.environ.get("PATCH_LEDGER_PERF"):
        assert time.perf_counter() - started < REGRESSION_BOUND


def test_reconcile_polls_checkpoint_by_bytes(monkeypatch):
    """Large patches are polled for by the bytes they cost, not only per 1,024 patches."""
    monkeypatch.setattr(manager_module, "_CHECKPOINT_BYTES", 1000)
    manager = PatchManager(Patch(4000 * n, 4000 * n, bytes(2000), b"\x01" * 2000) for n in range(4))
    manager.add_many(Patch(0, 0, bytes(1500), bytes([v + 2]) * 1500) for v in range(2))
    polls: list[int] = []
    memory = Memory(bytes(16000))
    expected = manager.copy().reconcile(memory.read)
    assert manager.copy().reconcile(memory.read, checkpoint=lambda: polls.append(1)) == expected
    assert sorted(expected.disabled) == sorted(manager.patches) and not expected.drifted
    # read: 1 + 11,000 bytes / 1,000; flip passes: 2; the cluster view (3 members over
    # 2,000 bytes); the search: 1; result: 1
    assert len(polls) > 1 + 11 + 2 + 1 + 1
    for stop in range(len(polls)):
        copy = manager.copy()
        before = snapshot(copy)
        calls: list[int] = []

        def checkpoint() -> None:
            calls.append(1)
            if len(calls) > stop:
                raise _Abort()

        with pytest.raises(_Abort):
            copy.reconcile(memory.read, checkpoint=checkpoint)
        assert snapshot(copy) == before


def test_reconcile_search_polls_checkpoint_between_candidates():
    manager = _unexplained_stacks(1, 10)  # 1,024 candidates, none explains
    polls: list[int] = []
    manager.copy().reconcile(lambda patch: b"\xff", checkpoint=lambda: polls.append(1))
    # read pass, one flip pass (nothing flips), the cluster and the result: 4; then one
    # per 64 candidates after the first 64
    assert len(polls) == 4 + 1024 // manager_module._SEARCH_CHECKPOINT - 1
    before = snapshot(manager)
    calls: list[int] = []

    def checkpoint() -> None:
        calls.append(1)
        if len(calls) > 8:  # inside the search
            raise _Abort()

    with pytest.raises(_Abort):
        manager.reconcile(lambda patch: b"\xff", checkpoint=checkpoint)
    assert snapshot(manager) == before


# ------------------------------------------------- reference implementations

_ONES = re.compile(rb"\x01+")


def _canon(patch: Patch) -> tuple[str, int]:
    return ("file", patch.file_offset) if patch.file_offset != UNMAPPED else ("va", patch.addr)


def reference_remove(manager: PatchManager, patch_id: str) -> Patch:
    """PatchManager.remove as it was before removals were batched (whole-ledger scan)."""
    patches = manager._patches
    patch = patches[patch_id]
    if patch.original:
        space, start = _canon(patch)
        end = start + patch.size
        pending = bytearray(b"\x01") * patch.size
        order = list(patches)
        position = order.index(patch_id)
        for other_id in order[:position]:
            other = patches[other_id]
            other_space, other_start = _canon(other)
            low, high = max(start, other_start), min(end, other_start + other.size)
            if other_space == space and low < high:
                pending[low - start : high - start] = bytes(high - low)
        for other_id in order[position + 1 :]:
            other = patches[other_id]
            other_space, other_start = _canon(other)
            low, high = max(start, other_start), min(end, other_start + other.size)
            if other_space != space or low >= high:
                continue
            if other.original:
                updated = bytearray(other.original)
                for match in _ONES.finditer(pending, low - start, high - start):
                    first, last = match.span()
                    updated[first + start - other_start : last + start - other_start] = patch.original[first:last]
                other.original = bytes(updated)
            elif low == other_start and high == other_start + other.size and b"\x00" not in pending[low - start : high - start]:
                other.original = patch.original[low - start : high - start]
            pending[low - start : high - start] = bytes(high - low)
    del patches[patch_id]
    return patch


def reference_effective(patch: Patch, members: list[Patch] | None, flags: dict[str, bool]) -> bytes | None:
    """PatchManager._effective as it was before it worked per segment (every layer
    copied over the whole range)."""
    if not members:
        return patch.patched if flags[patch.patch_id] else (patch.original or None)
    _, start = _canon(patch)
    size = patch.size
    end = start + size
    layers = []
    for member in members:
        _, member_start = _canon(member)
        low, high = max(start, member_start), min(end, member_start + member.size)
        if low < high:
            layers.append((member, member_start, low, high))
    result = bytearray(size)
    base_known = bytearray(size)
    for member, member_start, low, high in reversed(layers):
        if member.original:
            result[low - start : high - start] = member.original[low - member_start : high - member_start]
            base_known[low - start : high - start] = b"\x01" * (high - low)
        else:
            base_known[low - start : high - start] = bytes(high - low)
    covered = bytearray(size)
    for member, member_start, low, high in layers:
        if flags[member.patch_id]:
            result[low - start : high - start] = member.patched[low - member_start : high - member_start]
            covered[low - start : high - start] = b"\x01" * (high - low)
    if any(not known and not cover for known, cover in zip(base_known, covered)):
        return None
    return bytes(result)


def reference_reconcile(manager: PatchManager, read) -> ReconcileResult:
    """PatchManager.reconcile as it was before overlap clusters were matched once
    (every test rebuilt the layers with :func:`reference_effective`)."""
    patches = manager._patches
    observed = {}
    for patch_id, patch in patches.items():
        data = read(patch)
        observed[patch_id] = bytes(data) if data is not None and len(data) == patch.size else None
    clusters = manager._clusters()
    initial = {patch_id: patch.enabled for patch_id, patch in patches.items()}
    flags = dict(initial)
    order = list(patches)

    def explains(members, readable):
        return all(reference_effective(member, members, flags) == observed[member.patch_id] for member in readable)

    for _ in range(2):
        flipped = False
        for patch_id in reversed(order):
            seen = observed[patch_id]
            if seen is None:
                continue
            patch, members = patches[patch_id], clusters.get(patch_id)
            if seen == reference_effective(patch, members, flags):
                continue
            flags[patch_id] = not flags[patch_id]
            if seen == reference_effective(patch, members, flags):
                flipped = True
                continue
            flags[patch_id] = not flags[patch_id]
        if not flipped:
            break
    budget = manager_module._SEARCH_BUDGET
    searched = set()
    for members in clusters.values():
        if id(members) in searched:
            continue
        searched.add(id(members))
        readable = [member for member in members if observed[member.patch_id] is not None]
        if len(readable) > manager_module._SEARCH_LIMIT or explains(members, readable):
            continue
        ids = [member.patch_id for member in readable]
        fallback = {patch_id: flags[patch_id] for patch_id in ids}
        cost = len(readable) * len(members)
        solved = False
        for chosen in itertools.chain.from_iterable(itertools.combinations(ids, n) for n in range(len(ids) + 1)):
            if budget < cost:
                break
            budget -= cost
            for patch_id in ids:
                flags[patch_id] = initial[patch_id] != (patch_id in chosen)
            if explains(members, readable):
                solved = True
                break
        if not solved:
            flags.update(fallback)
    result = ReconcileResult()
    for patch_id in order:
        patch, seen = patches[patch_id], observed[patch_id]
        if seen is None:
            result.unreadable.append(patch_id)
            continue
        if flags[patch_id] != patch.enabled:
            (result.enabled if flags[patch_id] else result.disabled).append(patch_id)
        if seen != reference_effective(patch, clusters.get(patch_id), flags):
            result.drifted.append(patch_id)
    for patch_id in result.enabled + result.disabled:
        patches[patch_id].enabled = flags[patch_id]
    return result


def reference_conflicts(patches) -> list[tuple[Patch, Patch]]:
    """detect_conflicts as it was before the active list became a heap."""
    items = list(patches)
    pairs = set()
    for attribute in ("addr", "file_offset"):
        entries = []
        for index, patch in enumerate(items):
            start = getattr(patch, attribute)
            if start != UNMAPPED:
                entries.append((start, start + patch.size, index))
        entries.sort()
        active = []
        for start, end, index in entries:
            active = [entry for entry in active if entry[0] > start]
            for _, other in active:
                pairs.add((min(other, index), max(other, index)))
            active.append((end, index))
    return [(items[first], items[second]) for first, second in sorted(pairs)]


def random_ledger(rng: random.Random, count: int, span: int = 96) -> PatchManager:
    """Overlapping patches in both layering spaces, some without original bytes."""
    manager = PatchManager()
    for _ in range(count):
        start = rng.randrange(0, span)
        size = rng.randrange(1, 12)
        patched = bytes(rng.getrandbits(8) for _ in range(size))
        original = b"" if rng.random() < 0.2 else bytes(rng.getrandbits(8) for _ in range(size))
        kind = rng.random()
        if kind < 0.15:
            patch = Patch(0x1000 + start, UNMAPPED, original, patched)
        elif kind < 0.3:
            patch = Patch(UNMAPPED, start, original, patched)
        else:
            patch = Patch(0x1000 + start, start, original, patched)
        patch.group = rng.choice(("", "a", "b"))
        patch.enabled = rng.random() < 0.7
        manager.add(patch)
    return manager


def snapshot(manager: PatchManager) -> list[tuple]:
    return [(p.patch_id, p.addr, p.file_offset, p.original, p.patched, p.enabled, p.group) for p in manager]


# -------------------------------------------------------------- equivalence


def test_coverage_index_equals_coverage():
    rng = random.Random(0xC0FE)
    for _ in range(150):
        manager = random_ledger(rng, rng.randrange(0, 25))
        index = CoverageIndex(manager)
        for _ in range(20):
            query = random_ledger(rng, 1)
            (patch,) = query
            assert index.mask(patch) == manager.coverage(patch)
    for _ in range(60):  # grown one patch at a time, as an import does
        manager = PatchManager()
        index = CoverageIndex()
        for patch in random_ledger(rng, rng.randrange(1, 30)):
            probe = next(iter(random_ledger(rng, 1)))
            assert index.mask(probe) == manager.coverage(probe)
            assert index.mask(patch) == manager.coverage(patch)
            manager.add(patch)
            index.add(patch)


def test_effective_equals_the_reference():
    rng = random.Random(0xEFFE)
    for _ in range(300):
        manager = random_ledger(rng, rng.randrange(1, 16), span=rng.choice((8, 24, 64)))
        clusters = manager._clusters()
        for _ in range(4):
            flags = {patch.patch_id: rng.random() < 0.5 for patch in manager}
            for patch in manager:
                members = clusters.get(patch.patch_id)
                assert manager._effective(patch, members, flags) == reference_effective(patch, members, flags)
    lone = Patch(0, 0, b"\x01\x02", b"\x03\x04")
    other = Patch(1, 1, b"\x05", b"\x06")
    apart = Patch(8, 8, b"\x05", b"\x06")
    flags = {lone.patch_id: False, other.patch_id: True, apart.patch_id: True}
    for members in ([other], [apart]):  # bytes of the range that no listed layer covers
        assert PatchManager()._effective(lone, members, flags) is None
        assert reference_effective(lone, members, flags) is None


def test_reconcile_equals_the_reference():
    """Random ledgers read back in random flag states (some bytes drifted, some ranges
    unreadable) reconcile exactly as when every test rebuilt the layers."""
    rng = random.Random(0xA11C)
    searched = 0
    for _ in range(1500):
        manager = random_ledger(rng, rng.randrange(1, 14), span=rng.choice((6, 12, 30)))
        clusters = manager._clusters()
        state = {patch.patch_id: rng.random() < 0.5 for patch in manager}
        observed: dict[str, bytes | None] = {}
        for patch in manager:
            value = reference_effective(patch, clusters.get(patch.patch_id), state)
            roll = rng.random()
            if value is None or roll < 0.08:
                value = None if rng.random() < 0.5 else bytes(rng.getrandbits(8) for _ in range(patch.size))
            elif roll < 0.2:
                drifted = bytearray(value)
                drifted[rng.randrange(len(drifted))] ^= 1 + rng.randrange(255)
                value = bytes(drifted)
            observed[patch.patch_id] = value
        for members in clusters.values():  # also outside of a reconcile
            readable = [member for member in members if observed[member.patch_id] is not None]
            assert manager._explains(members, readable, observed, state) == all(
                reference_effective(member, members, state) == observed[member.patch_id] for member in readable
            )
        reference = manager.copy()
        expected = reference_reconcile(reference, lambda patch: observed[patch.patch_id])
        assert manager.reconcile(lambda patch: observed[patch.patch_id]) == expected
        assert snapshot(manager) == snapshot(reference)
        searched += bool(expected.changed and clusters)
    assert searched > 300


def test_layer_key_matches_find_same():
    rng = random.Random(0x5A3E)
    for _ in range(100):
        manager = random_ledger(rng, rng.randrange(0, 20), span=24)
        keys = {layer_key(patch) for patch in manager}
        queries = [patch.copy(patch_id="q", original=b"") for patch in manager]
        queries += [patch.copy(patch_id="r", addr=UNMAPPED) for patch in manager if patch.file_offset != UNMAPPED]
        queries += list(random_ledger(rng, 10, span=24))
        for query in queries:
            assert (layer_key(query) in keys) == (manager.find_same(query) is not None)


def test_remove_many_equals_sequential_removal():
    rng = random.Random(0x4E3A)
    for _ in range(200):
        manager = random_ledger(rng, rng.randrange(1, 30), span=48)
        reference = manager.copy()
        ids = [patch.patch_id for patch in manager]
        chosen = rng.sample(ids, rng.randrange(1, len(ids) + 1))
        removed = manager._remove_many(chosen)
        for patch_id in chosen:
            reference_remove(reference, patch_id)
        assert [patch.patch_id for patch in removed] == chosen
        assert snapshot(manager) == snapshot(reference)


def test_remove_equals_sequential_removal():
    rng = random.Random(0x4E3B)
    for _ in range(200):
        manager = random_ledger(rng, rng.randrange(1, 25), span=32)
        reference = manager.copy()
        patch_id = rng.choice([patch.patch_id for patch in manager])
        assert manager.remove(patch_id).patch_id == patch_id
        reference_remove(reference, patch_id)
        assert snapshot(manager) == snapshot(reference)


def test_revert_group_equals_sequential_removal():
    rng = random.Random(0x4E3C)
    checked = 0
    for _ in range(300):
        manager = random_ledger(rng, rng.randrange(1, 30), span=48)
        group = rng.choice(("", "a", "b"))
        if not manager.group_members(group):
            continue
        reference = manager.copy()
        try:
            ops = manager.revert_group(group)
        except LedgerError:  # unknown original bytes: nothing may have changed
            with pytest.raises(LedgerError):
                reference._set_flags({p.patch_id: False for p in reference.group_members(group)})
            assert snapshot(manager) == snapshot(reference)
            continue
        members = reference.group_members(group)
        expected = reference._set_flags({patch.patch_id: False for patch in members})
        for patch in members:
            reference_remove(reference, patch.patch_id)
        assert ops == expected
        assert snapshot(manager) == snapshot(reference)
        checked += 1
    assert checked > 50


def test_detect_conflicts_equals_the_reference():
    rng = random.Random(0xC0F1)
    for _ in range(200):
        patches = list(random_ledger(rng, rng.randrange(0, 30), span=40))
        expected = reference_conflicts(patches)
        assert detect_conflicts(patches) == expected
        assert detect_conflicts(patches, limit=None) == expected
        for limit in (0, 1, 3, 10):
            limited = detect_conflicts(patches, limit=limit)
            assert len(limited) == min(limit, len(expected))
            assert set(map(_ids, limited)) <= set(map(_ids, expected))
            assert limited == sorted(limited, key=lambda pair: (patches.index(pair[0]), patches.index(pair[1])))


def _ids(pair: tuple[Patch, Patch]) -> tuple[str, str]:
    return pair[0].patch_id, pair[1].patch_id


# ------------------------------------------------------ algorithmic bounds


def test_revert_group_of_many_patches_is_fast():
    patches = []
    for index in range(20_000):
        start = 3 * (index // 2) + index % 2  # pairs that overlap by one byte
        patches.append(Patch(start, start, b"\x00\x00", b"\x01\x02", group="g"))
    manager = PatchManager()
    manager.add_many(patches)
    began = time.perf_counter()
    ops = manager.revert_group("g")
    if os.environ.get("PATCH_LEDGER_PERF"):
        assert time.perf_counter() - began < REGRESSION_BOUND
    assert len(ops) == 20_000 and len(manager) == 0
    assert ops[1].data == b"\x00\x00"  # the upper layer of a pair restores the base


def test_address_index_answers_like_find_at():
    """The is_valid callbacks use AddressIndex instead of the linear find_at."""
    rng = random.Random(0xADD1)
    for _ in range(200):
        patches = []
        for _ in range(rng.randrange(0, 12)):
            addr = UNMAPPED if rng.random() < 0.2 else rng.randrange(0x1000, 0x1040)
            size = rng.randrange(1, 9)
            patches.append(Patch(addr, rng.randrange(0, 0x40), bytes(size), bytes([1]) * size))
        manager = PatchManager(patches)
        index = AddressIndex(manager)
        assert len(index) == sum(1 for patch in patches if patch.addr != UNMAPPED)
        for addr in range(0xFF8, 0x1050):
            assert index.covers(addr) is bool(manager.find_at(addr)), (patches, addr)


def test_address_index_handles_nested_and_empty_sets():
    assert not AddressIndex().covers(0) and len(AddressIndex()) == 0
    outer = Patch(0x1000, 0, bytes(0x100), b"\x01" * 0x100)
    inner = Patch(0x1010, 0x10, b"\x00", b"\x02")  # a short range inside a long one
    index = AddressIndex([inner, outer])
    assert index.covers(0x1000) and index.covers(0x1050) and index.covers(0x10FF)
    assert not index.covers(0xFFF) and not index.covers(0x1100)
