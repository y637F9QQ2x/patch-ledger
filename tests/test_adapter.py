from __future__ import annotations

import os
import sys

import binaryninja as bn
import pytest

from patch_ledger import bn_adapter as adapter
from patch_ledger.core.errors import ParseError
from patch_ledger.core.formats import DIF, IPS, IPS32, JSON, X64DBG
from patch_ledger.core.manager import PatchManager
from patch_ledger.core.models import UNMAPPED, Patch, Segment, WriteOp

RAW_SIZE = 0x1800


def flip(data: bytes) -> bytes:
    return bytes(byte ^ 0xFF for byte in data)


# ---------------------------------------------------------------- geometry


def test_data_view_and_segments(sample):
    assert adapter.data_view(sample.view) is sample.raw
    assert adapter.data_view(sample.raw) is sample.raw
    assert adapter.segments_of(sample.view) == [
        Segment(0x400000, 0x0, 0x400),
        Segment(0x401000, 0x400, 0x1000),
        Segment(0x402000, 0x1500, 0x100),
        Segment(0x403000, 0x1400, 0x100),
    ]
    assert adapter.segments_of(sample.raw) == [Segment(0, 0, RAW_SIZE)]
    assert adapter.segments_of(bn.FakeBinaryView(b"")) == []


def test_segment_data_length_is_clamped(sample):
    odd = bn.FakeBinaryView(parent=sample.raw, segments=[bn.FakeSegment(0x1000, 0x10, 0x0, 0x40)])
    assert adapter.segments_of(odd) == [Segment(0x1000, 0, 0x10)]


def test_names_and_bases(sample, tmp_path):
    assert adapter.image_base_of(sample.view) == 0x400000
    assert adapter.image_base_of(sample.raw) == 0
    assert adapter.default_module_name(sample.view) == "sample.exe"
    windows = bn.FakeBinaryView(b"\x00", file=bn.FakeFileMetadata("C:\\work\\db.bndb", "C:\\bins\\App.DLL"))
    assert adapter.default_module_name(windows) == "App.DLL"
    nameless = bn.FakeBinaryView(b"\x00", file=bn.FakeFileMetadata(""))
    assert adapter.default_module_name(nameless) == "input"

    class ProjectFile:
        name = "Target.exe"

    staged = bn.FakeBinaryView(b"\x00", file=bn.FakeFileMetadata("C:\\proj\\a1b2c3d4"))
    staged.file.project_file = ProjectFile()
    assert adapter.default_module_name(staged) == "Target.exe"

    class BrokenProjectFile:
        @property
        def name(self):
            raise RuntimeError("closed project")

    staged.file.project_file = BrokenProjectFile()
    assert adapter.default_module_name(staged) == "a1b2c3d4"

    class NoImageBase:
        start = 0x1234

    assert adapter.image_base_of(NoImageBase()) == 0x1234


def test_original_file_path(sample, tmp_path):
    assert adapter.original_file_path(sample.view) == sample.path
    database = tmp_path / "work.bndb"
    database.write_bytes(b"db")
    from_database = bn.FakeBinaryView(b"\x00", file=bn.FakeFileMetadata(str(database), sample.path))
    assert adapter.original_file_path(from_database) == sample.path
    only_database = bn.FakeBinaryView(b"\x00", file=bn.FakeFileMetadata(str(database), str(database)))
    assert adapter.original_file_path(only_database) is None
    missing = bn.FakeBinaryView(b"\x00", file=bn.FakeFileMetadata(str(tmp_path / "gone.exe")))
    assert adapter.original_file_path(missing) is None


# --------------------------------------------------------------------- I/O


def test_read_location(sample):
    view, original = sample.view, sample.original
    assert adapter.read_location(view, 0x401000, UNMAPPED, 4) == original[0x400:0x404]
    assert adapter.read_location(view, UNMAPPED, 0x1700, 4) == original[0x1700:0x1704]
    assert adapter.read_location(view, 0x402100, UNMAPPED, 4) is None  # unmapped gap
    assert adapter.read_location(view, 0x403200, UNMAPPED, 4) == bytes(4)  # zero fill
    assert adapter.read_location(view, UNMAPPED, UNMAPPED, 4) is None
    assert adapter.read_location(view, 0x401000, UNMAPPED, 0) == b""
    patch = Patch(0x401FFF, 0x13FF, b"", b"\x00\x00")
    assert adapter.read_patch(view, patch) == original[0x13FF:0x1400] + original[0x1500:0x1501]


def test_apply_ops_uses_addresses_then_file_offsets(sample):
    ops = [WriteOp(0x401000, 0x400, b"\x90\x90"), WriteOp(UNMAPPED, 0x1700, b"\xcc")]
    assert adapter.apply_ops(sample.view, ops) == 2
    assert sample.raw_bytes(0x400, 2) == b"\x90\x90" and sample.raw_bytes(0x1700, 1) == b"\xcc"
    assert sample.view.writes == [(0x401000, b"\x90\x90")]
    assert (0x1700, b"\xcc") in sample.raw.writes


@pytest.mark.parametrize(
    "op",
    [
        WriteOp(0x403200, UNMAPPED, b"\x01"),  # zero fill cannot be written
        WriteOp(0x4030FF, 0x14FF, b"\x01\x02"),  # runs off the file-backed part
        WriteOp(UNMAPPED, RAW_SIZE, b"\x01"),  # past the end of the file data
    ],
)
def test_apply_ops_detects_short_writes(sample, op):
    with pytest.raises(adapter.AdapterError, match="could be written"):
        adapter.apply_ops(sample.view, [op])


def test_apply_ops_does_not_trip_over_relocations(sample):
    relocated = bn.FakeBinaryView(parent=sample.raw, segments=sample.view.segments, relocations=[0x401000])
    with pytest.raises(bn.RelocationWriteException):
        relocated.write(0x401000, b"\x00")  # what a default write would do
    adapter.apply_ops(relocated, [WriteOp(0x401000, 0x400, b"\x00")])
    assert sample.raw_bytes(0x400, 1) == b"\x00"


def test_undo_group_is_one_undo_step(sample):
    file = sample.view.file
    with adapter.undo_group(sample.view):
        adapter.apply_ops(sample.view, [WriteOp(0x401000, 0x400, b"\x90"), WriteOp(UNMAPPED, 0x1700, b"\x90")])
    assert len(file.undo_stack) == 1 and [event for event, _ in file.events] == ["begin", "commit"]
    assert file.undo()
    assert sample.raw_bytes(0, RAW_SIZE) == sample.original


def test_undo_group_reverts_on_error(sample):
    file = sample.view.file
    with pytest.raises(RuntimeError):
        with adapter.undo_group(sample.view):
            adapter.apply_ops(sample.view, [WriteOp(0x401000, 0x400, b"\x90")])
            raise RuntimeError("boom")
    assert sample.raw_bytes(0, RAW_SIZE) == sample.original
    assert file.undo_stack == [] and file.events[-1][0] == "revert"


def test_undo_group_fallbacks(sample):
    class Legacy:
        """A view without undoable_transaction (older API surface)."""

        def __init__(self, view):
            self._view = view
            self.calls = []

        def begin_undo_actions(self):
            self.calls.append("begin")
            return self._view.begin_undo_actions()

        def commit_undo_actions(self, state):
            self.calls.append("commit")
            self._view.commit_undo_actions(state)

        def revert_undo_actions(self, state):
            self.calls.append("revert")
            self._view.revert_undo_actions(state)

    legacy = Legacy(sample.view)
    with adapter.undo_group(legacy):
        sample.view.write(0x401000, b"\x01")
    with pytest.raises(ValueError):
        with adapter.undo_group(legacy):
            sample.view.write(0x401001, b"\x02")
            raise ValueError("nope")
    assert legacy.calls == ["begin", "commit", "begin", "revert"]
    assert sample.raw_bytes(0x400, 2) == b"\x01" + sample.original[0x401:0x402]
    with adapter.undo_group(object()):
        pass


# ------------------------------------------------------------- persistence


def test_ledger_round_trip(sample):
    assert len(adapter.load_ledger(sample.view)) == 0
    manager = PatchManager([Patch(0x401000, 0x400, b"\x74", b"\xeb", group="g")])
    adapter.save_ledger(sample.view, manager)
    stored = sample.view.metadata_store[adapter.METADATA_KEY]
    assert isinstance(stored, str) and stored.startswith('{"format":"patch-ledger"')
    assert list(adapter.load_ledger(sample.view)) == list(manager)


@pytest.mark.parametrize("stored", ["{not json", '{"version": 7, "patches": []}', 42, ["x"]])
def test_corrupt_ledger_is_quarantined(sample, stored):
    sample.view.store_metadata(adapter.METADATA_KEY, stored)
    assert len(adapter.load_ledger(sample.view)) == 0
    kept = sample.view.metadata_store[adapter.CORRUPT_METADATA_KEY]
    assert kept == (stored if isinstance(stored, str) else repr(stored))
    assert bn.log.find("error", "could not be read")
    assert adapter.peek_ledger(sample.view) is None


def test_quarantine_failure_is_tolerated(sample, monkeypatch):
    sample.view.store_metadata(adapter.METADATA_KEY, "{broken")

    def refuse(*args, **kwargs):
        raise RuntimeError("read-only database")

    monkeypatch.setattr(sample.view, "store_metadata", refuse)
    assert len(adapter.load_ledger(sample.view)) == 0
    assert bn.log.find("error", "a copy could not be kept")


def test_peek_ledger_is_cached_and_read_only(sample, monkeypatch):
    assert adapter.peek_ledger(sample.view) is None
    adapter.save_ledger(sample.view, PatchManager([Patch(1, 1, b"\x00", b"\x01")]))
    first = adapter.peek_ledger(sample.view)
    assert first is adapter.peek_ledger(sample.view) and len(first) == 1
    adapter.save_ledger(sample.view, PatchManager())
    assert len(adapter.peek_ledger(sample.view)) == 0
    assert adapter.CORRUPT_METADATA_KEY not in sample.view.metadata_store
    monkeypatch.setattr(adapter, "_PEEK_CACHE_LIMIT", 1)
    other = bn.FakeBinaryView(b"\x00")
    adapter.save_ledger(other, PatchManager())
    assert adapter.peek_ledger(other) is not None
    assert len(adapter._PEEK_CACHE) == 1


def test_commit_applies_and_saves_in_one_step(sample):
    manager = PatchManager()
    ops = manager.add(Patch(0x401000, 0x400, sample.original[0x400:0x402], b"\x90\x90"))
    assert adapter.commit(sample.view, manager, ops) == 1
    assert sample.raw_bytes(0x400, 2) == b"\x90\x90"
    assert len(adapter.load_ledger(sample.view)) == 1
    assert len(sample.view.file.undo_stack) == 1
    assert adapter.commit(sample.view, manager, []) == 0
    assert len(sample.view.file.undo_stack) == 1


def test_commit_rolls_back_bytes_if_saving_fails(sample, monkeypatch):
    manager = PatchManager()
    ops = manager.add(Patch(0x401000, 0x400, sample.original[0x400:0x401], b"\x90"))

    def refuse(*args, **kwargs):
        raise RuntimeError("disk full")

    monkeypatch.setattr(sample.view, "store_metadata", refuse)
    with pytest.raises(RuntimeError):
        adapter.commit(sample.view, manager, ops)
    assert sample.raw_bytes(0x400, 1) == sample.original[0x400:0x401]


def _rebased(sample, delta: int) -> bn.FakeBinaryView:
    segments = [
        bn.FakeSegment(s.start + delta, s.length, s.data_offset, s.data_length) for s in sample.view.segments
    ]
    view = bn.FakeBinaryView(parent=sample.raw, segments=segments, view_type="PE")
    view.metadata_store.update(sample.view.metadata_store)
    return view


def test_load_synced_remaps_and_reconciles(sample):
    manager = PatchManager()
    patch = Patch(0x401010, 0x410, sample.original[0x410:0x411], b"\x90")
    adapter.commit(sample.view, manager, manager.add(patch))
    unchanged = sample.view.metadata_store[adapter.METADATA_KEY]
    loaded, result = adapter.load_synced(sample.view)
    assert not result.changed and sample.view.metadata_store[adapter.METADATA_KEY] == unchanged
    rebased = _rebased(sample, 0x10000000)
    loaded, result = adapter.load_synced(rebased)
    (moved,) = loaded
    assert moved.addr == 0x10401010 and moved.enabled and not result.drifted
    assert adapter.load_ledger(rebased).patches[patch.patch_id].addr == 0x10401010
    assert adapter.load_ledger(sample.view).patches[patch.patch_id].addr == 0x401010


def test_load_synced_keeps_addresses_without_segments(sample):
    manager = PatchManager()
    patch = Patch(0x401010, 0x410, sample.original[0x410:0x411], b"\x90")
    adapter.commit(sample.view, manager, manager.add(patch))
    empty = bn.FakeBinaryView(parent=sample.raw, segments=[], view_type="PE")
    empty.metadata_store.update(sample.view.metadata_store)
    loaded, result = adapter.load_synced(empty)
    assert loaded.patches[patch.patch_id].addr == 0x401010 and result.unreadable == [patch.patch_id]
    assert adapter.peek_ledger(empty).patches[patch.patch_id].addr == 0x401010


def test_reconcile_after_an_undo(sample):
    manager = PatchManager()
    patch = Patch(0x401000, 0x400, sample.original[0x400:0x402], b"\x90\x90")
    adapter.commit(sample.view, manager, manager.add(patch))
    sample.view.undo()
    result = adapter.reconcile(sample.view, manager)
    assert result.disabled == [patch.patch_id] and not patch.enabled
    sample.view.redo()
    assert adapter.reconcile(sample.view, manager).enabled == [patch.patch_id]


# -------------------------------------------------------------------- scan


def test_scan_finds_untracked_changes(sample):
    original = sample.original
    sample.raw.write(0x10, flip(original[0x10:0x11]))  # headers
    sample.view.write(0x401010, flip(original[0x410:0x412]))  # .text
    sample.view.write(0x403010, flip(original[0x1410:0x1411]))  # .data
    sample.view.write(0x402004, flip(original[0x1504:0x1505]))  # .rdata
    sample.raw.write(0x1700, flip(original[0x1700:0x1703]))  # overlay
    found = adapter.scan_view(sample.view, PatchManager(), sample.path)
    assert [(p.addr, p.file_offset, p.size) for p in found] == [  # file-offset order
        (0x400010, 0x10, 1),
        (0x401010, 0x410, 2),
        (0x403010, 0x1410, 1),
        (0x402004, 0x1504, 1),
        (UNMAPPED, 0x1700, 3),
    ]
    for patch in found:
        assert patch.original == original[patch.file_offset : patch.file_end]
        assert patch.patched == flip(patch.original)


def test_scan_ignores_bytes_explained_by_the_ledger(sample):
    manager = PatchManager()
    tracked = Patch(0x401010, 0x410, sample.original[0x410:0x414], b"\x90" * 4)
    adapter.commit(sample.view, manager, manager.add(tracked))
    assert adapter.scan_view(sample.view, manager, sample.path) == []
    adapter.commit(sample.view, manager, manager.toggle(tracked.patch_id))
    assert adapter.scan_view(sample.view, manager, sample.path) == []
    adapter.commit(sample.view, manager, manager.toggle(tracked.patch_id))
    sample.view.write(0x401011, b"\xcc")  # edit inside the tracked patch
    (layered,) = adapter.scan_view(sample.view, manager, sample.path)
    assert (layered.addr, layered.original, layered.patched) == (0x401011, b"\x90", b"\xcc")


def test_scan_joins_chunks_and_splits_at_mappings(sample):
    original = sample.original
    sample.raw.write(0xFFE, flip(original[0xFFE:0x1002]))  # crosses a chunk boundary
    sample.raw.write(0x3FE, flip(original[0x3FE:0x402]))  # crosses headers -> .text
    found = adapter.scan_view(sample.view, PatchManager(), sample.path, chunk_size=0x100)
    assert [(p.addr, p.file_offset, p.size) for p in found] == [
        (0x4003FE, 0x3FE, 2),
        (0x401000, 0x400, 2),
        (0x401BFE, 0xFFE, 4),
    ]


def test_scan_progress_and_cancellation(sample):
    calls = []
    adapter.scan_view(sample.view, PatchManager(), sample.path, progress=lambda d, t: calls.append((d, t)), chunk_size=0x800)
    assert calls == [(0x800, RAW_SIZE), (0x1000, RAW_SIZE), (0x1800, RAW_SIZE)]
    with pytest.raises(adapter.ScanCancelled):
        adapter.scan_view(sample.view, PatchManager(), sample.path, is_cancelled=lambda: True)


def test_scan_rejections(sample, tmp_path):
    short = tmp_path / "short.exe"
    short.write_bytes(sample.original[:-1])
    with pytest.raises(adapter.AdapterError, match="choose the unmodified original"):
        adapter.scan_view(sample.view, PatchManager(), str(short))
    nested = bn.FakeBinaryView(parent=sample.view, segments=[bn.FakeSegment(0, 0x10, 0x400000, 0x10)])
    with pytest.raises(adapter.AdapterError, match="not backed directly by a file"):
        adapter.scan_view(nested, PatchManager(), sample.path)
    with pytest.raises(ValueError):
        adapter.scan_view(sample.view, PatchManager(), sample.path, chunk_size=0)
    with pytest.raises(OSError):
        adapter.scan_view(sample.view, PatchManager(), str(tmp_path / "missing.exe"))


def test_scan_detects_a_file_that_shrinks_while_read(sample, monkeypatch):
    real_open = open

    class Shrinking:
        def __init__(self, path, mode):
            self._handle = real_open(path, mode)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self._handle.close()

        def read(self, size):
            return self._handle.read(size)[:-1]

    monkeypatch.setattr("builtins.open", Shrinking)
    with pytest.raises(adapter.AdapterError, match="changed"):
        adapter.scan_view(sample.view, PatchManager(), sample.path)


def test_scan_detects_unreadable_view_data(sample, monkeypatch):
    monkeypatch.setattr(sample.raw, "read", lambda offset, length: b"")
    with pytest.raises(adapter.AdapterError, match="could not read"):
        adapter.scan_view(sample.view, PatchManager(), sample.path)


# ------------------------------------------------------------------ import


def test_import_file_offset_patches(sample):
    patches = IPS.loads(IPS.dumps([Patch(UNMAPPED, 0x410, b"", b"\x90\x90"), Patch(UNMAPPED, 0x1700, b"", b"\xcc")]))
    manager = PatchManager()
    summary = adapter.import_patches(sample.view, manager, patches)
    assert (len(summary.added), summary.written, summary.already_applied, summary.duplicates) == (2, 2, 0, 0)
    text, overlay = summary.added
    assert (text.addr, text.file_offset, text.original) == (0x401010, 0x410, sample.original[0x410:0x412])
    assert (overlay.addr, overlay.file_offset) == (UNMAPPED, 0x1700)
    assert sample.raw_bytes(0x410, 2) == b"\x90\x90" and sample.raw_bytes(0x1700, 1) == b"\xcc"
    assert len(adapter.load_ledger(sample.view)) == 2
    assert len(sample.view.file.undo_stack) == 1
    again = adapter.import_patches(sample.view, manager, patches)
    assert again.duplicates == 2 and not again.added and len(manager) == 2


def test_import_verifies_recorded_originals(sample):
    recorded = flip(sample.original[0x410:0x411])  # differs from the view's byte
    patched = bytes([recorded[0] ^ 0x01])  # differs from both
    wrong = Patch(UNMAPPED, 0x410, recorded, patched)
    manager = PatchManager()
    summary = adapter.import_patches(sample.view, manager, DIF.loads(DIF.dumps([wrong])))
    assert summary.mismatched and not summary.added and len(manager) == 0
    summary = adapter.import_patches(sample.view, manager, DIF.loads(DIF.dumps([wrong])), verify_original=False)
    assert len(summary.added) == 1 and summary.added[0].original == recorded
    assert sample.raw_bytes(0x410, 1) == patched
    right = Patch(UNMAPPED, 0x411, sample.original[0x411:0x412], flip(sample.original[0x411:0x412]))
    assert len(adapter.import_patches(sample.view, manager, [right]).added) == 1


def test_import_accepts_layers_recorded_on_top_of_disabled_patches(sample):
    original = sample.original
    manager = PatchManager()
    lower = Patch(0x401010, 0x410, original[0x410:0x414], flip(original[0x410:0x414]))
    adapter.commit(sample.view, manager, manager.add(lower))
    upper = Patch(0x401012, 0x412, sample.raw_bytes(0x412, 4), b"\xcc" * 4)  # records lower's bytes
    adapter.commit(sample.view, manager, manager.add(upper))
    adapter.commit(sample.view, manager, manager.toggle(lower.patch_id))
    expected = sample.raw_bytes(0, RAW_SIZE)
    exported = JSON.loads(JSON.dumps(list(manager)))
    adapter.commit(sample.view, manager, manager.revert_all())
    assert sample.raw_bytes(0, RAW_SIZE) == original
    summary = adapter.import_patches(sample.view, manager, exported)
    assert len(summary.added) == 2 and not summary.mismatched
    assert sample.raw_bytes(0, RAW_SIZE) == expected
    assert [patch.enabled for patch in manager] == [False, True]


def test_import_checks_only_bytes_the_ledger_does_not_explain(sample):
    original = sample.original
    manager = PatchManager()
    tracked = Patch(0x401010, 0x410, original[0x410:0x412], b"\x11\x11")
    adapter.commit(sample.view, manager, manager.add(tracked))
    stale = Patch(UNMAPPED, 0x410, b"\x99\x99" + original[0x412:0x414], b"\x22" * 4)
    assert len(adapter.import_patches(sample.view, manager, [stale]).added) == 1
    foreign = Patch(UNMAPPED, 0x420, b"\x99" + flip(original[0x421:0x422]), b"\x33\x33")
    assert adapter.import_patches(sample.view, manager, [foreign]).mismatched


def test_import_disabled_and_already_applied(sample):
    manager = PatchManager()
    patch = Patch(0x401020, UNMAPPED, b"", b"\x90\x90")
    summary = adapter.import_patches(sample.view, manager, [patch], apply=False)
    assert summary.written == 0 and not summary.added[0].enabled
    assert sample.raw_bytes(0x420, 2) == sample.original[0x420:0x422]
    assert summary.added[0].file_offset == 0x420
    sample.view.write(0x401030, b"\xcc")
    summary = adapter.import_patches(sample.view, manager, [Patch(0x401030, UNMAPPED, b"", b"\xcc")])
    assert summary.already_applied == 1 and summary.written == 0 and summary.added[0].enabled


def test_import_unreadable_and_id_collisions(sample):
    manager = PatchManager()
    existing = Patch(0x401000, 0x400, sample.original[0x400:0x401], b"\x01", patch_id="taken")
    manager.add(existing)
    incoming = [
        Patch(0x402100, UNMAPPED, b"", b"\x90"),  # gap after .rdata
        Patch(0x401002, UNMAPPED, b"", b"\x02", patch_id="taken"),
    ]
    summary = adapter.import_patches(sample.view, manager, incoming)
    assert [p.addr for p in summary.unreadable] == [0x402100]
    (added,) = summary.added
    assert added.patch_id != "taken" and len(manager) == 2


def test_import_rolls_back_when_a_write_fails(sample):
    manager = PatchManager()
    incoming = [Patch(0x401000, UNMAPPED, b"", b"\x01"), Patch(0x403200, UNMAPPED, b"", b"\x02")]
    with pytest.raises(adapter.AdapterError):
        adapter.import_patches(sample.view, manager, incoming)
    assert sample.raw_bytes(0, RAW_SIZE) == sample.original
    assert adapter.METADATA_KEY not in sample.view.metadata_store


def test_import_x64dbg_patches(sample):
    text = ">sample.exe\n0000000000001010:%02X->90\n" % sample.original[0x410]
    patches = X64DBG.loads(text, image_base=adapter.image_base_of(sample.view))
    summary = adapter.import_patches(sample.view, PatchManager(), patches)
    (added,) = summary.added
    assert (added.addr, added.file_offset, added.original) == (0x401010, 0x410, sample.original[0x410:0x411])


# ------------------------------------------------------------------ export


def _export_ledger(sample) -> PatchManager:
    original = sample.original
    manager = PatchManager()
    manager.add_many(
        [
            Patch(0x401010, 0x410, original[0x410:0x412], flip(original[0x410:0x412]), group="g"),
            Patch(0x401020, 0x420, original[0x420:0x421], flip(original[0x420:0x421]), enabled=False),
            Patch(0x403200, UNMAPPED, b"\x00", b"\x01"),  # zero fill: no file offset
            Patch(UNMAPPED, 0x1700, original[0x1700:0x1701], flip(original[0x1700:0x1701])),  # overlay
        ]
    )
    return manager


def test_export_ips(sample, tmp_path):
    manager = _export_ledger(sample)
    path = str(tmp_path / "out.ips")
    summary = adapter.export_patches(sample.view, manager, IPS, path)
    assert (summary.exported, summary.skipped, summary.path) == (2, 1, path)
    with open(path, "rb") as handle:
        decoded = IPS.read(handle)
    assert [(p.file_offset, p.size) for p in decoded] == [(0x410, 2), (0x1700, 1)]
    everything = adapter.export_patches(sample.view, manager, IPS32, path, enabled_only=False)
    assert (everything.exported, everything.skipped) == (3, 1)


def test_export_dif_and_x64dbg(sample, tmp_path):
    manager = _export_ledger(sample)
    dif_path = str(tmp_path / "out.dif")
    assert adapter.export_patches(sample.view, manager, DIF, dif_path).exported == 2
    with open(dif_path, encoding="utf-8") as handle:
        assert handle.read().splitlines()[2] == "sample.exe"
    x64_path = str(tmp_path / "out.1337")
    summary = adapter.export_patches(sample.view, manager, X64DBG, x64_path)
    assert (summary.exported, summary.skipped) == (2, 1)  # the overlay patch has no address
    with open(x64_path, encoding="utf-8") as handle:
        lines = handle.read().splitlines()
    assert lines[0] == ">sample.exe"
    assert lines[1].startswith("0000000000001010:") and lines[-1].startswith("0000000000003200:00->01")


def test_export_json_contains_everything(sample, tmp_path):
    manager = _export_ledger(sample)
    path = str(tmp_path / "out.json")
    summary = adapter.export_patches(sample.view, manager, JSON, path)
    assert (summary.exported, summary.skipped) == (4, 0)
    with open(path, "rb") as handle:
        assert JSON.read(handle) == list(manager)


def test_export_options(sample):
    options = adapter.export_options(sample.view, IPS, rle=False)
    assert options["rle"] is False
    assert options["read_byte"](0x10) == sample.original[0x10]
    assert options["read_byte"](-1) is None and options["read_byte"](RAW_SIZE) is None
    assert adapter.export_options(sample.view, DIF) == {"filename": "sample.exe"}
    assert adapter.export_options(sample.view, X64DBG) == {"module": "sample.exe", "image_base": 0x400000, "width": 16}
    sample.view.address_size = 4
    assert adapter.export_options(sample.view, X64DBG)["width"] == 8
    sample.view.address_size = None
    assert adapter.export_options(sample.view, X64DBG)["width"] == 16
    assert adapter.export_options(sample.view, JSON) == {}


def test_read_patch_file(tmp_path, monkeypatch):
    path = tmp_path / "p.ips"
    path.write_bytes(b"PATCHEOF")
    assert adapter.read_patch_file(str(path)) == b"PATCHEOF"
    monkeypatch.setattr(adapter, "MAX_INPUT_SIZE", 4)
    with pytest.raises(ParseError, match="larger"):
        adapter.read_patch_file(str(path))


# ----------------------------------------------------------------- logging


def test_logger_is_per_session_and_cached(sample, monkeypatch):
    monkeypatch.setattr(adapter, "_LOGGERS", {})
    logger = adapter.get_logger(sample.view)
    assert bn.log.Logger.created == [(sample.view.file.session_id, "Patch Ledger")]
    assert adapter.get_logger(sample.raw) is logger
    logger.log_info("hello")
    assert ("info", "Patch Ledger", "hello") in bn.log.messages
    adapter.get_logger(None)
    assert bn.log.Logger.created[-1] == (0, "Patch Ledger")

    class Broken:
        @property
        def file(self):
            raise RuntimeError("closed")

    assert adapter.get_logger(Broken()) is adapter.get_logger(None)


def test_logger_falls_back_to_module_functions(sample, monkeypatch):
    monkeypatch.setattr(adapter, "_LOGGERS", {})
    monkeypatch.setitem(sys.modules, "binaryninja.log", None)
    logger = adapter.get_logger(sample.view)
    assert isinstance(logger, adapter._ModuleLogger)
    logger.log_info("a")
    logger.log_warn("b")
    logger.log_error("c")
    assert [m[0] for m in bn.log.messages[-3:]] == ["info", "warn", "error"]
    assert bn.log.messages[-1][2] == "[Patch Ledger] c"
    adapter._ModuleLogger(object()).log_info("ignored when the API lacks log functions")


def test_session_lock(sample):
    lock = adapter.session_lock(sample.view)
    assert lock is adapter.session_lock(sample.raw)
    assert lock is not adapter.session_lock(bn.FakeBinaryView(b"\x00"))
    assert lock.acquire(blocking=False)
    lock.release()


def test_scan_reads_real_file_paths(sample):
    assert os.path.isfile(sample.path)
