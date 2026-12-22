from __future__ import annotations

import collections
import os
import sys
import time

import binaryninja as bn
import pytest

from patch_ledger import bn_adapter as adapter
from patch_ledger.core import formats
from patch_ledger.core import manager as manager_module
from patch_ledger.core.errors import LedgerError, ParseError
from patch_ledger.core.formats import DIF, IPS, IPS32, JSON, X64DBG
from patch_ledger.core.manager import MAX_CLUSTER_SIZE, PatchManager
from patch_ledger.core.models import UNMAPPED, Patch, Segment, WriteOp

RAW_SIZE = 0x1800
REGRESSION_BOUND = 30.0
"""CPU seconds (``time.process_time``, so a loaded machine running tests in parallel
cannot make it flake); only catches algorithmic regressions (the imports take a few
seconds)."""


@pytest.fixture
def small_caps(monkeypatch):
    """Ledger capacity of 3 patches and 8 patched bytes, for saving and loading alike."""
    for module in (formats, manager_module):
        monkeypatch.setattr(module, "MAX_PATCHES", 3)
        monkeypatch.setattr(module, "MAX_TOTAL_BYTES", 8)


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


def test_original_file_path_never_touches_network_paths(sample, monkeypatch):
    checked = []
    real_isfile = os.path.isfile

    def isfile(path):
        assert not str(path).startswith(("\\\\", "//")), path
        checked.append(path)
        return real_isfile(path)

    monkeypatch.setattr(adapter.os.path, "isfile", isfile)
    for unc in ("\\\\host\\share\\x.exe", "//host/share/x.exe"):
        remote = bn.FakeBinaryView(b"\x00", file=bn.FakeFileMetadata(unc, unc))
        assert adapter.original_file_path(remote) is None
    assert checked == []
    mixed = bn.FakeBinaryView(b"\x00", file=bn.FakeFileMetadata(sample.path, "\\\\host\\share\\x.exe"))
    assert adapter.original_file_path(mixed) == sample.path and checked == [sample.path]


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


@pytest.mark.parametrize("stored", ["{not json", '{"version": 0, "patches": []}', 42, ["x"]])
def test_corrupt_ledger_is_quarantined(sample, stored):
    sample.view.store_metadata(adapter.METADATA_KEY, stored)
    assert len(adapter.load_ledger(sample.view)) == 0
    kept = sample.view.metadata_store[adapter.CORRUPT_METADATA_KEY]
    assert kept == (stored if isinstance(stored, str) else repr(stored))
    assert bn.log.find("error", "could not be read")
    assert adapter.peek_ledger(sample.view) is None


@pytest.mark.parametrize("version", [2, 7])
def test_a_newer_ledger_is_neither_quarantined_nor_overwritten(sample, version):
    stored = '{"format":"patch-ledger","version":%d,"patches":[]}' % version
    sample.view.store_metadata(adapter.METADATA_KEY, stored)
    with pytest.raises(LedgerError, match="written by a newer Patch Ledger"):
        adapter.load_ledger(sample.view)
    with pytest.raises(LedgerError):
        adapter.load_synced(sample.view)
    assert adapter.peek_ledger(sample.view) is None
    assert sample.view.metadata_store == {adapter.METADATA_KEY: stored}


@pytest.mark.parametrize("error", [RecursionError("maximum recursion depth exceeded"), TypeError("unknown kind")])
def test_unreadable_metadata_is_tolerated(sample, monkeypatch, error):
    def broken(key):
        raise error

    monkeypatch.setattr(sample.view, "query_metadata", broken)
    assert len(adapter.load_ledger(sample.view)) == 0
    assert bn.log.find("error", f"the stored ledger could not be read ({type(error).__name__}")
    assert adapter.peek_ledger(sample.view) is None
    assert adapter.CORRUPT_METADATA_KEY not in sample.view.metadata_store


def test_a_stored_ledger_larger_than_the_file_limit_loads(sample, monkeypatch):
    """The text size limit for patch files does not apply to the stored ledger."""
    monkeypatch.setattr(formats, "MAX_INPUT_SIZE", 256)
    big = Patch(UNMAPPED, 0x100, bytes(range(200)) * 3, bytes(range(1, 201)) * 3, note="n" * 100)
    manager = PatchManager([big, Patch(0x401000, 0x400, b"\x00", b"\x01")])
    adapter.save_ledger(sample.view, manager)
    assert len(sample.view.metadata_store[adapter.METADATA_KEY]) > 2 * 256
    assert list(adapter.load_ledger(sample.view)) == list(manager)
    loaded, _ = adapter.load_synced(sample.view)
    assert [patch.patch_id for patch in loaded] == [patch.patch_id for patch in manager]
    assert len(adapter.peek_ledger(sample.view)) == 2
    assert adapter.CORRUPT_METADATA_KEY not in sample.view.metadata_store


def test_save_refuses_a_ledger_over_capacity(sample, small_caps):
    manager = PatchManager([Patch(n, n, b"\x00", b"\x01") for n in range(3)])
    adapter.save_ledger(sample.view, manager)
    stored = sample.view.metadata_store[adapter.METADATA_KEY]
    assert len(adapter.load_ledger(sample.view)) == 3  # at the limit: still loadable
    manager.add(Patch(10, 10, b"\x00", b"\x01"))
    with pytest.raises(LedgerError, match="at most 3 patches"):
        adapter.save_ledger(sample.view, manager)
    assert sample.view.metadata_store[adapter.METADATA_KEY] == stored
    heavy = PatchManager([Patch(0, 0, bytes(9), b"\x01" * 9)])
    with pytest.raises(LedgerError, match="at most 8 patched bytes"):
        adapter.save_ledger(sample.view, heavy)
    assert sample.view.metadata_store[adapter.METADATA_KEY] == stored


def test_import_over_capacity_is_reverted(sample, small_caps):
    manager = PatchManager()
    adapter.commit(sample.view, manager, manager.add(Patch(0x401000, 0x400, sample.original[0x400:0x401], b"\x90")))
    stored = sample.view.metadata_store[adapter.METADATA_KEY]
    expected = sample.raw_bytes(0, RAW_SIZE)
    incoming = [Patch(UNMAPPED, 0x410 + 2 * n, b"", b"\xcc") for n in range(3)]
    with pytest.raises(LedgerError, match="at most 3 patches"):
        adapter.import_patches(sample.view, manager, incoming)
    assert sample.raw_bytes(0, RAW_SIZE) == expected
    assert sample.view.metadata_store[adapter.METADATA_KEY] == stored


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


def test_peek_cache_keeps_the_most_recently_used_ledgers(monkeypatch):
    monkeypatch.setattr(adapter, "_PEEK_CACHE", collections.OrderedDict())
    limit = adapter._PEEK_CACHE_LIMIT
    assert limit == 8
    views = [bn.FakeBinaryView(b"\x00" * 4) for _ in range(limit + 1)]  # one session each
    for view in views:
        adapter.save_ledger(view, PatchManager([Patch(0, 0, b"\x00", b"\x01")]))
    first = [adapter.peek_ledger(view) for view in views[:limit]]
    assert len(adapter._PEEK_CACHE) == limit
    assert adapter.peek_ledger(views[0]) is first[0]  # a hit, which makes views[0] the newest
    assert adapter.peek_ledger(views[limit]) is not None  # evicts views[1], now the oldest
    keys = set(adapter._PEEK_CACHE)
    assert len(keys) == limit
    assert (views[1].file.session_id, "Raw") not in keys
    assert {(view.file.session_id, "Raw") for view in views if view is not views[1]} == keys
    assert adapter.peek_ledger(views[2]) is first[2]  # unchanged text: the same cached object
    assert adapter.peek_ledger(views[1]) is not first[1]  # evicted, so parsed again


def _count_queries(view, monkeypatch) -> list[str]:
    queried: list[str] = []
    real = view.query_metadata

    def query(key):
        queried.append(key)
        return real(key)

    monkeypatch.setattr(view, "query_metadata", query)
    return queried


def _count_parses(monkeypatch) -> list[int]:
    parses: list[int] = []
    real_from_json = PatchManager.from_json.__func__

    def counting(cls, text):
        parses.append(len(text))
        return real_from_json(cls, text)

    monkeypatch.setattr(PatchManager, "from_json", classmethod(counting))
    return parses


def test_validity_checks_after_a_save_neither_fetch_nor_parse_the_ledger(sample, monkeypatch):
    """BN evaluates is_valid on the UI thread for every menu; fetching the ledger text
    (hundreds of MB at the byte cap) or parsing it there stalls the UI."""
    monkeypatch.setattr(adapter, "_PEEK_CACHE", collections.OrderedDict())
    manager = PatchManager([Patch(0x401010, 0x410, b"\x00\x00", b"\x90\x90", group="g"), Patch(UNMAPPED, 0x1700, b"\x00", b"\x01")])
    adapter.save_ledger(sample.view, manager)
    revision = sample.view.metadata_store[adapter.REVISION_METADATA_KEY]
    assert isinstance(revision, str) and len(revision) == 32
    queried = _count_queries(sample.view, monkeypatch)
    parses = _count_parses(monkeypatch)
    monkeypatch.setattr(PatchManager, "find_at", lambda self, addr: pytest.fail("linear find_at in is_valid"))
    for _ in range(3):
        summary = adapter.peek_summary(sample.view)
        assert summary.count == 2 and summary.has_groups
        assert summary.covers(0x401010) and summary.covers(0x401011) and not summary.covers(0x401012)
        assert len(adapter.peek_ledger(sample.view)) == 2
    assert parses == [] and adapter.METADATA_KEY not in queried
    assert set(queried) == {adapter.REVISION_METADATA_KEY}
    manager.set_group(next(iter(manager)).patch_id, "")
    adapter.save_ledger(sample.view, manager)  # a new revision: the cache is refilled by the save
    assert sample.view.metadata_store[adapter.REVISION_METADATA_KEY] != revision
    assert adapter.peek_summary(sample.view).has_groups is False
    assert parses == [] and adapter.METADATA_KEY not in queried


def test_the_peek_cache_filled_by_a_save_is_not_shared_with_the_saved_manager(sample, monkeypatch):
    monkeypatch.setattr(adapter, "_PEEK_CACHE", collections.OrderedDict())
    manager = PatchManager([Patch(0x401010, 0x410, b"\x00", b"\x90")])
    adapter.save_ledger(sample.view, manager)
    manager.add(Patch(0x401020, 0x420, b"\x00", b"\x90"))  # changed after the save, not saved
    assert adapter.peek_summary(sample.view).count == 1
    assert len(adapter.peek_ledger(sample.view)) == 1


def test_a_rebased_view_with_the_same_revision_is_remapped(sample, monkeypatch):
    monkeypatch.setattr(adapter, "_PEEK_CACHE", collections.OrderedDict())
    adapter.save_ledger(sample.view, PatchManager([Patch(0x401010, 0x410, b"\x00", b"\x90")]))
    rebased = _rebased(sample, 0x10000000)  # the same session, view type and revision
    assert rebased.metadata_store[adapter.REVISION_METADATA_KEY] == sample.view.metadata_store[adapter.REVISION_METADATA_KEY]
    assert adapter.peek_summary(rebased).covers(0x10401010)
    assert not adapter.peek_summary(rebased).covers(0x401010)
    assert adapter.peek_summary(sample.view).covers(0x401010)


def test_a_ledger_without_a_revision_is_compared_by_its_text(sample, monkeypatch):
    """Ledgers stored by earlier releases (or written directly) have no revision."""
    monkeypatch.setattr(adapter, "_PEEK_CACHE", collections.OrderedDict())
    sample.view.store_metadata(adapter.METADATA_KEY, PatchManager([Patch(0x401010, 0x410, b"\x00", b"\x90")]).to_json())
    parses = _count_parses(monkeypatch)
    assert adapter.peek_summary(sample.view).count == 1
    assert adapter.peek_summary(sample.view).count == 1 and len(parses) == 1  # cached by text
    sample.view.store_metadata(adapter.METADATA_KEY, PatchManager().to_json())
    assert adapter.peek_summary(sample.view).count == 0 and len(parses) == 2
    for junk in (42, ""):  # an unusable revision is ignored
        sample.view.store_metadata(adapter.REVISION_METADATA_KEY, junk)
        assert adapter.peek_summary(sample.view).count == 0 and len(parses) == 2


def test_a_failed_revision_store_does_not_leave_a_stale_check(sample, monkeypatch):
    monkeypatch.setattr(adapter, "_PEEK_CACHE", collections.OrderedDict())
    adapter.save_ledger(sample.view, PatchManager([Patch(0x401010, 0x410, b"\x00", b"\x90")]))
    assert adapter.peek_summary(sample.view).count == 1
    real_store = sample.view.store_metadata

    def store(key, value, *args, **kwargs):
        if key == adapter.REVISION_METADATA_KEY:
            raise RuntimeError("read-only database")
        return real_store(key, value, *args, **kwargs)

    monkeypatch.setattr(sample.view, "store_metadata", store)
    with pytest.raises(RuntimeError):
        adapter.save_ledger(sample.view, PatchManager())
    # The ledger was replaced but the revision was not: the cache entry was dropped
    # first, so the check parses the stored ledger again instead of trusting the token.
    assert adapter.peek_summary(sample.view).count == 0


def test_validity_summary_of_an_unreadable_ledger_is_none(sample, monkeypatch):
    monkeypatch.setattr(adapter, "_PEEK_CACHE", collections.OrderedDict())
    assert adapter.peek_summary(sample.view) is None
    sample.view.store_metadata(adapter.METADATA_KEY, "{broken")
    sample.view.store_metadata(adapter.REVISION_METADATA_KEY, "r1")
    parses = _count_parses(monkeypatch)
    assert adapter.peek_summary(sample.view) is None and adapter.peek_ledger(sample.view) is None
    assert parses == [len("{broken")]  # the rejection is cached under the revision


# ------------------------------------------------------- hostile stored ledgers


def _stack_text(count: int) -> str:
    """A stored ledger with ``count`` patches on the byte at 0x401010 (no command
    makes more than MAX_CLUSTER_SIZE of them; a crafted database can)."""
    return formats.patches_to_json([Patch(0x401010, 0x410, b"\x00", bytes([n % 255 + 1])) for n in range(count)])


def _read_errors(contains: str) -> list[str]:
    return bn.log.find("error", contains)


def test_a_stored_ledger_with_too_many_overlapping_patches_is_quarantined(sample, monkeypatch):
    monkeypatch.setattr(adapter, "_PEEK_CACHE", collections.OrderedDict())
    stored = _stack_text(MAX_CLUSTER_SIZE + 1)
    sample.view.store_metadata(adapter.METADATA_KEY, stored)
    assert len(adapter.load_ledger(sample.view)) == 0
    assert sample.view.metadata_store[adapter.CORRUPT_METADATA_KEY] == stored
    (line,) = _read_errors("could not be read")
    assert f"more than {MAX_CLUSTER_SIZE} patches overlap at 0x401010" in line
    reconciled = []
    real_reconcile = PatchManager.reconcile

    def spy(self, read, **kwargs):
        reconciled.append(len(self))
        return real_reconcile(self, read, **kwargs)

    monkeypatch.setattr(PatchManager, "reconcile", spy)
    manager, result = adapter.load_synced(sample.view)
    assert len(manager) == 0 and reconciled == [0] and not result.changed  # nothing to reconcile
    assert sample.view.metadata_store[adapter.METADATA_KEY] == stored  # replaced only by the next save
    parses = []
    real_from_json = PatchManager.from_json.__func__

    def counting(cls, text):
        parses.append(len(text))
        return real_from_json(cls, text)

    monkeypatch.setattr(PatchManager, "from_json", classmethod(counting))
    assert adapter.peek_ledger(sample.view) is None
    assert adapter.peek_ledger(sample.view) is None  # the rejection is cached as well
    assert len(parses) == 1
    sample.view.store_metadata(adapter.METADATA_KEY, _stack_text(MAX_CLUSTER_SIZE))
    assert len(adapter.peek_ledger(sample.view)) == MAX_CLUSTER_SIZE and len(parses) == 2


def test_a_huge_invalid_id_in_the_stored_ledger_is_logged_briefly(sample):
    stored = (
        '{"format":"patch-ledger","version":1,"patches":[{"id":"%s","addr":1,"file_offset":1,"patched":"90"}]}'
        % ("x" * (1 << 20))
    )
    sample.view.store_metadata(adapter.METADATA_KEY, stored)
    assert len(adapter.load_ledger(sample.view)) == 0
    assert sample.view.metadata_store[adapter.CORRUPT_METADATA_KEY] == stored  # the copy is complete
    (line,) = _read_errors("could not be read")
    assert "patch #0: invalid patch id 'xxx" in line and len(line) <= 1200


def test_quarantine_logs_bound_any_reason(sample, monkeypatch):
    """Defense in depth: whatever text an error carries, the log line stays short."""
    def reject(text):
        raise ParseError("y" * 1_000_000)

    monkeypatch.setattr(PatchManager, "from_json", staticmethod(reject))
    sample.view.store_metadata(adapter.METADATA_KEY, "{}")
    assert len(adapter.load_ledger(sample.view)) == 0
    (line,) = _read_errors("could not be read (yyy")
    assert len(line) <= 1200 and "y" * adapter._MAX_REASON + "...)" in line

    def broken(key):
        raise TypeError("z" * 1_000_000)

    monkeypatch.setattr(sample.view, "query_metadata", broken)
    assert len(adapter.load_ledger(sample.view)) == 0
    (line,) = _read_errors("could not be read (TypeError: zzz")
    assert len(line) <= 1200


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


def test_scan_stops_early_when_there_are_too_many_differences(sample, monkeypatch, tmp_path):
    every_other = bytes(byte ^ 0xFF if index % 2 else byte for index, byte in enumerate(sample.original))
    other = tmp_path / "other.exe"
    other.write_bytes(every_other)
    monkeypatch.setattr(adapter, "MAX_PATCHES", 20)
    chunks = []
    with pytest.raises(adapter.AdapterError, match="more than 20 differences .* is this the unmodified original"):
        adapter.scan_view(sample.view, PatchManager(), str(other), progress=lambda d, t: chunks.append(d), chunk_size=0x100)
    assert chunks == []  # the first chunk alone already had too many runs
    monkeypatch.setattr(adapter, "MAX_PATCHES", 450)  # 128 runs per chunk
    with pytest.raises(adapter.AdapterError, match="more than 450 differences"):
        adapter.scan_view(sample.view, PatchManager(), str(other), progress=lambda d, t: chunks.append(d), chunk_size=0x100)
    assert chunks == [0x100, 0x200, 0x300]  # stopped in the fourth of 24 chunks
    monkeypatch.setattr(adapter, "MAX_PATCHES", 200_000)
    monkeypatch.setattr(adapter, "MAX_TOTAL_BYTES", 100)
    long_run = bytearray(sample.original)
    long_run[0x500:0x600] = flip(sample.original[0x500:0x600])
    other.write_bytes(bytes(long_run))
    with pytest.raises(adapter.AdapterError, match="differing bytes"):
        adapter.scan_view(sample.view, PatchManager(), str(other))


def test_scan_allows_one_split_run_per_chunk_boundary(sample, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_PATCHES", 1)
    sample.raw.write(0x500, flip(sample.original[0x500:0x800]))  # one run split into three pieces
    (found,) = adapter.scan_view(sample.view, PatchManager(), sample.path, chunk_size=0x100)
    assert (found.addr, found.file_offset, found.size) == (0x401100, 0x500, 0x300)
    (whole,) = adapter.scan_view(sample.view, PatchManager(), sample.path)  # one chunk, one run
    assert whole == found.copy(patch_id=whole.patch_id)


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


def test_import_relocates_patches_recorded_at_another_base(sample):
    """A JSON ledger exported from a view at another base used to be written by its
    recorded address, corrupting the bytes that address maps to now."""
    exported = JSON.loads(JSON.dumps([Patch(0x401010, 0x410, sample.original[0x410:0x412], b"\x90\x90")]))
    view = _rebased(sample, 0x1000)  # VA 0x401010 is now file offset 0x10
    for verify in (False, True):
        manager = PatchManager()
        summary = adapter.import_patches(view, manager, exported, verify_original=verify)
        (added,) = summary.added
        assert not summary.mismatched
        assert (added.addr, added.file_offset) == (0x402010, 0x410)
        assert sample.raw_bytes(0x410, 2) == b"\x90\x90"
        assert sample.raw_bytes(0x10, 2) == sample.original[0x10:0x12]
        adapter.commit(view, manager, manager.revert_all())
        assert sample.raw_bytes(0, RAW_SIZE) == sample.original
    alias = Patch(0x401010, 0x410, sample.original[0x410:0x411], b"\xcc")  # still maps: kept as is
    (kept,) = adapter.import_patches(sample.view, PatchManager(), [alias]).added
    assert (kept.addr, kept.file_offset) == (0x401010, 0x410)


def test_import_keeps_unknown_originals_of_patches_already_present(sample):
    """An IPS patch whose bytes the view already holds used to record the patched
    bytes as its original, so a revert 'restored' them and DIF dropped it silently."""
    sample.raw.write(0x420, b"\x90\x90")
    manager = PatchManager()
    summary = adapter.import_patches(sample.view, manager, IPS.loads(IPS.dumps([Patch(UNMAPPED, 0x420, b"", b"\x90\x90")])))
    (added,) = summary.added
    assert summary.original_unknown == [added] and summary.already_applied == 1
    assert added.original == b"" and added.enabled
    with pytest.raises(LedgerError, match="original bytes are unknown"):
        manager.set_enabled(added.patch_id, False)
    with pytest.raises(LedgerError, match="original bytes are unknown"):
        manager.revert(added.patch_id)
    export = adapter.export_patches(sample.view, manager, DIF, str(sample.path) + ".dif")
    assert (export.exported, export.skipped) == (0, 1)
    fresh = PatchManager()
    other = adapter.import_patches(sample.view, fresh, [Patch(0x401030, UNMAPPED, b"", b"\xcc")])
    assert not other.original_unknown and other.added[0].original == sample.original[0x430:0x431]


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


def test_import_reports_progress_and_can_be_cancelled(sample):
    assert issubclass(adapter.ScanCancelled, adapter.Cancelled)
    patches = [Patch(UNMAPPED, 0x410 + 2 * n, b"", b"\xcc") for n in range(5)]
    seen = []
    with pytest.raises(adapter.Cancelled):
        adapter.import_patches(
            sample.view,
            PatchManager(),
            patches,
            progress=lambda done, total: seen.append((done, total)),
            is_cancelled=lambda: len(seen) >= 3,
        )
    assert seen == [(0, 5), (1, 5), (2, 5)]
    assert sample.raw_bytes(0, RAW_SIZE) == sample.original  # the writes were reverted
    assert adapter.METADATA_KEY not in sample.view.metadata_store
    seen.clear()
    summary = adapter.import_patches(sample.view, PatchManager(), patches, progress=lambda d, t: seen.append((d, t)))
    assert len(summary.added) == 5 and seen == [(n, 5) for n in range(6)]


def test_import_refuses_too_many_overlapping_patches(sample):
    manager = PatchManager()
    stack = [Patch(UNMAPPED, 0x410, b"", bytes([n])) for n in range(MAX_CLUSTER_SIZE + 1)]
    with pytest.raises(LedgerError, match=f"more than {MAX_CLUSTER_SIZE} patches would overlap"):
        adapter.import_patches(sample.view, manager, stack)
    assert sample.raw_bytes(0, RAW_SIZE) == sample.original and len(manager) == 0
    assert not sample.view.file.undo_stack and adapter.METADATA_KEY not in sample.view.metadata_store
    summary = adapter.import_patches(sample.view, manager, stack[:MAX_CLUSTER_SIZE])
    assert len(summary.added) == MAX_CLUSTER_SIZE
    again = adapter.import_patches(sample.view, manager, stack[:MAX_CLUSTER_SIZE])  # only duplicates
    assert again.duplicates == MAX_CLUSTER_SIZE and not again.added
    with pytest.raises(LedgerError, match="would overlap"):
        adapter.import_patches(sample.view, manager, stack[MAX_CLUSTER_SIZE:])


def test_importing_many_ips_patches_is_fast():
    raw = bn.FakeBinaryView(bytes(200_000))
    parsed = IPS.loads(IPS.dumps([Patch(UNMAPPED, 2 * n, b"", b"\x01") for n in range(100_000)]))
    assert len(parsed) == 100_000
    began = time.process_time()
    summary = adapter.import_patches(raw, PatchManager(), parsed)
    if os.environ.get("PATCH_LEDGER_PERF"):
        assert time.process_time() - began < REGRESSION_BOUND
    assert len(summary.added) == summary.written == 100_000
    assert raw.read(0, 4) == b"\x01\x00\x01\x00"


def test_importing_many_dif_records_with_originals_is_fast():
    data = bytes(n % 251 for n in range(100_000))
    raw = bn.FakeBinaryView(data)
    records = [Patch(UNMAPPED, 2 * n, data[2 * n : 2 * n + 1], bytes([data[2 * n] ^ 0xFF])) for n in range(50_000)]
    parsed = DIF.loads(DIF.dumps(records))
    assert len(parsed) == 50_000 and all(patch.original for patch in parsed)
    began = time.process_time()
    summary = adapter.import_patches(raw, PatchManager(), parsed)
    if os.environ.get("PATCH_LEDGER_PERF"):
        assert time.process_time() - began < REGRESSION_BOUND
    assert len(summary.added) == 50_000 and not summary.mismatched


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


def test_export_flags_files_that_patch_ledger_cannot_read_back(sample, tmp_path, monkeypatch):
    manager = _export_ledger(sample)

    def flagged(fmt) -> bool:
        path = str(tmp_path / f"out{fmt.extension}")
        summary = adapter.export_patches(sample.view, manager, fmt, path)
        return summary.exceeds_import_limits

    assert not any(flagged(fmt) for fmt in (IPS, IPS32, DIF, X64DBG, JSON))
    monkeypatch.setattr(adapter, "MAX_RECORDS", 2)
    assert flagged(DIF) and flagged(X64DBG)  # three changed bytes each
    assert not flagged(IPS) and not flagged(IPS32) and not flagged(JSON)  # two IPS records
    monkeypatch.setattr(adapter, "MAX_RECORDS", 1)
    assert flagged(IPS) and flagged(IPS32)
    monkeypatch.setattr(adapter, "MAX_RECORDS", 100)
    monkeypatch.setattr(adapter, "MAX_PATCHES", 3)
    assert flagged(JSON) and not flagged(DIF)  # JSON holds all four patches
    monkeypatch.setattr(adapter, "MAX_PATCHES", 100)
    monkeypatch.setattr(adapter, "MAX_INPUT_SIZE", 10)
    assert flagged(IPS) and flagged(JSON)
    with open(tmp_path / "out.ips", "rb") as handle:
        assert IPS.read(handle)  # the file itself is complete and valid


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
