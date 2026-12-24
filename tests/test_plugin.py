"""Plugin commands driven through the fake Binary Ninja UI."""

from __future__ import annotations

import os
import time

import binaryninja as bn
import pytest

from patch_ledger import bn_adapter as adapter
from patch_ledger import plugin
from patch_ledger.core import formats
from patch_ledger.core import manager as manager_module
from patch_ledger.core.formats import DIF, FORMATS, IPS, JSON, X64DBG
from patch_ledger.core.manager import MAX_CLUSTER_SIZE, PatchManager
from patch_ledger.core.models import UNMAPPED, Patch
from patch_ledger.core.report import MAX_CONFLICT_LINES

RAW_SIZE = 0x1800
REGRESSION_BOUND = 30.0
"""Seconds; only catches algorithmic regressions."""


@pytest.fixture(autouse=True)
def _settings():
    plugin._register_settings()


def flip(data: bytes) -> bytes:
    return bytes(byte ^ 0xFF for byte in data)


def ledger(sample):
    return list(adapter.load_ledger(sample.view))


def patch_here(sample, addr: int, data: bytes) -> None:
    """Setup step: patch through the command, then forget its background task so tests
    see only the tasks of the command they exercise."""
    bn.queue_answers("get_text_line_input", data.hex(" "))
    before = len(bn.BackgroundTaskThread.started)
    plugin.patch_bytes_here(sample.view, addr)
    assert all(task.finished for task in bn.BackgroundTaskThread.started[before:])
    del bn.BackgroundTaskThread.started[before:]


def error_texts() -> list[str]:
    return [box["text"] for box in bn.message_boxes if box["icon"] == bn.MessageBoxIcon.ErrorIcon]


def info_texts() -> list[str]:
    return [box["text"] for box in bn.message_boxes if box["icon"] == bn.MessageBoxIcon.InformationIcon]


def confirm_next() -> None:
    """Answer the next Yes/No question (such as 'Compare with <stored path>?') with Yes."""
    bn.queue_answers("show_message_box", bn.MessageBoxButtonResult.YesButton)


# ----------------------------------------------------------------- table


def test_command_table_is_well_formed():
    table = plugin.command_table()
    names = [entry[1] for entry in table]
    assert len(names) == len(set(names)) == 23
    assert all(name.startswith("Patch Ledger\\") for name in names)
    assert {entry[0] for entry in table} == {"global", "address"}
    for kind, name, description, action, is_valid in table:
        assert callable(action) and description
        assert is_valid is None or callable(is_valid)
    for label in ("IPS", "IPS32", "IDA DIF", "x64dbg 1337", "JSON"):
        assert f"Patch Ledger\\Export\\{label}..." in names
        assert f"Patch Ledger\\Import\\{label}..." in names


def test_settings_schema():
    for key, properties in plugin.SETTINGS:
        assert key.startswith(plugin.SETTINGS_GROUP + ".")
        assert bn.Settings().contains(key)
        assert bn.Settings().get_bool(key) is True
        assert properties["ignore"] == ["SettingsProjectScope", "SettingsResourceScope"]
    assert bn.Settings.groups == {"patch_ledger": "Patch Ledger"}


# ------------------------------------------------------------ patch bytes


def test_patch_bytes_here(sample):
    new = flip(sample.original[0x410:0x412])
    patch_here(sample, 0x401010, new)
    (patch,) = ledger(sample)
    assert (patch.addr, patch.file_offset, patch.original, patch.patched) == (
        0x401010,
        0x410,
        sample.original[0x410:0x412],
        new,
    )
    assert sample.raw_bytes(0x410, 2) == new
    assert len(sample.view.file.undo_stack) == 1
    assert bn.interaction_calls[0][0] == "get_text_line_input"
    assert not bn.message_boxes
    assert bn.log.find("info", "patched 2 bytes at 0x401010")


def test_patch_bytes_across_a_mapping_boundary(sample):
    new = flip(sample.original[0x13FF:0x1400] + sample.original[0x1500:0x1501])
    patch_here(sample, 0x401FFF, new)
    first, second = ledger(sample)
    assert (first.addr, first.file_offset, first.patched) == (0x401FFF, 0x13FF, new[:1])
    assert (second.addr, second.file_offset, second.patched) == (0x402000, 0x1500, new[1:])
    assert sample.raw_bytes(0x13FF, 1) + sample.raw_bytes(0x1500, 1) == new


def test_patch_bytes_errors(sample):
    bn.queue_answers("get_text_line_input", "zz")
    plugin.patch_bytes_here(sample.view, 0x401010)
    assert "invalid hex token" in error_texts()[-1]
    plugin.patch_bytes_here(sample.view, 0x401010)  # prompt cancelled
    assert len(error_texts()) == 1
    patch_here(sample, 0x402100, b"\x90")
    assert "cannot be read" in error_texts()[-1]
    patch_here(sample, 0x401010, sample.original[0x410:0x411])
    assert "already have these values" in error_texts()[-1]
    assert ledger(sample) == [] and sample.raw_bytes(0, RAW_SIZE) == sample.original


# ---------------------------------------------------------- address commands


def test_toggle_revert_and_forget(sample):
    new = flip(sample.original[0x410:0x412])
    patch_here(sample, 0x401010, new)
    plugin.toggle_patch_here(sample.view, 0x401011)
    assert sample.raw_bytes(0x410, 2) == sample.original[0x410:0x412]
    assert ledger(sample)[0].enabled is False
    plugin.toggle_patch_here(sample.view, 0x401010)
    assert sample.raw_bytes(0x410, 2) == new and ledger(sample)[0].enabled
    plugin.revert_patch_here(sample.view, 0x401010)
    assert sample.raw_bytes(0x410, 2) == sample.original[0x410:0x412] and ledger(sample) == []
    patch_here(sample, 0x401010, new)
    plugin.forget_patch_here(sample.view, 0x401010)
    assert sample.raw_bytes(0x410, 2) == new and ledger(sample) == []
    plugin.toggle_patch_here(sample.view, 0x401010)
    assert "no tracked patch covers 0x401010" in error_texts()[-1]


def test_overlapping_patches_ask_which_one(sample):
    bottom = flip(sample.original[0x410:0x414])
    patch_here(sample, 0x401010, bottom)
    patch_here(sample, 0x401012, b"\xcc\xcc")
    plugin.toggle_patch_here(sample.view, 0x401012)  # choice cancelled
    assert all(patch.enabled for patch in ledger(sample))
    bn.queue_answers("get_choice_input", 1)
    plugin.toggle_patch_here(sample.view, 0x401012)
    name, (prompt, title, labels) = bn.interaction_calls[-1]
    assert name == "get_choice_input" and title == "Patch Ledger: Toggle Patch"
    assert labels == ["#1 0x401010, 4 bytes, enabled", "#2 0x401012, 2 bytes, enabled"]
    assert sample.raw_bytes(0x410, 4) == bottom  # the lower layer shows through again
    bn.queue_answers("get_choice_input", 7)  # out of range counts as cancelled
    plugin.toggle_patch_here(sample.view, 0x401012)
    assert [patch.enabled for patch in ledger(sample)] == [True, False]


def test_set_group_and_note(sample):
    patch_here(sample, 0x401010, b"\x90")
    bn.queue_answers("get_text_line_input", "  crack  ")
    plugin.set_group_here(sample.view, 0x401010)
    assert ledger(sample)[0].group == "crack"
    bn.queue_answers("get_text_line_input", "x" * 300)
    plugin.set_group_here(sample.view, 0x401010)
    assert "limited to 256 characters" in error_texts()[-1] and ledger(sample)[0].group == "crack"
    bn.queue_answers("get_text_line_input", " skip the check ")
    plugin.set_note_here(sample.view, 0x401010)
    assert ledger(sample)[0].note == "skip the check"
    bn.queue_answers("get_text_line_input", "n" * 5000)
    plugin.set_note_here(sample.view, 0x401010)
    assert "limited to 4096 characters" in error_texts()[-1]
    bn.queue_answers("get_text_line_input", "")
    plugin.set_group_here(sample.view, 0x401010)
    assert ledger(sample)[0].group == ""


# ------------------------------------------------------------ global commands


def test_toggle_group(sample):
    plugin.toggle_group(sample.view)
    assert "no patch has a group yet" in error_texts()[-1]
    for addr in (0x401010, 0x401020):
        patch_here(sample, addr, flip(sample.view.read(addr, 1)))
        bn.queue_answers("get_text_line_input", "\u65e5\u672c\u8a9e")
        plugin.set_group_here(sample.view, addr)
    bn.queue_answers("get_choice_input", 0)
    plugin.toggle_group(sample.view)
    labels = bn.interaction_calls[-1][1][2]
    assert labels == ["??? (2 patches, enabled)"]  # get_choice_input only takes Latin-1 text
    assert not any(patch.enabled for patch in ledger(sample))
    assert sample.raw_bytes(0, RAW_SIZE) == sample.original


def test_enable_and_disable_all(sample):
    plugin.disable_all(sample.view)
    assert "the ledger is empty" in error_texts()[-1]
    patch_here(sample, 0x401010, b"\x90")
    patch_here(sample, 0x400010, flip(sample.original[0x10:0x11]))
    plugin.disable_all(sample.view)
    assert sample.raw_bytes(0, RAW_SIZE) == sample.original
    plugin.enable_all(sample.view)
    assert sample.raw_bytes(0x410, 1) == b"\x90"
    assert all(patch.enabled for patch in ledger(sample))


def test_revert_all_needs_confirmation(sample):
    plugin.revert_all(sample.view)
    assert "the ledger is empty" in error_texts()[-1]
    patch_here(sample, 0x401010, b"\x90")
    plugin.revert_all(sample.view)  # the fake answers "No" by default
    assert len(ledger(sample)) == 1 and sample.raw_bytes(0x410, 1) == b"\x90"
    assert bn.message_boxes[-1]["buttons"] == bn.MessageBoxButtonSet.YesNoButtonSet
    bn.queue_answers("show_message_box", bn.MessageBoxButtonResult.YesButton)
    plugin.revert_all(sample.view)
    assert ledger(sample) == [] and sample.raw_bytes(0, RAW_SIZE) == sample.original


def test_show_ledger_reconciles_after_an_undo(sample):
    patch_here(sample, 0x401010, b"\x90")
    patch_here(sample, 0x401020, b"\x90")
    sample.view.undo()  # undo the second patch outside of Patch Ledger
    plugin.show_ledger(sample.view)
    (report,) = bn.reports
    assert report["title"] == "Patch Ledger: sample.exe"
    assert "| 1 | enabled | 0x401010 |" in report["contents"]
    assert "| 2 | disabled | 0x401020 |" in report["contents"]
    assert report["plaintext"].startswith("Patch Ledger: sample.exe\n")
    assert [patch.enabled for patch in ledger(sample)] == [True, False]


def test_show_ledger_opens_a_view_bound_report_so_go_links_navigate(sample):
    patch_here(sample, 0x401010, b"\x90")
    plugin.show_ledger(sample.view)
    (report,) = bn.reports
    # Only BinaryView.show_markdown_report resolves binaryninja://?expr= links in
    # the view; the module-level function has no view to navigate in.
    assert report["view"] is sample.view
    assert "binaryninja://?expr=" in report["contents"]


def test_undo_of_enable_all_on_a_re_patched_byte_is_recognised(sample):
    original = sample.original[0x410:0x411]
    patch_here(sample, 0x401010, b"\x90")
    patch_here(sample, 0x401010, b"\x6f")  # patch the same byte again
    plugin.disable_all(sample.view)
    plugin.enable_all(sample.view)
    assert sample.raw_bytes(0x410, 1) == b"\x6f"
    sample.view.undo()  # undo 'Enable All' outside of Patch Ledger
    assert sample.raw_bytes(0x410, 1) == original
    plugin.show_ledger(sample.view)
    (report,) = bn.reports
    assert "modified" not in report["plaintext"]
    assert "| 1 | disabled | 0x401010 |" in report["contents"]
    assert "| 2 | disabled | 0x401010 |" in report["contents"]
    assert [patch.enabled for patch in ledger(sample)] == [False, False]
    bn.queue_answers("get_choice_input", 1)  # the second (0x6f) patch
    plugin.toggle_patch_here(sample.view, 0x401010)
    assert sample.raw_bytes(0x410, 1) == b"\x6f"
    assert not error_texts()


def test_ledger_follows_a_rebased_view(sample):
    patch_here(sample, 0x401010, b"\x90")
    segments = [
        bn.FakeSegment(s.start + 0x10000000, s.length, s.data_offset, s.data_length) for s in sample.view.segments
    ]
    rebased = bn.FakeBinaryView(parent=sample.raw, segments=segments, view_type="PE")
    rebased.metadata_store.update(sample.view.metadata_store)
    assert plugin._has_patch_at(sample.view, 0x401010) is True
    assert plugin._has_patch_at(rebased, 0x10401010) is True  # before any command ran
    assert plugin._has_patch_at(rebased, 0x401010) is False
    plugin.toggle_patch_here(rebased, 0x10401010)
    assert not error_texts()
    assert sample.raw_bytes(0x410, 1) == sample.original[0x410:0x411]
    (patch,) = adapter.load_ledger(rebased)
    assert patch.addr == 0x10401010 and not patch.enabled


def test_show_ledger_marks_modified_bytes(sample):
    patch_here(sample, 0x401010, b"\x90\x90")
    sample.view.write(0x401011, b"\x12")
    plugin.show_ledger(sample.view)
    assert "| 1 | modified | 0x401010 |" in bn.reports[-1]["contents"]


# ------------------------------------------------------------------- scan


def test_scan_for_untracked_patches(sample):
    sample.raw.write(0x410, flip(sample.original[0x410:0x412]))
    sample.raw.write(0x1700, flip(sample.original[0x1700:0x1701]))
    confirm_next()
    plugin.scan_for_patches(sample.view)
    (task,) = bn.BackgroundTaskThread.started
    assert isinstance(task, plugin._ScanTask) and task.can_cancel and task.finished
    assert [(p.addr, p.file_offset) for p in task.found] == [(0x401010, 0x410), (UNMAPPED, 0x1700)]
    assert [(p.addr, p.file_offset) for p in ledger(sample)] == [(0x401010, 0x410), (UNMAPPED, 0x1700)]
    assert info_texts()[-1] == (
        "Found 2 untracked patches (3 bytes) compared with sample.exe. They were added to the ledger."
    )
    assert task.progress_history[-1] == "Patch Ledger: scanning (100%)"
    lock = adapter.session_lock(sample.view)
    assert lock.acquire(blocking=False)
    lock.release()
    confirm_next()
    plugin.scan_for_patches(sample.view)
    assert info_texts()[-1] == "Found 0 untracked patches (0 bytes) compared with sample.exe."
    assert len(ledger(sample)) == 2


def test_scan_asks_for_the_original_when_it_is_missing(sample, tmp_path):
    file = bn.FakeFileMetadata(str(tmp_path / "moved.exe"))
    raw = bn.FakeBinaryView(sample.original, file=file)
    view = bn.FakeBinaryView(parent=raw, segments=sample.view.segments, view_type="PE")
    raw.write(0x500, flip(sample.original[0x500:0x502]))
    plugin.scan_for_patches(view)  # the file prompt is cancelled
    assert bn.BackgroundTaskThread.started == []
    bn.queue_answers("get_open_filename_input", sample.path)
    plugin.scan_for_patches(view)
    assert bn.interaction_calls[-1][0] == "get_open_filename_input"
    assert len(adapter.load_ledger(view)) >= 1


def test_scan_against_file(sample):
    bn.queue_answers("get_open_filename_input", sample.path)
    plugin.scan_against_file(sample.view)
    assert len(bn.BackgroundTaskThread.started) == 1
    plugin.scan_against_file(sample.view)  # cancelled
    assert len(bn.BackgroundTaskThread.started) == 1


def test_scan_errors_are_reported_and_release_the_lock(sample, tmp_path):
    other = tmp_path / "other.exe"
    other.write_bytes(b"short")
    bn.queue_answers("get_open_filename_input", str(other))
    plugin.scan_against_file(sample.view)
    assert "choose the unmodified original file" in error_texts()[-1]
    assert bn.BackgroundTaskThread.started[-1].error
    lock = adapter.session_lock(sample.view)
    assert lock.acquire(blocking=False)
    lock.release()


def test_scan_unexpected_error(sample, monkeypatch):
    def explode(*args, **kwargs):
        raise RuntimeError("kaboom")

    monkeypatch.setattr(adapter, "scan_view", explode)
    confirm_next()
    plugin.scan_for_patches(sample.view)
    assert "failed unexpectedly: kaboom" in error_texts()[-1]
    assert bn.log.find("error", "Traceback")
    assert adapter.session_lock(sample.view).acquire(blocking=False)
    adapter.session_lock(sample.view).release()


def test_scan_can_be_cancelled(sample, monkeypatch):
    monkeypatch.setattr(adapter, "SCAN_CHUNK", 0x100)
    bn.BackgroundTaskThread.cancel_after_updates = 2
    sample.raw.write(0x1700, flip(sample.original[0x1700:0x1701]))
    confirm_next()
    plugin.scan_for_patches(sample.view)
    (task,) = bn.BackgroundTaskThread.started
    assert task.cancelled and task.found is None and task.error is None
    # The only message box is the question before the scan: nothing is reported.
    assert ledger(sample) == [] and [box["icon"] for box in bn.message_boxes] == [bn.MessageBoxIcon.QuestionIcon]
    assert bn.log.find("info", "scan cancelled")
    assert adapter.session_lock(sample.view).acquire(blocking=False)
    adapter.session_lock(sample.view).release()


def test_scan_task_start_failure_releases_the_lock(sample, monkeypatch):
    def refuse(self):
        raise RuntimeError("no threads")

    monkeypatch.setattr(plugin._ScanTask, "start", refuse)
    confirm_next()
    plugin.scan_for_patches(sample.view)
    assert "failed unexpectedly: no threads" in error_texts()[-1]
    lock = adapter.session_lock(sample.view)
    assert lock.acquire(blocking=False)
    lock.release()

    def broken_init(self, *args, **kwargs):
        raise RuntimeError("no task")

    monkeypatch.setattr(plugin._ScanTask, "__init__", broken_init)
    confirm_next()
    plugin.scan_for_patches(sample.view)
    assert "failed unexpectedly: no task" in error_texts()[-1]
    assert lock.acquire(blocking=False)
    lock.release()


# ------------------------------------------------------------- robustness


def test_busy_session(sample):
    patch_here(sample, 0x401010, b"\x90")
    lock = adapter.session_lock(sample.view)
    lock.acquire()
    try:
        plugin.toggle_patch_here(sample.view, 0x401010)
        confirm_next()
        plugin.scan_for_patches(sample.view)
    finally:
        lock.release()
    busy = [text for text in error_texts() if "still running" in text]
    assert len(busy) == 2 and ledger(sample)[0].enabled


def test_unexpected_errors_are_reported(sample, monkeypatch):
    def explode(bv):
        raise RuntimeError("kaboom")

    monkeypatch.setattr(adapter, "load_ledger", explode)
    plugin.show_ledger(sample.view)
    assert error_texts() == ["Show Ledger failed unexpectedly: kaboom"]
    assert bn.log.find("error", "Traceback")


def test_headless_mode_only_logs(sample):
    bn.set_ui_enabled(False)
    bn.queue_answers("get_text_line_input", "zz")
    plugin.patch_bytes_here(sample.view, 0x401010)
    assert bn.message_boxes == []
    assert bn.log.find("error", "invalid hex token")


def test_validity_callbacks(sample):
    assert plugin._has_patches(sample.view) is False
    assert plugin._has_patch_at(sample.view, 0x401010) is False
    patch_here(sample, 0x401010, b"\x90")
    assert plugin._has_patches(sample.view) is True
    assert plugin._has_patch_at(sample.view, 0x401010) is True
    assert plugin._has_patch_at(sample.view, 0x401011) is False
    assert plugin._has_groups(sample.view) is False
    bn.queue_answers("get_text_line_input", "g")
    plugin.set_group_here(sample.view, 0x401010)
    assert plugin._has_groups(sample.view) is True
    for predicate, args in ((plugin._has_patches, ()), (plugin._has_patch_at, (0,)), (plugin._has_groups, ())):
        assert predicate(object(), *args) is False


def test_validity_callbacks_do_not_fetch_the_ledger_after_a_command(sample, monkeypatch):
    patch_here(sample, 0x401010, b"\x90")
    bn.queue_answers("get_text_line_input", "g")
    plugin.set_group_here(sample.view, 0x401010)
    queried = []
    real = sample.view.query_metadata

    def query(key):
        queried.append(key)
        return real(key)

    monkeypatch.setattr(sample.view, "query_metadata", query)
    monkeypatch.setattr(PatchManager, "from_json", classmethod(lambda cls, text: pytest.fail("parsed")))
    for _ in range(5):
        assert plugin._has_patches(sample.view) is True
        assert plugin._has_patch_at(sample.view, 0x401010) is True
        assert plugin._has_patch_at(sample.view, 0x401011) is False
        assert plugin._has_groups(sample.view) is True
    assert queried and set(queried) == {adapter.REVISION_METADATA_KEY}


def test_text_helpers():
    assert plugin._as_text(None) is None
    assert plugin._as_text(b"caf\xc3\xa9") == "café"
    assert plugin._as_text(b"\xff") == "�"
    assert plugin._as_text(5) == "5"
    assert plugin._choice_label("\u65e5\u672c abc") == "?? abc"
    assert plugin._plural(1, "patch", "es") == "1 patch" and plugin._plural(2, "byte") == "2 bytes"


# ---------------------------------------------------------- export/import


FORMAT_NAMES = sorted(FORMATS)


def _two_patches(sample) -> None:
    patch_here(sample, 0x401010, flip(sample.original[0x410:0x412]))
    patch_here(sample, 0x403010, flip(sample.original[0x1410:0x1411]))


@pytest.mark.parametrize("name", FORMAT_NAMES)
def test_export_commands(sample, tmp_path, name):
    fmt = FORMATS[name]
    _two_patches(sample)
    path = str(tmp_path / f"out{fmt.extension}")
    bn.queue_answers("get_save_filename_input", path)
    plugin.EXPORT_COMMANDS[name](sample.view)
    call = bn.interaction_calls[-1]
    assert call[0] == "get_save_filename_input" and call[1][2] == "sample" + fmt.extension
    assert os.path.isfile(path)
    assert info_texts()[-1] == f"Exported 2 patches to {path}."
    with open(path, "rb") as handle:
        data = handle.read()
    if name == "x64dbg":
        decoded = X64DBG.loads(data, image_base=0x400000)
    else:
        decoded = fmt.loads(data)
    assert sum(patch.size for patch in decoded) == 3


def test_export_cancel_and_empty(sample, tmp_path):
    plugin.EXPORT_COMMANDS["ips"](sample.view)  # cancelled
    assert bn.message_boxes == []
    bn.queue_answers("get_save_filename_input", str(tmp_path / "x.ips"))
    plugin.EXPORT_COMMANDS["ips"](sample.view)
    assert "the ledger is empty" in error_texts()[-1]
    assert not os.path.exists(tmp_path / "x.ips")


def test_export_reports_skipped_patches(sample, tmp_path):
    patch_here(sample, 0x401010, b"\x90")
    sample.raw.write(0x1700, b"\x00")
    manager = adapter.load_ledger(sample.view)
    manager.add(Patch(UNMAPPED, 0x1700, sample.original[0x1700:0x1701], b"\x00"))
    adapter.save_ledger(sample.view, manager)
    bn.queue_answers("get_save_filename_input", str(tmp_path / "x.1337"))
    plugin.EXPORT_COMMANDS["x64dbg"](sample.view)
    assert "1 patch skipped because x64dbg 1337 cannot represent them" in info_texts()[-1]


def test_export_errors_are_reported(sample, tmp_path):
    patch_here(sample, 0x401010, b"\x90")
    bn.queue_answers("get_save_filename_input", str(tmp_path / "missing-dir" / "x.ips"))
    plugin.EXPORT_COMMANDS["ips"](sample.view)
    assert error_texts() and error_texts()[-1].startswith("Export IPS: ")


@pytest.mark.parametrize("name", FORMAT_NAMES)
def test_import_round_trip(sample, tmp_path, name):
    fmt = FORMATS[name]
    _two_patches(sample)
    patched_image = sample.raw_bytes(0, RAW_SIZE)
    path = str(tmp_path / f"round{fmt.extension}")
    bn.queue_answers("get_save_filename_input", path)
    plugin.EXPORT_COMMANDS[name](sample.view)
    bn.queue_answers("show_message_box", bn.MessageBoxButtonResult.YesButton)
    plugin.revert_all(sample.view)
    assert sample.raw_bytes(0, RAW_SIZE) == sample.original and ledger(sample) == []
    bn.queue_answers("get_open_filename_input", path)
    plugin.IMPORT_COMMANDS[name](sample.view)
    assert sample.raw_bytes(0, RAW_SIZE) == patched_image
    restored = ledger(sample)
    assert sum(patch.size for patch in restored) == 3 and all(patch.enabled for patch in restored)
    assert all(patch.original for patch in restored)
    assert info_texts()[-1].startswith(f"Imported {len(restored)} patch")
    bn.queue_answers("get_open_filename_input", path)
    plugin.IMPORT_COMMANDS[name](sample.view)
    assert "skipped" in info_texts()[-1] and len(ledger(sample)) == len(restored)


def test_import_x64dbg_module_selection(sample, tmp_path):
    byte = sample.original[0x410]
    path = tmp_path / "multi.1337"
    path.write_text(f">other.dll\n1000:00->01\n>SAMPLE.EXE\n1010:{byte:02X}->90\n")
    bn.queue_answers("get_open_filename_input", str(path))
    plugin.IMPORT_COMMANDS["x64dbg"](sample.view)
    assert sample.raw_bytes(0x410, 1) == b"\x90"
    path.write_text(f">a.dll\n1020:{sample.original[0x420]:02X}->90\n>b.dll\n1030:{sample.original[0x430]:02X}->90\n")
    bn.queue_answers("get_open_filename_input", str(path), str(path))
    plugin.IMPORT_COMMANDS["x64dbg"](sample.view)  # module choice cancelled
    bn.queue_answers("get_choice_input", 1)
    plugin.IMPORT_COMMANDS["x64dbg"](sample.view)
    assert bn.interaction_calls[-1][1][2] == ["a.dll", "b.dll"]
    assert sample.raw_bytes(0x420, 1) == sample.original[0x420:0x421]
    assert sample.raw_bytes(0x430, 1) == b"\x90"
    path.write_text(f">renamed.exe\n1040:{sample.original[0x440]:02X}->90\n")
    bn.queue_answers("get_open_filename_input", str(path))
    plugin.IMPORT_COMMANDS["x64dbg"](sample.view)  # a single module is used whatever its name
    assert sample.raw_bytes(0x440, 1) == b"\x90"


def test_import_empty_and_invalid_files(sample, tmp_path):
    empty = tmp_path / "empty.ips"
    empty.write_bytes(b"PATCHEOF")
    bn.queue_answers("get_open_filename_input", str(empty))
    plugin.IMPORT_COMMANDS["ips"](sample.view)
    assert "empty.ips contains no patches" in error_texts()[-1]
    garbage = tmp_path / "garbage.ips"
    garbage.write_bytes(b"not an ips file")
    bn.queue_answers("get_open_filename_input", str(garbage))
    plugin.IMPORT_COMMANDS["ips"](sample.view)
    assert "missing PATCH header" in error_texts()[-1]
    nothing = tmp_path / "nothing.1337"
    nothing.write_text("\n")
    bn.queue_answers("get_open_filename_input", str(nothing))
    plugin.IMPORT_COMMANDS["x64dbg"](sample.view)
    assert "contains no patches" in error_texts()[-1]
    bn.queue_answers("get_open_filename_input", str(tmp_path / "absent.json"))
    plugin.IMPORT_COMMANDS["json"](sample.view)
    assert error_texts()[-1].startswith("Import JSON: ")
    plugin.IMPORT_COMMANDS["json"](sample.view)  # cancelled prompt: nothing happens
    assert len(error_texts()) == 4 and ledger(sample) == []


def test_import_settings(sample, tmp_path):
    good = Patch(UNMAPPED, 0x410, sample.original[0x410:0x411], flip(sample.original[0x410:0x411]))
    path = tmp_path / "p.dif"
    path.write_bytes(DIF.dumps([good]))
    bn.Settings().set_bool(plugin.SETTING_APPLY_ON_IMPORT, False)
    bn.queue_answers("get_open_filename_input", str(path))
    plugin.IMPORT_COMMANDS["dif"](sample.view)
    (patch,) = ledger(sample)
    assert not patch.enabled and sample.raw_bytes(0x410, 1) == sample.original[0x410:0x411]
    wrong = Patch(UNMAPPED, 0x420, flip(sample.original[0x420:0x421]), bytes([sample.original[0x420] ^ 0xFE]))
    path.write_bytes(DIF.dumps([wrong]))
    bn.Settings().set_bool(plugin.SETTING_APPLY_ON_IMPORT, True)
    bn.queue_answers("get_open_filename_input", str(path))
    plugin.IMPORT_COMMANDS["dif"](sample.view)
    assert "original bytes do not match the view" in info_texts()[-1]
    bn.Settings().set_bool(plugin.SETTING_VERIFY_ON_IMPORT, False)
    bn.queue_answers("get_open_filename_input", str(path))
    plugin.IMPORT_COMMANDS["dif"](sample.view)
    assert sample.raw_bytes(0x420, 1) == wrong.patched and len(ledger(sample)) == 2


def test_import_reports_unreadable_patches(sample, tmp_path):
    path = tmp_path / "far.1337"
    path.write_text(">sample.exe\n9000:00->01\n")
    bn.queue_answers("get_open_filename_input", str(path))
    plugin.IMPORT_COMMANDS["x64dbg"](sample.view)
    assert "could not be read" in info_texts()[-1]


def test_export_settings(sample, tmp_path):
    patch_here(sample, 0x401010, b"\x00" * 20)
    patch_here(sample, 0x401040, b"\x90")
    plugin.toggle_patch_here(sample.view, 0x401040)
    bn.Settings().set_bool(plugin.SETTING_EXPORT_ENABLED_ONLY, False)
    bn.Settings().set_bool(plugin.SETTING_IPS_RLE, False)
    path = str(tmp_path / "all.ips")
    bn.queue_answers("get_save_filename_input", path)
    plugin.EXPORT_COMMANDS["ips"](sample.view)
    with open(path, "rb") as handle:
        data = handle.read()
    assert data == (
        b"PATCH" + bytes.fromhex("000410 0014") + b"\x00" * 20 + bytes.fromhex("000440 0001 90") + b"EOF"
    )
    assert IPS.loads(data)


def test_json_export_keeps_disabled_patches_and_metadata(sample, tmp_path):
    patch_here(sample, 0x401010, b"\x90")
    bn.queue_answers("get_text_line_input", "grp")
    plugin.set_group_here(sample.view, 0x401010)
    plugin.toggle_patch_here(sample.view, 0x401010)
    path = str(tmp_path / "l.json")
    bn.queue_answers("get_save_filename_input", path)
    plugin.EXPORT_COMMANDS["json"](sample.view)
    with open(path, "rb") as handle:
        (patch,) = JSON.read(handle)
    assert (patch.group, patch.enabled) == ("grp", False)


def _layer_on_a_disabled_patch(sample) -> None:
    """0x90 is patched first and 0xCC on top of it; then the 0x90 layer is disabled."""
    patch_here(sample, 0x401010, b"\x90")
    patch_here(sample, 0x401010, b"\xcc")
    bn.queue_answers("get_choice_input", 0)
    plugin.toggle_patch_here(sample.view, 0x401010)
    assert sample.raw_bytes(0x410, 1) == b"\xcc"
    assert [patch.enabled for patch in ledger(sample)] == [False, True]


@pytest.mark.parametrize("name", ["dif", "x64dbg"])
def test_export_writes_the_file_bytes_as_old_values_above_a_disabled_layer(sample, tmp_path, name):
    _layer_on_a_disabled_patch(sample)
    old = sample.original[0x410]
    path = str(tmp_path / f"layered{FORMATS[name].extension}")
    bn.queue_answers("get_save_filename_input", path)
    plugin.EXPORT_COMMANDS[name](sample.view)
    with open(path, encoding="utf-8") as handle:
        last = handle.read().splitlines()[-1]
    assert last == (f"00000410: {old:02X} CC" if name == "dif" else f"0000000000001010:{old:02X}->CC")
    bn.queue_answers("show_message_box", bn.MessageBoxButtonResult.YesButton)
    plugin.revert_all(sample.view)
    assert sample.raw_bytes(0, RAW_SIZE) == sample.original
    bn.queue_answers("get_open_filename_input", path)
    plugin.IMPORT_COMMANDS[name](sample.view)  # applies to the unmodified file
    assert sample.raw_bytes(0x410, 1) == b"\xcc"
    assert info_texts()[-1].startswith("Imported 1 patch ")


def test_json_round_trip_keeps_a_patch_stacked_on_its_disabled_twin(sample, tmp_path):
    patch_here(sample, 0x401010, b"\x90")
    plugin.toggle_patch_here(sample.view, 0x401010)
    patch_here(sample, 0x401010, b"\x90")  # the same bytes again, on top of the disabled patch
    assert [patch.enabled for patch in ledger(sample)] == [False, True]
    path = str(tmp_path / "twins.json")
    bn.queue_answers("get_save_filename_input", path)
    plugin.EXPORT_COMMANDS["json"](sample.view)
    bn.queue_answers("show_message_box", bn.MessageBoxButtonResult.YesButton)
    plugin.revert_all(sample.view)
    assert sample.raw_bytes(0x410, 1) == sample.original[0x410:0x411]
    bn.queue_answers("get_open_filename_input", path)
    plugin.IMPORT_COMMANDS["json"](sample.view)
    assert [patch.enabled for patch in ledger(sample)] == [False, True]
    assert sample.raw_bytes(0x410, 1) == b"\x90"
    bn.queue_answers("get_open_filename_input", path)
    plugin.IMPORT_COMMANDS["json"](sample.view)  # importing the same file again adds nothing
    assert "2 duplicates of tracked patches skipped." in info_texts()[-1]
    assert len(ledger(sample)) == 2


# ------------------------------------------------------- background tasks


def _prepare_heavy(sample, tmp_path, command: str):
    """Set up ``command`` and return the callable that runs it."""
    _two_patches(sample)
    bn.queue_answers("get_text_line_input", "g")
    plugin.set_group_here(sample.view, 0x401010)
    kind, _, name = command.partition(":")
    if kind == "export":
        bn.queue_answers("get_save_filename_input", str(tmp_path / f"out{FORMATS[name].extension}"))
        return plugin.EXPORT_COMMANDS[name]
    if kind == "import":
        path = str(tmp_path / f"in{FORMATS[name].extension}")
        bn.queue_answers("get_save_filename_input", path)
        plugin.EXPORT_COMMANDS[name](sample.view)
        bn.queue_answers("get_open_filename_input", path)
        return plugin.IMPORT_COMMANDS[name]
    if kind == "toggle_group":
        bn.queue_answers("get_choice_input", 0)
    if kind == "revert_all":
        confirm_next()
    return {
        "show": plugin.show_ledger,
        "enable_all": plugin.enable_all,
        "disable_all": plugin.disable_all,
        "toggle_group": plugin.toggle_group,
        "revert_all": plugin.revert_all,
    }[kind]


HEAVY_COMMANDS = ["show", "enable_all", "disable_all", "toggle_group", "revert_all"] + [
    f"{kind}:{name}" for kind in ("export", "import") for name in FORMAT_NAMES
]


@pytest.mark.parametrize("command", HEAVY_COMMANDS)
def test_heavy_commands_run_as_one_cancellable_background_task(sample, tmp_path, command):
    action = _prepare_heavy(sample, tmp_path, command)
    bn.BackgroundTaskThread.started.clear()
    action(sample.view)
    (task,) = bn.BackgroundTaskThread.started
    assert isinstance(task, plugin._LedgerTask)
    assert task.can_cancel and task.finished and task.error is None and not task.cancelled
    assert not error_texts()
    lock = adapter.session_lock(sample.view)
    assert lock.acquire(blocking=False)
    lock.release()


def test_background_commands_report_a_busy_session(sample, tmp_path):
    patch_here(sample, 0x401010, b"\x90")
    path = tmp_path / "x.json"
    lock = adapter.session_lock(sample.view)
    lock.acquire()
    try:
        plugin.show_ledger(sample.view)
        plugin.enable_all(sample.view)
        bn.queue_answers("get_save_filename_input", str(path))
        plugin.EXPORT_COMMANDS["json"](sample.view)
        bn.queue_answers("get_open_filename_input", str(path))
        plugin.IMPORT_COMMANDS["json"](sample.view)
    finally:
        lock.release()
    assert bn.BackgroundTaskThread.started == []
    assert len([text for text in error_texts() if "still running" in text]) == 4
    assert not path.exists() and not bn.reports


def test_cancelling_an_import_changes_nothing(sample, tmp_path):
    patch_here(sample, 0x401010, b"\x90")
    stored = sample.view.metadata_store[adapter.METADATA_KEY]
    before = sample.raw_bytes(0, RAW_SIZE)
    path = tmp_path / "many.ips"
    path.write_bytes(IPS.dumps([Patch(UNMAPPED, 0x500 + 2 * n, b"", b"\xcc") for n in range(20)]))
    bn.BackgroundTaskThread.cancel_after_updates = 3
    bn.queue_answers("get_open_filename_input", str(path))
    plugin.IMPORT_COMMANDS["ips"](sample.view)
    (task,) = bn.BackgroundTaskThread.started
    assert task.cancelled and task.error is None
    assert len(task.progress_history) == 4  # the initial text and three updates
    assert sample.raw_bytes(0, RAW_SIZE) == before
    assert sample.view.metadata_store[adapter.METADATA_KEY] == stored
    assert not bn.message_boxes and bn.log.find("info", "Import IPS cancelled")
    assert len(sample.view.file.undo_stack) == 1  # only the patch made before the import
    lock = adapter.session_lock(sample.view)
    assert lock.acquire(blocking=False)
    lock.release()


def test_x64dbg_files_are_parsed_once(sample, tmp_path, monkeypatch):
    calls = []
    real = X64DBG.loads_modules

    def spy(data):
        calls.append(data)
        return real(data)

    monkeypatch.setattr(X64DBG, "loads_modules", spy)
    path = tmp_path / "multi.1337"
    path.write_text(f">a.dll\n1020:{sample.original[0x420]:02X}->90\n>b.dll\n1030:{sample.original[0x430]:02X}->90\n")
    bn.queue_answers("get_open_filename_input", str(path))
    bn.queue_answers("get_choice_input", 1)
    plugin.IMPORT_COMMANDS["x64dbg"](sample.view)
    assert len(calls) == 1
    assert sample.raw_bytes(0x430, 1) == b"\x90" and sample.raw_bytes(0x420, 1) == sample.original[0x420:0x421]
    single = tmp_path / "single.1337"
    single.write_text(f">sample.exe\n1040:{sample.original[0x440]:02X}->90\n")
    bn.queue_answers("get_open_filename_input", str(single))
    plugin.IMPORT_COMMANDS["x64dbg"](sample.view)
    assert len(calls) == 2 and sample.raw_bytes(0x440, 1) == b"\x90"


# ------------------------------------------------------------- limits


def test_an_import_over_the_ledger_capacity_is_refused(sample, tmp_path, monkeypatch):
    for module in (formats, manager_module):
        monkeypatch.setattr(module, "MAX_PATCHES", 2)
    patch_here(sample, 0x401010, b"\x90")
    stored = sample.view.metadata_store[adapter.METADATA_KEY]
    before = sample.raw_bytes(0, RAW_SIZE)
    path = tmp_path / "two.ips"
    path.write_bytes(IPS.dumps([Patch(UNMAPPED, 0x500, b"", b"\xcc"), Patch(UNMAPPED, 0x600, b"", b"\xcc")]))
    bn.queue_answers("get_open_filename_input", str(path))
    plugin.IMPORT_COMMANDS["ips"](sample.view)
    assert error_texts()[-1] == "Import IPS: the ledger can hold at most 2 patches; this change was not applied"
    assert sample.raw_bytes(0, RAW_SIZE) == before  # the import's writes were undone
    assert sample.view.metadata_store[adapter.METADATA_KEY] == stored
    assert len(ledger(sample)) == 1


def _stacked_json(count: int) -> bytes:
    """``count`` patches on the byte at 0x401010, without original bytes."""
    return JSON.dumps([Patch(0x401010, 0x410, b"", bytes([value])) for value in range(count)])


def test_imports_that_stack_too_many_patches_are_refused(sample, tmp_path):
    path = tmp_path / "stack.json"
    path.write_bytes(_stacked_json(MAX_CLUSTER_SIZE + 1))
    bn.queue_answers("get_open_filename_input", str(path))
    plugin.IMPORT_COMMANDS["json"](sample.view)
    assert error_texts()[-1] == f"Import JSON: more than {MAX_CLUSTER_SIZE} patches would overlap at 0x401010"
    assert sample.raw_bytes(0, RAW_SIZE) == sample.original and ledger(sample) == []
    assert adapter.METADATA_KEY not in sample.view.metadata_store
    path.write_bytes(_stacked_json(MAX_CLUSTER_SIZE))
    bn.queue_answers("get_open_filename_input", str(path))
    began = time.perf_counter()
    plugin.IMPORT_COMMANDS["json"](sample.view)
    plugin.show_ledger(sample.view)
    if os.environ.get("PATCH_LEDGER_PERF"):
        assert time.perf_counter() - began < REGRESSION_BOUND
    assert len(ledger(sample)) == MAX_CLUSTER_SIZE and len(error_texts()) == 1
    report = bn.reports[-1]
    assert report["contents"].count(" overlaps ") == MAX_CONFLICT_LINES  # of 2016 pairs
    capped = f"at least {MAX_CONFLICT_LINES + 1} overlapping pairs; the first {MAX_CONFLICT_LINES} are listed"
    assert f"- ... {capped}" in report["contents"]
    assert f"  ... {capped}" in report["plaintext"]
    assert bn.log.find(
        "warn", f"at least {MAX_CONFLICT_LINES + 1} overlapping patch pairs; the report lists the first"
    )
    assert "modified" not in report["plaintext"]


def test_patch_bytes_refuses_one_layer_too_many(sample):
    value = sample.original[0x410]
    for _ in range(MAX_CLUSTER_SIZE):
        value = (value + 1) % 256
        patch_here(sample, 0x401010, bytes([value]))
    assert len(ledger(sample)) == MAX_CLUSTER_SIZE and not error_texts()
    patch_here(sample, 0x401010, bytes([(value + 1) % 256]))
    assert error_texts() == [f"Patch Bytes: more than {MAX_CLUSTER_SIZE} patches would overlap at 0x401010"]
    assert sample.raw_bytes(0x410, 1) == bytes([value]) and len(ledger(sample)) == MAX_CLUSTER_SIZE


def test_export_warns_when_patch_ledger_cannot_import_the_file_back(sample, tmp_path, monkeypatch):
    _two_patches(sample)  # three changed bytes
    monkeypatch.setattr(adapter, "MAX_RECORDS", 2)
    path = str(tmp_path / "big.dif")
    bn.queue_answers("get_save_filename_input", path)
    plugin.EXPORT_COMMANDS["dif"](sample.view)
    assert info_texts()[-1] == (
        f"Exported 2 patches to {path}. "
        "Patch Ledger cannot import this file back (it exceeds the import limits)."
    )


def test_a_scan_with_too_many_differences_adds_nothing(sample, tmp_path, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_PATCHES", 10)
    other = tmp_path / "other.exe"
    other.write_bytes(bytes(byte ^ 0xFF if index % 2 else byte for index, byte in enumerate(sample.original)))
    bn.queue_answers("get_open_filename_input", str(other))
    plugin.scan_against_file(sample.view)
    assert "is this the unmodified original?" in error_texts()[-1]
    assert ledger(sample) == [] and adapter.METADATA_KEY not in sample.view.metadata_store


# --------------------------------------------------------- stored state


def test_a_ledger_from_a_newer_release_is_left_alone(sample):
    stored = '{"format":"patch-ledger","version":2,"patches":[]}'
    sample.view.store_metadata(adapter.METADATA_KEY, stored)
    plugin.show_ledger(sample.view)
    patch_here(sample, 0x401010, b"\x90")
    texts = error_texts()
    assert len(texts) == 2 and all("written by a newer Patch Ledger" in text for text in texts)
    assert texts[0].startswith("Show Ledger: ") and texts[1].startswith("Patch Bytes: ")
    assert not bn.reports and sample.raw_bytes(0, RAW_SIZE) == sample.original
    assert sample.view.metadata_store == {adapter.METADATA_KEY: stored}  # nothing quarantined or replaced
    assert plugin._has_patches(sample.view) is False


def test_show_ledger_survives_unreadable_metadata(sample, monkeypatch):
    def broken(key):
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(sample.view, "query_metadata", broken)
    plugin.show_ledger(sample.view)
    assert not error_texts() and len(bn.reports) == 1
    assert "0 patches" in bn.reports[0]["contents"]
    assert bn.log.find("error", "RecursionError")
    assert adapter.CORRUPT_METADATA_KEY not in sample.view.metadata_store
    assert plugin._has_patches(sample.view) is False


def _stacked_text(count: int) -> str:
    """A stored ledger with ``count`` patches on the byte at 0x401010."""
    return formats.patches_to_json([Patch(0x401010, 0x410, b"\x00", bytes([n % 255 + 1])) for n in range(count)])


def test_show_ledger_quarantines_a_ledger_with_too_many_overlapping_patches(sample):
    """A crafted database whose ledger stacks more patches than any command allows is
    not reconciled (quadratic in the stack); it is set aside like a corrupt ledger."""
    stored = _stacked_text(MAX_CLUSTER_SIZE + 1)
    sample.view.store_metadata(adapter.METADATA_KEY, stored)
    assert plugin._has_patches(sample.view) is False
    plugin.show_ledger(sample.view)
    (report,) = bn.reports
    assert "0 patches" in report["contents"] and not error_texts()
    assert bn.log.find("error", f"more than {MAX_CLUSTER_SIZE} patches overlap at 0x401010")
    assert sample.view.metadata_store[adapter.CORRUPT_METADATA_KEY] == stored
    (task,) = bn.BackgroundTaskThread.started
    assert task.error is None and not task.cancelled


def _cancel_while_reading(sample, monkeypatch) -> None:
    """Cancel the running background task from inside the view's read (during reconcile)."""
    real_read = sample.view.read

    def read(addr, length):
        bn.BackgroundTaskThread.started[-1].cancel()
        return real_read(addr, length)

    monkeypatch.setattr(sample.view, "read", read)


def test_cancelling_show_ledger_during_reconcile_stores_nothing(sample, monkeypatch):
    patch_here(sample, 0x401010, b"\x90")
    patch_here(sample, 0x401020, b"\x90")
    sample.view.undo()  # a completed reconcile would disable the second patch and save
    stored = sample.view.metadata_store[adapter.METADATA_KEY]
    _cancel_while_reading(sample, monkeypatch)
    plugin.show_ledger(sample.view)
    (task,) = bn.BackgroundTaskThread.started
    assert task.cancelled and task.error is None
    assert bn.log.find("info", "Show Ledger cancelled")
    assert not bn.reports and not bn.message_boxes
    assert sample.view.metadata_store[adapter.METADATA_KEY] == stored
    assert [patch.enabled for patch in ledger(sample)] == [True, True]
    lock = adapter.session_lock(sample.view)
    assert lock.acquire(blocking=False)
    lock.release()


def test_cancelling_a_scan_during_reconcile_stores_nothing(sample, monkeypatch):
    patch_here(sample, 0x401010, b"\x90")
    patch_here(sample, 0x401020, b"\x90")
    sample.view.undo()
    stored = sample.view.metadata_store[adapter.METADATA_KEY]
    _cancel_while_reading(sample, monkeypatch)
    scanned = []
    monkeypatch.setattr(adapter, "scan_view", lambda *args, **kwargs: scanned.append(args) or [])
    confirm_next()
    plugin.scan_for_patches(sample.view)
    (task,) = bn.BackgroundTaskThread.started
    assert task.cancelled and task.error is None and task.found is None and scanned == []
    assert bn.log.find("info", "scan cancelled")
    assert sample.view.metadata_store[adapter.METADATA_KEY] == stored
    assert adapter.session_lock(sample.view).acquire(blocking=False)
    adapter.session_lock(sample.view).release()


ADDRESS_COMMANDS = {
    "Patch Bytes": plugin.patch_bytes_here,
    "Toggle Patch": plugin.toggle_patch_here,
    "Revert Patch": plugin.revert_patch_here,
    "Forget Patch": plugin.forget_patch_here,
    "Set Group": plugin.set_group_here,
    "Set Note": plugin.set_note_here,
}


@pytest.mark.parametrize("title", list(ADDRESS_COMMANDS))
def test_address_commands_run_as_one_cancellable_background_task(sample, monkeypatch, title):
    """Loading, reconciling and saving a ledger of up to MAX_PATCHES patches must not
    run in the command callback, which Binary Ninja calls on the UI thread."""
    patch_here(sample, 0x401010, b"\x90")
    bn.queue_answers("get_text_line_input", "cc" if title == "Patch Bytes" else "text")
    synced = []
    real_load_synced = adapter.load_synced

    def spy(bv, *, checkpoint=None):
        synced.append(checkpoint)
        return real_load_synced(bv, checkpoint=checkpoint)

    monkeypatch.setattr(adapter, "load_synced", spy)
    ADDRESS_COMMANDS[title](sample.view, 0x401010)
    (task,) = bn.BackgroundTaskThread.started
    assert isinstance(task, plugin._LedgerTask) and task.title == title
    assert task.can_cancel and task.finished and task.error is None and not task.cancelled
    assert synced == [task.check_cancelled]  # the reconcile polls the task's cancel flag
    assert not error_texts()
    lock = adapter.session_lock(sample.view)
    assert lock.acquire(blocking=False)
    lock.release()


def test_prompts_of_address_commands_run_on_the_main_thread(sample, monkeypatch):
    patch_here(sample, 0x401010, flip(sample.original[0x410:0x414]))
    patch_here(sample, 0x401012, b"\xcc\xcc")
    on_main = []
    asked = []

    def run_on_main(func):
        on_main.append(True)
        try:
            func()
        finally:
            on_main.pop()

    monkeypatch.setattr(bn, "execute_on_main_thread_and_wait", run_on_main)
    for name in ("get_choice_input", "get_text_line_input"):
        real = getattr(bn, name)

        def prompt(*args, _real=real, _name=name):
            asked.append((_name, bool(on_main)))
            return _real(*args)

        monkeypatch.setattr(bn, name, prompt)
    bn.queue_answers("get_choice_input", 1, 0)
    bn.queue_answers("get_text_line_input", "top", "bottom note")
    plugin.set_group_here(sample.view, 0x401012)
    plugin.set_note_here(sample.view, 0x401012)
    assert asked == [
        ("get_choice_input", True),
        ("get_text_line_input", True),
        ("get_choice_input", True),
        ("get_text_line_input", True),
    ]
    assert [(patch.group, patch.note) for patch in ledger(sample)] == [("", "bottom note"), ("top", "")]
    bn.queue_answers("get_choice_input", None)  # the choice is cancelled: silent, nothing changes
    plugin.toggle_patch_here(sample.view, 0x401012)
    assert asked[-1] == ("get_choice_input", True)
    assert all(patch.enabled for patch in ledger(sample)) and not error_texts()
    assert all(task.finished and task.error is None for task in bn.BackgroundTaskThread.started)


@pytest.mark.parametrize("title", list(ADDRESS_COMMANDS))
def test_cancelling_an_address_command_during_reconcile_stores_nothing(sample, monkeypatch, title):
    patch_here(sample, 0x401010, b"\x90")
    patch_here(sample, 0x401020, b"\x90")
    sample.view.undo()  # a completed reconcile would disable the second patch and save
    stored = sample.view.metadata_store[adapter.METADATA_KEY]
    before = sample.raw_bytes(0, RAW_SIZE)
    bn.queue_answers("get_text_line_input", "cc")
    _cancel_while_reading(sample, monkeypatch)
    ADDRESS_COMMANDS[title](sample.view, 0x401010)
    (task,) = bn.BackgroundTaskThread.started
    assert task.cancelled and task.error is None
    assert bn.log.find("info", f"{title} cancelled")
    assert not bn.message_boxes
    assert sample.view.metadata_store[adapter.METADATA_KEY] == stored
    assert sample.raw_bytes(0, RAW_SIZE) == before
    assert [patch.enabled for patch in ledger(sample)] == [True, True]
    lock = adapter.session_lock(sample.view)
    assert lock.acquire(blocking=False)
    lock.release()


def test_a_huge_invalid_id_in_an_imported_file_gives_a_short_error(sample, tmp_path):
    path = tmp_path / "hostile.json"
    path.write_text(
        '{"format":"patch-ledger","version":1,"patches":[{"id":"%s","addr":4096,"file_offset":0,"patched":"90"}]}'
        % ("x" * (1 << 20))
    )
    bn.queue_answers("get_open_filename_input", str(path))
    plugin.IMPORT_COMMANDS["json"](sample.view)
    (text,) = error_texts()
    assert text.startswith("Import JSON: patch #0: invalid patch id 'xxx") and "invalid patch id" in text
    assert len(text) <= plugin._MAX_MESSAGE
    assert bn.log.find("error", "invalid patch id") == [text]
    assert ledger(sample) == [] and sample.raw_bytes(0, RAW_SIZE) == sample.original


def test_messages_are_capped_in_the_log_and_the_message_box(sample):
    text = "y" * 10_000_000
    plugin._message(sample.view, "Patch Ledger", text, error=True)
    (box,) = bn.message_boxes
    suffix = f"... ({len(text) - plugin._MAX_MESSAGE} more characters)"
    assert box["text"] == "y" * plugin._MAX_MESSAGE + suffix
    assert bn.log.find("error", "yyy") == [box["text"]]
    plugin._message(sample.view, "Patch Ledger", "z" * plugin._MAX_MESSAGE)
    assert bn.message_boxes[-1]["text"] == "z" * plugin._MAX_MESSAGE  # at the limit: unchanged
    assert bn.log.find("info", "zzz") == ["z" * plugin._MAX_MESSAGE]


def test_group_names_with_control_characters_are_safe_choices(sample):
    patch_here(sample, 0x401010, b"\x90")
    manager = adapter.load_ledger(sample.view)
    (patch,) = manager
    manager.set_group(patch.patch_id, "a\x00b\nc")
    adapter.save_ledger(sample.view, manager)
    bn.queue_answers("get_choice_input", 0)
    plugin.toggle_group(sample.view)
    assert bn.interaction_calls[-1][1][2] == ["a b c (1 patch, enabled)"]
    assert not ledger(sample)[0].enabled


# ------------------------------------------------------- scan file choice


def test_scan_asks_before_using_the_stored_original_path(sample, tmp_path):
    sample.raw.write(0x410, flip(sample.original[0x410:0x411]))
    plugin.scan_for_patches(sample.view)  # "No", then the file prompt is cancelled
    question = bn.message_boxes[-1]
    assert question["buttons"] == bn.MessageBoxButtonSet.YesNoButtonSet and sample.path in question["text"]
    assert bn.interaction_calls[-1][0] == "get_open_filename_input"
    assert bn.BackgroundTaskThread.started == [] and ledger(sample) == []
    chosen = tmp_path / "chosen.exe"
    chosen.write_bytes(sample.original)
    bn.queue_answers("get_open_filename_input", str(chosen))
    plugin.scan_for_patches(sample.view)  # "No", then another file is chosen
    assert bn.BackgroundTaskThread.started[-1].path == str(chosen) and len(ledger(sample)) == 1
    prompts = len(bn.interaction_calls)
    confirm_next()
    plugin.scan_for_patches(sample.view)  # "Yes": the stored path is used
    assert bn.BackgroundTaskThread.started[-1].path == sample.path
    assert len(bn.interaction_calls) == prompts  # no file prompt


def test_headless_scan_uses_the_stored_path_without_asking(sample):
    bn.set_ui_enabled(False)
    plugin.scan_for_patches(sample.view)
    assert bn.message_boxes == []
    (task,) = bn.BackgroundTaskThread.started
    assert task.path == sample.path and task.error is None


def test_show_ledger_links_each_patch_address(sample):
    patch_here(sample, 0x401010, b"\x90")
    plugin.show_ledger(sample.view)
    (report,) = bn.reports
    assert "| 1 | enabled | 0x401010 |" in report["contents"]
    assert "| [0x401010](binaryninja://?expr=0x401010) |" in report["contents"]
    assert "binaryninja://" not in report["plaintext"]


@pytest.mark.parametrize("name, size", [("ips", 3), ("ips32", 4)])
def test_import_reports_an_ignored_truncation_request(sample, tmp_path, name, size):
    fmt = FORMATS[name]
    byte = flip(sample.original[0x410:0x411])
    body = 0x410.to_bytes(fmt.offset_size, "big") + b"\x00\x01" + byte
    path = tmp_path / f"cut{fmt.extension}"
    path.write_bytes(fmt.magic + body + fmt.eof + (0x1000).to_bytes(size, "big"))
    bn.queue_answers("get_open_filename_input", str(path))
    plugin.IMPORT_COMMANDS[name](sample.view)
    assert sample.raw_bytes(0x410, 1) == byte
    expected = "asks to truncate the output to 0x1000 (4096) bytes; Patch Ledger does not change the file size"
    assert expected in info_texts()[-1]
    assert bn.log.find("warn", expected)


def test_import_without_truncation_suffix_says_nothing_about_it(sample, tmp_path):
    byte = flip(sample.original[0x410:0x411])
    path = tmp_path / "plain.ips"
    path.write_bytes(b"PATCH" + bytes.fromhex("000410 0001") + byte + b"EOF")
    bn.queue_answers("get_open_filename_input", str(path))
    plugin.IMPORT_COMMANDS["ips"](sample.view)
    assert "truncate" not in info_texts()[-1]
    assert not bn.log.find("warn", "truncate")
