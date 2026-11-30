"""Plugin commands driven through the fake Binary Ninja UI."""

from __future__ import annotations

import os

import binaryninja as bn
import pytest

from patch_ledger import bn_adapter as adapter
from patch_ledger import plugin
from patch_ledger.core.formats import DIF, FORMATS, IPS, JSON, X64DBG
from patch_ledger.core.models import UNMAPPED, Patch

RAW_SIZE = 0x1800


@pytest.fixture(autouse=True)
def _settings():
    plugin._register_settings()


def flip(data: bytes) -> bytes:
    return bytes(byte ^ 0xFF for byte in data)


def ledger(sample):
    return list(adapter.load_ledger(sample.view))


def patch_here(sample, addr: int, data: bytes) -> None:
    bn.queue_answers("get_text_line_input", data.hex(" "))
    plugin.patch_bytes_here(sample.view, addr)


def error_texts() -> list[str]:
    return [box["text"] for box in bn.message_boxes if box["icon"] == bn.MessageBoxIcon.ErrorIcon]


def info_texts() -> list[str]:
    return [box["text"] for box in bn.message_boxes if box["icon"] == bn.MessageBoxIcon.InformationIcon]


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
        bn.queue_answers("get_text_line_input", "日本語")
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
    plugin.scan_for_patches(sample.view)
    assert "failed unexpectedly: kaboom" in error_texts()[-1]
    assert bn.log.find("error", "Traceback")
    assert adapter.session_lock(sample.view).acquire(blocking=False)
    adapter.session_lock(sample.view).release()


def test_scan_can_be_cancelled(sample, monkeypatch):
    monkeypatch.setattr(adapter, "SCAN_CHUNK", 0x100)
    bn.BackgroundTaskThread.cancel_after_updates = 2
    sample.raw.write(0x1700, flip(sample.original[0x1700:0x1701]))
    plugin.scan_for_patches(sample.view)
    (task,) = bn.BackgroundTaskThread.started
    assert task.cancelled and task.found is None and task.error is None
    assert ledger(sample) == [] and not bn.message_boxes
    assert bn.log.find("info", "scan cancelled")
    assert adapter.session_lock(sample.view).acquire(blocking=False)
    adapter.session_lock(sample.view).release()


def test_scan_task_start_failure_releases_the_lock(sample, monkeypatch):
    def refuse(self):
        raise RuntimeError("no threads")

    monkeypatch.setattr(plugin._ScanTask, "start", refuse)
    plugin.scan_for_patches(sample.view)
    assert "failed unexpectedly: no threads" in error_texts()[-1]
    lock = adapter.session_lock(sample.view)
    assert lock.acquire(blocking=False)
    lock.release()

    def broken_init(self, *args, **kwargs):
        raise RuntimeError("no task")

    monkeypatch.setattr(plugin._ScanTask, "__init__", broken_init)
    plugin.scan_for_patches(sample.view)
    assert lock.acquire(blocking=False)
    lock.release()


# ------------------------------------------------------------- robustness


def test_busy_session(sample):
    patch_here(sample, 0x401010, b"\x90")
    lock = adapter.session_lock(sample.view)
    lock.acquire()
    try:
        plugin.toggle_patch_here(sample.view, 0x401010)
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


def test_text_helpers():
    assert plugin._as_text(None) is None
    assert plugin._as_text(b"caf\xc3\xa9") == "café"
    assert plugin._as_text(b"\xff") == "�"
    assert plugin._as_text(5) == "5"
    assert plugin._choice_label("日本 abc") == "?? abc"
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
