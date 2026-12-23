"""Binary Ninja registration for Patch Ledger: settings and plugin commands."""

from __future__ import annotations

import contextlib
import functools
import json
import os
import re
import threading
import traceback
from typing import Any, Callable, Iterator

import binaryninja as bn

from . import bn_adapter as adapter
from .core.address import resolve_from_va
from .core.errors import LedgerError, PatchLedgerError
from .core.formats import DIF, IPS, IPS32, JSON, X64DBG, IPSFormat, PatchFormat, select_module
from .core.hexutil import parse_hex_bytes
from .core.manager import PatchManager, ReconcileResult
from .core.models import MAX_GROUP_LENGTH, MAX_NOTE_LENGTH, UNMAPPED, Patch
from .core.report import MAX_CONFLICT_LINES, render_markdown, render_text

__all__ = ["register"]

TITLE = "Patch Ledger"
MENU = "Patch Ledger\\"
SETTINGS_GROUP = "patch_ledger"
SETTING_EXPORT_ENABLED_ONLY = "patch_ledger.exportEnabledOnly"
SETTING_IPS_RLE = "patch_ledger.ipsUseRle"
SETTING_APPLY_ON_IMPORT = "patch_ledger.applyOnImport"
SETTING_VERIFY_ON_IMPORT = "patch_ledger.verifyOriginalOnImport"

_UI_ONLY_SCOPES = ["SettingsProjectScope", "SettingsResourceScope"]

SETTINGS: tuple[tuple[str, dict[str, Any]], ...] = (
    (
        SETTING_EXPORT_ENABLED_ONLY,
        {
            "title": "Export Only Enabled Patches",
            "type": "boolean",
            "default": True,
            "description": "IPS, IPS32, DIF and x64dbg exports contain only enabled patches. "
            "JSON exports always contain the whole ledger.",
            "ignore": _UI_ONLY_SCOPES,
        },
    ),
    (
        SETTING_IPS_RLE,
        {
            "title": "Use RLE Records in IPS Exports",
            "type": "boolean",
            "default": True,
            "description": "Encode runs of 16 or more identical bytes as RLE records in IPS "
            "and IPS32 exports.",
            "ignore": _UI_ONLY_SCOPES,
        },
    ),
    (
        SETTING_APPLY_ON_IMPORT,
        {
            "title": "Apply Imported Patches",
            "type": "boolean",
            "default": True,
            "description": "Write imported patches to the view immediately. When off, imported "
            "patches are added to the ledger disabled.",
            "ignore": _UI_ONLY_SCOPES,
        },
    ),
    (
        SETTING_VERIFY_ON_IMPORT,
        {
            "title": "Verify Original Bytes on Import",
            "type": "boolean",
            "default": True,
            "description": "Skip imported DIF, x64dbg and JSON patches whose recorded original "
            "bytes match neither the bytes in the view nor the patched bytes.",
            "ignore": _UI_ONLY_SCOPES,
        },
    ),
)

_FORMATS: tuple[PatchFormat, ...] = (IPS, IPS32, DIF, X64DBG, JSON)
_LABELS = {"ips": "IPS", "ips32": "IPS32", "dif": "IDA DIF", "x64dbg": "x64dbg 1337", "json": "JSON"}
_FILTERS = {
    "ips": "IPS patch (*.ips)",
    "ips32": "IPS32 patch (*.ips32)",
    "dif": "IDA DIF (*.dif)",
    "x64dbg": "x64dbg patch (*.1337)",
    "json": "Patch Ledger JSON (*.json)",
}

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")

_MAX_MESSAGE = 2000
"""Most characters of a message that is logged or shown in a message box."""

_REGISTERED = False


class _Cancelled(Exception):
    """The user dismissed a prompt."""


class _Busy(Exception):
    """Another Patch Ledger operation holds the session lock."""


# ------------------------------------------------------------------- helpers


def _ui_enabled() -> bool:
    try:
        return bool(bn.core_ui_enabled())
    except Exception:
        return False


def _bounded(text: str) -> str:
    """``text`` cut to :data:`_MAX_MESSAGE` characters (with a note saying how many
    were left out), so no message can flood the log or a message box."""
    if len(text) <= _MAX_MESSAGE:
        return text
    return text[:_MAX_MESSAGE] + f"... ({len(text) - _MAX_MESSAGE} more characters)"


def _message(bv: Any, title: str, text: str, *, error: bool = False) -> None:
    """Log ``text`` and, in the UI, also show it in a message box (both bounded)."""
    text = _bounded(text)
    logger = adapter.get_logger(bv)
    if error:
        logger.log_error(text)
    else:
        logger.log_info(text)
    if _ui_enabled():
        icon = bn.MessageBoxIcon.ErrorIcon if error else bn.MessageBoxIcon.InformationIcon
        bn.show_message_box(title, text, bn.MessageBoxButtonSet.OKButtonSet, icon)


def _on_main_thread(func: Callable[[], None]) -> None:
    runner = getattr(bn, "execute_on_main_thread", None)
    if _ui_enabled() and callable(runner):
        runner(func)
    else:
        func()


def _ask_on_main_thread(func: Callable[[], Any]) -> Any:
    """Run a prompt on the main thread from a background task and return its result.

    Exceptions (such as :class:`_Cancelled`) are passed back to the caller.
    """
    outcome: list[tuple[bool, Any]] = []

    def call() -> None:
        try:
            outcome.append((True, func()))
        except BaseException as exc:  # handed back to the waiting task below
            outcome.append((False, exc))

    runner = getattr(bn, "execute_on_main_thread_and_wait", None)
    if _ui_enabled() and callable(runner):
        runner(call)
    else:
        call()
    if not outcome:
        raise _Cancelled()
    succeeded, value = outcome[0]
    if not succeeded:
        raise value
    return value


def _plural(count: int, word: str, suffix: str = "s") -> str:
    return f"{count} {word}{'' if count == 1 else suffix}"


def _setting(key: str, default: bool) -> bool:
    try:
        return bool(bn.Settings().get_bool(key))
    except Exception:
        return default


def _as_text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    return str(value)


def _ask_text(prompt: str, title: str) -> str:
    value = _as_text(bn.get_text_line_input(prompt, title))
    if value is None:
        raise _Cancelled()
    return value


def _choice_label(text: str) -> str:
    # get_choice_input encodes choices with the 'charmap' codec (Latin-1) into
    # NUL-terminated strings, so control characters become spaces.
    return _CONTROL.sub(" ", text.encode("latin-1", errors="replace").decode("latin-1"))


def _ask_choice(prompt: str, title: str, labels: list[str]) -> int:
    index = bn.get_choice_input(prompt, title, [_choice_label(label) for label in labels])
    if index is None:
        raise _Cancelled()
    index = int(index)
    if not 0 <= index < len(labels):
        raise _Cancelled()
    return index


def _ask_open(prompt: str, extension: str) -> str:
    path = _as_text(bn.get_open_filename_input(prompt, extension))
    if not path:
        raise _Cancelled()
    return path


def _ask_save(prompt: str, extension: str, default_name: str) -> str:
    path = _as_text(bn.get_save_filename_input(prompt, extension, default_name))
    if not path:
        raise _Cancelled()
    return path


def _confirm(title: str, text: str) -> bool:
    result = bn.show_message_box(
        title, text, bn.MessageBoxButtonSet.YesNoButtonSet, bn.MessageBoxIcon.QuestionIcon
    )
    return result == bn.MessageBoxButtonResult.YesButton


@contextlib.contextmanager
def _exclusive(bv: Any) -> Iterator[None]:
    lock = adapter.session_lock(bv)
    if not lock.acquire(blocking=False):
        raise _Busy()
    try:
        yield
    finally:
        lock.release()


def _command(title: str) -> Callable[[Callable[..., None]], Callable[..., None]]:
    """Wrap a command: cancelled prompts are silent, errors are logged and shown."""

    def decorate(func: Callable[..., None]) -> Callable[..., None]:
        @functools.wraps(func)
        def wrapper(bv: Any, *args: Any) -> None:
            try:
                func(bv, *args)
            except _Cancelled:
                return
            except _Busy:
                _message(
                    bv,
                    title,
                    "Another Patch Ledger operation is still running on this file. "
                    "Try again when it has finished.",
                    error=True,
                )
            except (PatchLedgerError, OSError) as exc:
                _message(bv, title, f"{title}: {exc}", error=True)
            except Exception as exc:
                adapter.get_logger(bv).log_error(f"{title} failed:\n{traceback.format_exc()}")
                _message(bv, title, f"{title} failed unexpectedly: {exc}", error=True)

        return wrapper

    return decorate


def _guard(predicate: Callable[..., bool]) -> Callable[..., bool]:
    """is_valid callbacks must never raise."""

    @functools.wraps(predicate)
    def wrapper(*args: Any) -> bool:
        try:
            return bool(predicate(*args))
        except Exception:
            return False

    return wrapper


def _synced(
    bv: Any, checkpoint: Callable[[], None] | None = None
) -> tuple[PatchManager, ReconcileResult]:
    """Load the ledger and bring it in line with the view (e.g. after an undo).

    Background tasks pass their cancellation check as ``checkpoint``.
    """
    return adapter.load_synced(bv, checkpoint=checkpoint)


def _where(patch: Patch) -> str:
    if patch.addr != UNMAPPED:
        return f"{patch.addr:#x}"
    return f"file offset {patch.file_offset:#x}"


def _describe(manager: PatchManager, patch: Patch) -> str:
    state = "enabled" if patch.enabled else "disabled"
    text = f"#{manager.index_of(patch.patch_id) + 1} {_where(patch)}, {_plural(patch.size, 'byte')}, {state}"
    if patch.group:
        text += f", group {patch.group}"
    return text


def _pick_patch(manager: PatchManager, addr: int, title: str) -> Patch:
    """The patch covering ``addr``; when several do, the user is asked on the main
    thread (this runs in a background task)."""
    hits = manager.find_at(addr)
    if not hits:
        raise LedgerError(f"no tracked patch covers {addr:#x}")
    if len(hits) == 1:
        return hits[0]
    labels = [_describe(manager, patch) for patch in hits]
    prompt = "Several patches cover this address. Choose one:"
    return hits[_ask_on_main_thread(lambda: _ask_choice(prompt, title, labels))]


def _require_patches(manager: PatchManager) -> None:
    if not len(manager):
        raise LedgerError("the ledger is empty")


# ------------------------------------------------------- background tasks


class _LedgerTask(bn.BackgroundTaskThread):
    """One command's ledger work, run in the background under the session lock.

    ``work(task)`` runs in :meth:`run`; the lock (acquired by the command) is released
    when it ends.  Errors are reported like :func:`_command` reports them, and
    results are posted to the main thread.
    """

    def __init__(
        self, bv: Any, title: str, work: Callable[[_LedgerTask], None], lock: threading.Lock
    ) -> None:
        super().__init__(initial_progress_text=f"Patch Ledger: {title}", can_cancel=True)
        self.bv = bv
        self.title = title
        self.error: str | None = None
        self._work = work
        self._lock = lock
        self._released = False
        self._release_guard = threading.Lock()
        self._percent = -1

    def _release_lock(self) -> None:
        with self._release_guard:
            if self._released:
                return
            self._released = True
        self._lock.release()

    def run(self) -> None:
        try:
            self._work(self)
        except _Cancelled:
            pass
        except adapter.Cancelled:
            adapter.get_logger(self.bv).log_info(f"{self.title} cancelled")
        except (PatchLedgerError, OSError) as exc:
            self.error = str(exc)
            self.notify(f"{self.title}: {exc}", error=True)
        except Exception as exc:
            self.error = str(exc)
            adapter.get_logger(self.bv).log_error(f"{self.title} failed:\n{traceback.format_exc()}")
            self.notify(f"{self.title} failed unexpectedly: {exc}", error=True)
        finally:
            self._release_lock()

    def is_cancelled(self) -> bool:
        return bool(self.cancelled)

    def check_cancelled(self) -> None:
        """Raise :class:`adapter.Cancelled` when the user cancelled the task."""
        if self.is_cancelled():
            raise adapter.Cancelled(f"{self.title} cancelled")

    def report_progress(self, done: int, total: int) -> None:
        percent = done * 100 // max(total, 1)
        if percent != self._percent:
            self._percent = percent
            self.progress = f"Patch Ledger: {self.title} ({percent}%)"

    def notify(self, text: str, *, error: bool = False) -> None:
        _on_main_thread(lambda: _message(self.bv, self.title, text, error=error))


def _launch(bv: Any, create: Callable[[threading.Lock], Any]) -> None:
    """Acquire the session lock without waiting and start the task ``create`` makes;
    the task releases the lock when it ends."""
    lock = adapter.session_lock(bv)
    if not lock.acquire(blocking=False):
        raise _Busy()
    task: Any = None
    try:
        task = create(lock)
        task.start()
    except BaseException:
        if task is None:
            lock.release()
        else:
            task._release_lock()
        raise


def _in_background(bv: Any, title: str, work: Callable[[_LedgerTask], None]) -> None:
    _launch(bv, lambda lock: _LedgerTask(bv, title, work, lock))


# ------------------------------------------------------------------ commands


@_command("Show Ledger")
def show_ledger(bv: Any) -> None:
    def work(task: _LedgerTask) -> None:
        manager, sync = _synced(bv, task.check_cancelled)
        task.check_cancelled()
        patches = list(manager)
        title = f"{TITLE}: {adapter.default_module_name(bv)}"
        conflicts = manager.detect_conflicts(limit=MAX_CONFLICT_LINES + 1)
        if len(conflicts) > MAX_CONFLICT_LINES:
            adapter.get_logger(bv).log_warn(
                f"at least {len(conflicts)} overlapping patch pairs; the report lists the "
                f"first {MAX_CONFLICT_LINES}"
            )
        options: dict[str, Any] = {
            "title": title,
            "drifted": set(sync.drifted),
            "unreadable": set(sync.unreadable),
            "conflicts": conflicts,
        }
        markdown = render_markdown(patches, links=True, **options)
        text = render_text(patches, **options)
        # The view-bound report resolves the binaryninja://?expr= links against bv;
        # the module-level show_markdown_report has no view to navigate in.
        _on_main_thread(lambda: bv.show_markdown_report(title, markdown, text))

    _in_background(bv, "Show Ledger", work)


class _ScanTask(bn.BackgroundTaskThread):
    """Background comparison of the view's file data with a file on disk."""

    TITLE = "Scan for Untracked Patches"

    def __init__(self, bv: Any, path: str, lock: threading.Lock) -> None:
        super().__init__(initial_progress_text="Patch Ledger: scanning for untracked patches", can_cancel=True)
        self.bv = bv
        self.path = path
        self.found: list[Patch] | None = None
        self.error: str | None = None
        self._lock = lock
        self._released = False
        self._release_guard = threading.Lock()

    def _release_lock(self) -> None:
        with self._release_guard:
            if self._released:
                return
            self._released = True
        self._lock.release()

    def run(self) -> None:
        try:
            self._scan()
        except adapter.ScanCancelled:
            adapter.get_logger(self.bv).log_info("scan cancelled")
        except (PatchLedgerError, OSError) as exc:
            self.error = str(exc)
            self._notify(f"{self.TITLE}: {exc}", error=True)
        except Exception as exc:
            self.error = str(exc)
            adapter.get_logger(self.bv).log_error(f"scan failed:\n{traceback.format_exc()}")
            self._notify(f"{self.TITLE} failed unexpectedly: {exc}", error=True)
        finally:
            self._release_lock()

    def _check_cancelled(self) -> None:
        """Raise :class:`adapter.ScanCancelled` when the user cancelled the scan."""
        if self.cancelled:
            raise adapter.ScanCancelled("scan cancelled")

    def _scan(self) -> None:
        manager, _ = _synced(self.bv, self._check_cancelled)
        found = adapter.scan_view(
            self.bv,
            manager,
            self.path,
            progress=self._report_progress,
            is_cancelled=lambda: bool(self.cancelled),
        )
        if found:
            manager.check_cluster_size(found)
            manager.add_many(found)
            adapter.save_ledger(self.bv, manager)
        self.found = found
        total = sum(patch.size for patch in found)
        text = (
            f"Found {_plural(len(found), 'untracked patch', 'es')} ({_plural(total, 'byte')}) "
            f"compared with {os.path.basename(self.path)}."
        )
        if found:
            text += " They were added to the ledger."
        self._notify(text)

    def _report_progress(self, done: int, total: int) -> None:
        self.progress = f"Patch Ledger: scanning ({done * 100 // max(total, 1)}%)"

    def _notify(self, text: str, *, error: bool = False) -> None:
        _on_main_thread(lambda: _message(self.bv, self.TITLE, text, error=error))


def _start_scan(bv: Any, path: str) -> None:
    _launch(bv, lambda lock: _ScanTask(bv, path, lock))


@_command("Scan for Untracked Patches")
def scan_for_patches(bv: Any) -> None:
    path = adapter.original_file_path(bv)
    # The path comes from the analysis database, which may have been made elsewhere.
    if path is not None and _ui_enabled() and not _confirm("Patch Ledger: Scan", f"Compare with {path}?"):
        path = None
    if path is None:
        path = _ask_open("Select the unmodified original file", "All Files (*)")
    _start_scan(bv, path)


@_command("Scan Against File")
def scan_against_file(bv: Any) -> None:
    _start_scan(bv, _ask_open("Select the unmodified file to compare with", "All Files (*)"))


@_command("Patch Bytes")
def patch_bytes_here(bv: Any, addr: int) -> None:
    text = _ask_text(
        f"Bytes to write at {addr:#x} (hex, for example 90 90 or EB05):", "Patch Ledger: Patch Bytes"
    )
    data = parse_hex_bytes(text)

    def work(task: _LedgerTask) -> None:
        manager, _ = _synced(bv, task.check_cancelled)
        original = bytes(bv.read(addr, len(data)) or b"")
        if len(original) != len(data):
            raise LedgerError(f"{_plural(len(data), 'byte')} at {addr:#x} cannot be read")
        if original == data:
            raise LedgerError(f"the bytes at {addr:#x} already have these values")
        pieces = resolve_from_va([Patch(addr, UNMAPPED, original, data)], adapter.segments_of(bv))
        manager.check_cluster_size(pieces)
        task.check_cancelled()
        adapter.commit(bv, manager, manager.add_many(pieces))
        adapter.get_logger(bv).log_info(f"patched {_plural(len(data), 'byte')} at {addr:#x}")

    _in_background(bv, "Patch Bytes", work)


@_command("Toggle Patch")
def toggle_patch_here(bv: Any, addr: int) -> None:
    def work(task: _LedgerTask) -> None:
        manager, _ = _synced(bv, task.check_cancelled)
        patch = _pick_patch(manager, addr, "Patch Ledger: Toggle Patch")
        task.check_cancelled()
        adapter.commit(bv, manager, manager.toggle(patch.patch_id))
        state = "enabled" if patch.enabled else "disabled"
        adapter.get_logger(bv).log_info(f"{state} the patch at {_where(patch)}")

    _in_background(bv, "Toggle Patch", work)


@_command("Revert Patch")
def revert_patch_here(bv: Any, addr: int) -> None:
    def work(task: _LedgerTask) -> None:
        manager, _ = _synced(bv, task.check_cancelled)
        patch = _pick_patch(manager, addr, "Patch Ledger: Revert Patch")
        task.check_cancelled()
        adapter.commit(bv, manager, manager.revert(patch.patch_id))
        adapter.get_logger(bv).log_info(f"reverted the patch at {_where(patch)}")

    _in_background(bv, "Revert Patch", work)


@_command("Forget Patch")
def forget_patch_here(bv: Any, addr: int) -> None:
    def work(task: _LedgerTask) -> None:
        manager, _ = _synced(bv, task.check_cancelled)
        patch = _pick_patch(manager, addr, "Patch Ledger: Forget Patch")
        task.check_cancelled()
        manager.remove(patch.patch_id)
        adapter.save_ledger(bv, manager)
        adapter.get_logger(bv).log_info(f"stopped tracking the patch at {_where(patch)}")

    _in_background(bv, "Forget Patch", work)


@_command("Set Group")
def set_group_here(bv: Any, addr: int) -> None:
    def work(task: _LedgerTask) -> None:
        manager, _ = _synced(bv, task.check_cancelled)
        patch = _pick_patch(manager, addr, "Patch Ledger: Set Group")
        group = _ask_on_main_thread(
            lambda: _ask_text(
                "Group name (leave empty to remove the patch from its group):", "Patch Ledger: Set Group"
            )
        ).strip()
        if len(group) > MAX_GROUP_LENGTH:
            raise LedgerError(f"group names are limited to {MAX_GROUP_LENGTH} characters")
        task.check_cancelled()
        manager.set_group(patch.patch_id, group)
        adapter.save_ledger(bv, manager)

    _in_background(bv, "Set Group", work)


@_command("Set Note")
def set_note_here(bv: Any, addr: int) -> None:
    def work(task: _LedgerTask) -> None:
        manager, _ = _synced(bv, task.check_cancelled)
        patch = _pick_patch(manager, addr, "Patch Ledger: Set Note")
        note = _ask_on_main_thread(
            lambda: _ask_text("Note for this patch (leave empty to clear it):", "Patch Ledger: Set Note")
        )
        note = note.strip()
        if len(note) > MAX_NOTE_LENGTH:
            raise LedgerError(f"notes are limited to {MAX_NOTE_LENGTH} characters")
        task.check_cancelled()
        manager.set_note(patch.patch_id, note)
        adapter.save_ledger(bv, manager)

    _in_background(bv, "Set Note", work)


@_command("Toggle Group")
def toggle_group(bv: Any) -> None:
    def work(task: _LedgerTask) -> None:
        manager, _ = _synced(bv, task.check_cancelled)
        groups = manager.groups
        if not groups:
            raise LedgerError("no patch has a group yet (use 'Set Group for Patch Here...')")
        names = list(groups)
        labels = []
        for name in names:
            members = [manager.get(patch_id) for patch_id in groups[name]]
            enabled = sum(1 for patch in members if patch.enabled)
            state = "enabled" if enabled == len(members) else "disabled" if not enabled else "mixed"
            labels.append(f"{name} ({_plural(len(members), 'patch', 'es')}, {state})")
        index = _ask_on_main_thread(
            lambda: _ask_choice("Group to toggle:", "Patch Ledger: Toggle Group", labels)
        )
        name = names[index]
        task.check_cancelled()
        adapter.commit(bv, manager, manager.toggle_group(name))
        adapter.get_logger(bv).log_info(f"toggled group {name!r}")

    _in_background(bv, "Toggle Group", work)


def _set_all(bv: Any, enabled: bool) -> None:
    def work(task: _LedgerTask) -> None:
        manager, _ = _synced(bv, task.check_cancelled)
        _require_patches(manager)
        task.check_cancelled()
        adapter.commit(bv, manager, manager.set_all(enabled))
        adapter.get_logger(bv).log_info(f"{'enabled' if enabled else 'disabled'} all patches")

    _in_background(bv, "Enable All Patches" if enabled else "Disable All Patches", work)


@_command("Enable All Patches")
def enable_all(bv: Any) -> None:
    _set_all(bv, True)


@_command("Disable All Patches")
def disable_all(bv: Any) -> None:
    _set_all(bv, False)


@_command("Revert All Patches")
def revert_all(bv: Any) -> None:
    def work(task: _LedgerTask) -> None:
        manager, _ = _synced(bv, task.check_cancelled)
        _require_patches(manager)
        question = (
            f"Restore the original bytes of all {_plural(len(manager), 'patch', 'es')} "
            "and clear the ledger?"
        )
        if not _ask_on_main_thread(lambda: _confirm("Patch Ledger: Revert All Patches", question)):
            raise _Cancelled()
        task.check_cancelled()
        adapter.commit(bv, manager, manager.revert_all())
        adapter.get_logger(bv).log_info("reverted all patches")

    _in_background(bv, "Revert All Patches", work)


def _export_command(fmt: PatchFormat) -> Callable[[Any], None]:
    label = _LABELS[fmt.name]
    title = f"Export {label}"

    @_command(title)
    def export(bv: Any) -> None:
        default_name = os.path.splitext(adapter.default_module_name(bv))[0] + fmt.extension
        path = _ask_save(f"Export patches as {label}", _FILTERS[fmt.name], default_name)
        enabled_only = _setting(SETTING_EXPORT_ENABLED_ONLY, True)
        rle = _setting(SETTING_IPS_RLE, True)

        def work(task: _LedgerTask) -> None:
            manager, _ = _synced(bv, task.check_cancelled)
            _require_patches(manager)
            task.check_cancelled()
            summary = adapter.export_patches(bv, manager, fmt, path, enabled_only=enabled_only, rle=rle)
            text = f"Exported {_plural(summary.exported, 'patch', 'es')} to {summary.path}."
            if summary.skipped:
                text += (
                    f" {_plural(summary.skipped, 'patch', 'es')} skipped because {label} cannot "
                    "represent them (missing file offset, address or original bytes)."
                )
            if summary.exceeds_import_limits:
                text += " Patch Ledger cannot import this file back (it exceeds the import limits)."
            task.notify(text)

        _in_background(bv, title, work)

    export.__name__ = f"export_{fmt.name}"
    return export


def _choose_module(bv: Any, names: list[str]) -> str | None:
    if not names:
        return None
    if len(names) == 1:
        return names[0]
    wanted = adapter.default_module_name(bv).lower()
    matches = [name for name in names if name.lower() == wanted]
    if len(matches) == 1:
        return matches[0]
    index = _ask_choice(
        "The file contains patches for several modules. Import which one?",
        "Patch Ledger: Import x64dbg 1337",
        names,
    )
    return names[index]


def _read_patches(bv: Any, fmt: PatchFormat, path: str) -> tuple[list[Patch], int | None]:
    """Read and parse a patch file (x64dbg files are parsed once; the module is asked
    for on the main thread when the choice is not obvious).

    Returns the patches and, for IPS and IPS32, the output size the file's truncation
    suffix asks for (``None`` when there is none or the format has no such suffix)."""
    data = adapter.read_patch_file(path)
    if isinstance(fmt, IPSFormat):
        return fmt.loads_with_truncation(data)
    if fmt.name != "x64dbg":
        return fmt.loads(data), None
    modules = X64DBG.loads_modules(data)
    module = _ask_on_main_thread(lambda: _choose_module(bv, list(modules)))
    return X64DBG.rebase(select_module(modules, module), adapter.image_base_of(bv)), None


def _truncation_notice(label: str, truncation: int) -> str:
    return (
        f"The {label} file asks to truncate the output to {truncation:#x} ({truncation}) bytes; "
        "Patch Ledger does not change the file size, so this request was ignored."
    )


def _import_command(fmt: PatchFormat) -> Callable[[Any], None]:
    label = _LABELS[fmt.name]
    title = f"Import {label}"

    @_command(title)
    def do_import(bv: Any) -> None:
        path = _ask_open(f"Import a {label} patch file", f"{_FILTERS[fmt.name]};;All Files (*)")
        apply = _setting(SETTING_APPLY_ON_IMPORT, True)
        verify_original = _setting(SETTING_VERIFY_ON_IMPORT, True)

        def work(task: _LedgerTask) -> None:
            patches, truncation = _read_patches(bv, fmt, path)
            if truncation is not None:
                adapter.get_logger(bv).log_warn(_truncation_notice(label, truncation))
            if not patches:
                raise LedgerError(f"{os.path.basename(path)} contains no patches")
            task.check_cancelled()
            manager, _ = _synced(bv, task.check_cancelled)
            summary = adapter.import_patches(
                bv,
                manager,
                patches,
                apply=apply,
                verify_original=verify_original,
                progress=task.report_progress,
                is_cancelled=task.is_cancelled,
            )
            lines = [
                f"Imported {_plural(len(summary.added), 'patch', 'es')} from {os.path.basename(path)} "
                f"({summary.written} written, {summary.already_applied} already present)."
            ]
            if summary.duplicates:
                lines.append(f"{_plural(summary.duplicates, 'duplicate')} of tracked patches skipped.")
            if summary.mismatched:
                lines.append(
                    f"{_plural(len(summary.mismatched), 'patch', 'es')} skipped because the recorded "
                    "original bytes do not match the view."
                )
            if summary.unreadable:
                lines.append(
                    f"{_plural(len(summary.unreadable), 'patch', 'es')} skipped because the bytes "
                    "could not be read."
                )
            if summary.original_unknown:
                lines.append(
                    f"{_plural(len(summary.original_unknown), 'patch', 'es')} already present "
                    "without recorded original bytes; their original bytes are unknown, so they "
                    "cannot be disabled or reverted."
                )
            if truncation is not None:
                lines.append(_truncation_notice(label, truncation))
            task.notify("\n".join(lines))

        _in_background(bv, title, work)

    do_import.__name__ = f"import_{fmt.name}"
    return do_import


EXPORT_COMMANDS = {fmt.name: _export_command(fmt) for fmt in _FORMATS}
IMPORT_COMMANDS = {fmt.name: _import_command(fmt) for fmt in _FORMATS}


# ------------------------------------------------------------------ validity


@_guard
def _has_patches(bv: Any) -> bool:
    summary = adapter.peek_summary(bv)
    return summary is not None and summary.count > 0


@_guard
def _has_patch_at(bv: Any, addr: int) -> bool:
    summary = adapter.peek_summary(bv)
    return summary is not None and summary.covers(addr)


@_guard
def _has_groups(bv: Any) -> bool:
    summary = adapter.peek_summary(bv)
    return summary is not None and summary.has_groups


# -------------------------------------------------------------- registration


def command_table() -> list[tuple[str, str, str, Callable[..., None], Callable[..., bool] | None]]:
    """``(kind, name, description, action, is_valid)`` for every command."""
    table: list[tuple[str, str, str, Callable[..., None], Callable[..., bool] | None]] = [
        ("global", MENU + "Show Ledger", "Show tracked patches, their state and conflicts", show_ledger, None),
        (
            "global",
            MENU + "Scan for Untracked Patches",
            "Compare the file data with the original file on disk and record the differences",
            scan_for_patches,
            None,
        ),
        (
            "global",
            MENU + "Scan Against File...",
            "Compare the file data with a chosen unmodified file and record the differences",
            scan_against_file,
            None,
        ),
        (
            "address",
            MENU + "Patch Bytes Here...",
            "Write hex bytes at this address and record them as a patch",
            patch_bytes_here,
            None,
        ),
        ("address", MENU + "Toggle Patch Here", "Enable or disable the patch at this address", toggle_patch_here, _has_patch_at),
        (
            "address",
            MENU + "Revert Patch Here",
            "Restore the original bytes of the patch at this address and stop tracking it",
            revert_patch_here,
            _has_patch_at,
        ),
        (
            "address",
            MENU + "Forget Patch Here",
            "Stop tracking the patch at this address without changing any bytes",
            forget_patch_here,
            _has_patch_at,
        ),
        ("address", MENU + "Set Group for Patch Here...", "Put the patch at this address in a group", set_group_here, _has_patch_at),
        ("address", MENU + "Set Note for Patch Here...", "Attach a note to the patch at this address", set_note_here, _has_patch_at),
        ("global", MENU + "Toggle Group...", "Enable or disable every patch of a group", toggle_group, _has_groups),
        ("global", MENU + "Enable All Patches", "Apply every tracked patch", enable_all, _has_patches),
        ("global", MENU + "Disable All Patches", "Restore the original bytes of every tracked patch", disable_all, _has_patches),
        (
            "global",
            MENU + "Revert All Patches...",
            "Restore all original bytes and clear the ledger",
            revert_all,
            _has_patches,
        ),
    ]
    for fmt in _FORMATS:
        label = _LABELS[fmt.name]
        table.append(
            (
                "global",
                f"{MENU}Export\\{label}...",
                f"Export the ledger as {label}",
                EXPORT_COMMANDS[fmt.name],
                _has_patches,
            )
        )
    for fmt in _FORMATS:
        label = _LABELS[fmt.name]
        table.append(
            (
                "global",
                f"{MENU}Import\\{label}...",
                f"Import a {label} patch file into the ledger",
                IMPORT_COMMANDS[fmt.name],
                None,
            )
        )
    return table


def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(SETTINGS_GROUP, TITLE)
    for key, properties in SETTINGS:
        # Registering a key again (after a reload) fails although the setting exists.
        if not settings.register_setting(key, json.dumps(properties)) and not settings.contains(key):
            adapter.get_logger().log_warn(f"could not register setting {key}")


def register() -> bool:
    """Register settings and commands once; later calls do nothing and return False."""
    global _REGISTERED
    if _REGISTERED:
        return False
    _REGISTERED = True
    _register_settings()
    for kind, name, description, action, is_valid in command_table():
        if kind == "address":
            bn.PluginCommand.register_for_address(name, description, action, is_valid)
        else:
            bn.PluginCommand.register(name, description, action, is_valid)
    return True
