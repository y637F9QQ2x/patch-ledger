"""A small, inspectable stand-in for the Binary Ninja Python API.

Only the parts used by Patch Ledger are modelled.  Signatures follow the real API
(``binaryninja`` 6.x): e.g. ``get_text_line_input`` returns ``bytes`` and
``get_choice_input`` encodes its choices with the ``charmap`` codec, like the real
functions do.  Everything records what happened so tests can assert on it.
"""

from __future__ import annotations

import contextlib
import enum
import itertools
import json
import uuid
from typing import Any, Callable, Iterator

from . import log
from .log import log_alert, log_debug, log_error, log_info, log_warn

__all__ = [
    "BackgroundTask",
    "BackgroundTaskThread",
    "BinaryView",
    "FakeBinaryView",
    "FakeFileMetadata",
    "FakeSegment",
    "FileMetadata",
    "LogLevel",
    "MessageBoxButtonResult",
    "MessageBoxButtonSet",
    "MessageBoxIcon",
    "ModificationStatus",
    "PluginCommand",
    "RelocationWriteException",
    "Segment",
    "Settings",
    "SettingsScope",
    "core_ui_enabled",
    "execute_on_main_thread",
    "execute_on_main_thread_and_wait",
    "get_choice_input",
    "get_open_filename_input",
    "get_save_filename_input",
    "get_text_line_input",
    "is_main_thread",
    "log",
    "log_alert",
    "log_debug",
    "log_error",
    "log_info",
    "log_warn",
    "queue_answers",
    "reset",
    "set_ui_enabled",
    "show_markdown_report",
    "show_message_box",
    "show_plain_text_report",
]

FAKE = True


# --------------------------------------------------------------------- enums


class LogLevel(enum.IntEnum):
    DebugLog = 0
    InfoLog = 1
    WarningLog = 2
    ErrorLog = 3
    AlertLog = 4


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


class ModificationStatus(enum.IntEnum):
    Original = 0
    Changed = 1
    Inserted = 2


class SettingsScope(enum.IntFlag):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


class RelocationWriteException(Exception):
    pass


# ------------------------------------------------------------------- UI state

_ui_enabled = True


def core_ui_enabled() -> bool:
    return _ui_enabled


def set_ui_enabled(value: bool) -> None:
    global _ui_enabled
    _ui_enabled = bool(value)


def execute_on_main_thread(func: Callable[[], Any]) -> None:
    func()


def execute_on_main_thread_and_wait(func: Callable[[], Any]) -> None:
    func()


def is_main_thread() -> bool:
    return True


# ------------------------------------------------------------- PluginCommand


class PluginCommand:
    """Records registrations in ``PluginCommand.registered``."""

    registered: list[dict[str, Any]] = []

    @classmethod
    def _record(
        cls,
        kind: str,
        name: str,
        description: str,
        action: Callable[..., Any],
        is_valid: Callable[..., bool] | None,
    ) -> None:
        if not isinstance(name, str) or not name:
            raise TypeError("name must be a non-empty str")
        if not isinstance(description, str):
            raise TypeError("description must be a str")
        if not callable(action):
            raise TypeError("action must be callable")
        if is_valid is not None and not callable(is_valid):
            raise TypeError("is_valid must be callable or None")
        cls.registered.append(
            {"kind": kind, "name": name, "description": description, "action": action, "is_valid": is_valid}
        )

    @classmethod
    def register(cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None) -> None:
        cls._record("global", name, description, action, is_valid)

    @classmethod
    def register_for_address(
        cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None
    ) -> None:
        cls._record("address", name, description, action, is_valid)

    @classmethod
    def register_for_range(
        cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None
    ) -> None:
        cls._record("range", name, description, action, is_valid)

    @classmethod
    def register_for_function(
        cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None
    ) -> None:
        cls._record("function", name, description, action, is_valid)

    @classmethod
    def names(cls) -> list[str]:
        return [entry["name"] for entry in cls.registered]

    @classmethod
    def find(cls, name: str) -> dict[str, Any]:
        for entry in cls.registered:
            if entry["name"] == name:
                return entry
        raise KeyError(name)

    @classmethod
    def reset(cls) -> None:
        cls.registered.clear()


# ------------------------------------------------------------------ Settings


class Settings:
    """Dict-backed settings shared by every instance (like the default schema)."""

    groups: dict[str, str] = {}
    schema: dict[str, dict[str, Any]] = {}
    values: dict[str, Any] = {}
    _types = {"array", "boolean", "number", "string", "object"}

    def __init__(self, instance_id: str | None = None) -> None:
        self.instance_id = instance_id or "default"

    def register_group(self, group: str, title: str) -> bool:
        if not isinstance(group, str) or not group or not isinstance(title, str):
            return False
        Settings.groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        if not isinstance(key, str) or "." not in key or key in Settings.schema:
            return False
        if key.split(".", 1)[0] not in Settings.groups:
            return False
        try:
            parsed = json.loads(properties)
        except (TypeError, ValueError):
            return False
        if not isinstance(parsed, dict):
            return False
        if not all(isinstance(parsed.get(field), str) for field in ("title", "type", "description")):
            return False
        if parsed["type"] not in self._types:
            return False
        Settings.schema[key] = parsed
        return True

    def contains(self, key: str) -> bool:
        return key in Settings.schema

    def _get(self, key: str, fallback: Any) -> Any:
        if key in Settings.values:
            return Settings.values[key]
        if key in Settings.schema:
            return Settings.schema[key].get("default", fallback)
        return fallback

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._get(key, False))

    def get_string(self, key: str, resource: Any = None) -> str:
        return str(self._get(key, ""))

    def get_integer(self, key: str, resource: Any = None) -> int:
        return int(self._get(key, 0))

    def set_bool(
        self, key: str, value: bool, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope
    ) -> bool:
        if key not in Settings.schema:
            return False
        Settings.values[key] = bool(value)
        return True

    @classmethod
    def reset(cls) -> None:
        cls.groups.clear()
        cls.schema.clear()
        cls.values.clear()


# ----------------------------------------------------------- background tasks


class BackgroundTask:
    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        self._progress_text = initial_progress_text
        self.progress_history = [initial_progress_text]
        self.can_cancel = can_cancel
        self._cancelled = False
        self.finished = False

    @property
    def progress(self) -> str:
        return self._progress_text

    @progress.setter
    def progress(self, value: str) -> None:
        self._progress_text = str(value)
        self.progress_history.append(self._progress_text)
        limit = BackgroundTaskThread.cancel_after_updates
        if limit is not None and len(self.progress_history) - 1 >= limit:
            self._cancelled = True

    @property
    def cancelled(self) -> bool:
        return self._cancelled

    @cancelled.setter
    def cancelled(self, value: bool) -> None:
        if value:
            self._cancelled = True

    def cancel(self) -> None:
        self._cancelled = True

    def finish(self) -> None:
        self.finished = True


class BackgroundTaskThread(BackgroundTask):
    """``start()`` runs ``run()`` synchronously so tests stay deterministic."""

    started: list[BackgroundTaskThread] = []
    cancel_after_updates: int | None = None
    """Test hook: mark tasks cancelled after this many progress updates."""

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        BackgroundTask.__init__(self, initial_progress_text, can_cancel)

    def run(self) -> None:
        pass

    def start(self) -> None:
        BackgroundTaskThread.started.append(self)
        try:
            self.run()
        finally:
            self.finish()

    def join(self, timeout: float | None = None) -> None:
        pass


# --------------------------------------------------------------- interaction

_answers: dict[str, list[Any]] = {}
interaction_calls: list[tuple[str, tuple[Any, ...]]] = []
reports: list[dict[str, Any]] = []
message_boxes: list[dict[str, Any]] = []


def queue_answers(function_name: str, *values: Any) -> None:
    """Script the next return values of an interaction function."""
    _answers.setdefault(function_name, []).extend(values)


def _answer(function_name: str, default: Any = None) -> Any:
    queue = _answers.get(function_name)
    if queue:
        return queue.pop(0)
    return default


def get_text_line_input(prompt: str, title: str) -> bytes | None:
    interaction_calls.append(("get_text_line_input", (prompt, title)))
    value = _answer("get_text_line_input")
    if isinstance(value, str):
        return value.encode("utf-8")  # the real API returns bytes
    return value


def get_choice_input(prompt: str, title: str, choices: list[str]) -> int | None:
    for choice in choices:
        str(choice).encode("charmap")  # the real API does this and raises the same way
    interaction_calls.append(("get_choice_input", (prompt, title, list(choices))))
    return _answer("get_choice_input")


def get_open_filename_input(prompt: str, ext: str = "") -> str | None:
    interaction_calls.append(("get_open_filename_input", (prompt, ext)))
    return _answer("get_open_filename_input")


def get_save_filename_input(prompt: str, ext: str = "", default_name: str = "") -> str | None:
    interaction_calls.append(("get_save_filename_input", (prompt, ext, default_name)))
    return _answer("get_save_filename_input")


def show_message_box(
    title: str,
    text: str,
    buttons: MessageBoxButtonSet = MessageBoxButtonSet.OKButtonSet,
    icon: MessageBoxIcon = MessageBoxIcon.InformationIcon,
) -> MessageBoxButtonResult:
    message_boxes.append({"title": title, "text": text, "buttons": buttons, "icon": icon})
    if buttons == MessageBoxButtonSet.OKButtonSet:
        default = MessageBoxButtonResult.OKButton
    else:
        default = MessageBoxButtonResult.NoButton
    return _answer("show_message_box", default)


def show_markdown_report(title: str, contents: str, plaintext: str = "") -> None:
    reports.append(
        {"kind": "markdown", "title": title, "contents": contents, "plaintext": plaintext, "view": None}
    )


def show_plain_text_report(title: str, contents: str) -> None:
    reports.append({"kind": "text", "title": title, "contents": contents, "plaintext": contents})


# ------------------------------------------------------------- binary views


class FakeSegment:
    """Mirror of ``binaryninja.Segment`` (start/end/length/data_offset/data_length)."""

    def __init__(
        self,
        start: int,
        length: int,
        data_offset: int = 0,
        data_length: int | None = None,
        *,
        readable: bool = True,
        writable: bool = False,
        executable: bool = False,
    ) -> None:
        self.start = start
        self.length = length
        self.end = start + length
        self.data_offset = data_offset
        self.data_length = length if data_length is None else data_length
        self.data_end = data_offset + self.data_length
        self.readable = readable
        self.writable = writable
        self.executable = executable

    def __contains__(self, addr: int) -> bool:
        return self.start <= addr < self.end

    def __repr__(self) -> str:
        return f"<segment: {self.start:#x}-{self.end:#x}>"


class FakeFileMetadata:
    """File metadata with a working undo journal (``undo()``/``redo()`` included)."""

    _sessions = itertools.count(1)

    def __init__(self, filename: str = "", original_filename: str | None = None) -> None:
        self.filename = filename
        self.original_filename = filename if original_filename is None else original_filename
        self.session_id = next(FakeFileMetadata._sessions)
        self.project_file: Any = None
        self.raw: FakeBinaryView | None = None
        self.views: list[FakeBinaryView] = []
        self.undo_stack: list[list[tuple[FakeBinaryView, int, bytes]]] = []
        self.redo_stack: list[list[tuple[FakeBinaryView, int, bytes]]] = []
        self.events: list[tuple[str, str]] = []
        self._journal: list[tuple[FakeBinaryView, int, bytes]] | None = None
        self._journal_id: str | None = None

    def _record(self, view: FakeBinaryView, offset: int, old: bytes) -> None:
        if self._journal is not None:
            self._journal.append((view, offset, old))
        else:
            self.undo_stack.append([(view, offset, old)])
            self.redo_stack.clear()

    def _check(self, state: str | None) -> None:
        if self._journal is None:
            raise RuntimeError("no undo actions in progress")
        if state is not None and state != self._journal_id:
            raise ValueError("unknown undo state")

    def begin_undo_actions(self, anonymous_allowed: bool = True) -> str:
        if self._journal is not None:
            raise RuntimeError("the fake does not support nested undo actions")
        self._journal = []
        self._journal_id = uuid.uuid4().hex
        self.events.append(("begin", self._journal_id))
        return self._journal_id

    def commit_undo_actions(self, id: str | None = None) -> None:
        self._check(id)
        assert self._journal is not None and self._journal_id is not None
        if self._journal:
            self.undo_stack.append(self._journal)
            self.redo_stack.clear()
        self.events.append(("commit", self._journal_id))
        self._journal = None
        self._journal_id = None

    def revert_undo_actions(self, id: str | None = None) -> None:
        self._check(id)
        assert self._journal is not None and self._journal_id is not None
        for view, offset, old in reversed(self._journal):
            view._store(offset, old)
        self.events.append(("revert", self._journal_id))
        self._journal = None
        self._journal_id = None

    def forget_undo_actions(self, id: str | None = None) -> None:
        self._check(id)
        self._journal = None
        self._journal_id = None

    @contextlib.contextmanager
    def undoable_transaction(self) -> Iterator[str]:
        state = self.begin_undo_actions(False)
        try:
            yield state
            self.commit_undo_actions(state)
        except Exception:
            self.revert_undo_actions(state)
            raise

    def undo(self) -> bool:
        if not self.undo_stack:
            return False
        entry = self.undo_stack.pop()
        redo = []
        for view, offset, old in reversed(entry):
            redo.append((view, offset, view._load(offset, len(old))))
            view._store(offset, old)
        self.redo_stack.append(list(reversed(redo)))
        return True

    def redo(self) -> bool:
        if not self.redo_stack:
            return False
        entry = self.redo_stack.pop()
        undo = []
        for view, offset, new in entry:
            undo.append((view, offset, view._load(offset, len(new))))
            view._store(offset, new)
        self.undo_stack.append(undo)
        return True


class FakeBinaryView:
    """Bytearray-backed view.

    Without ``parent`` it behaves like the Raw view (address == offset).  With a
    ``parent`` and ``segments`` it maps virtual addresses onto the parent's data the
    way Binary Ninja segments do (``data_offset``/``data_length``; the rest of a
    segment reads as zeros and cannot be written).
    """

    def __init__(
        self,
        data: bytes = b"",
        *,
        file: FakeFileMetadata | None = None,
        parent: FakeBinaryView | None = None,
        segments: Any = (),
        view_type: str | None = None,
        image_base: int | None = None,
        address_size: int = 8,
        relocations: Any = (),
    ) -> None:
        if parent is not None:
            self.file = parent.file if file is None else file
        else:
            self.file = file if file is not None else FakeFileMetadata()
        self._parent = parent
        self.view_type = view_type or ("Raw" if parent is None else "Mapped")
        self.address_size = address_size
        self._segments = list(segments)
        self._image_base = image_base
        self.relocations = set(relocations)
        self.metadata_store: dict[str, Any] = {}
        self.writes: list[tuple[int, bytes]] = []
        if parent is None:
            self._data: bytearray | None = bytearray(data)
            if self.file.raw is None:
                self.file.raw = self
        else:
            if data:
                raise ValueError("a mapped view takes its bytes from the parent view")
            self._data = None
        self.file.views.append(self)

    def __repr__(self) -> str:
        return f"<FakeBinaryView {self.view_type} {self.start:#x}-{self.end:#x}>"

    # -- geometry --------------------------------------------------------------

    @property
    def parent_view(self) -> FakeBinaryView | None:
        return self._parent

    @property
    def segments(self) -> list[FakeSegment]:
        return list(self._segments)

    @property
    def start(self) -> int:
        if self._parent is None:
            return 0
        return min((segment.start for segment in self._segments), default=0)

    @property
    def end(self) -> int:
        if self._parent is None:
            assert self._data is not None
            return len(self._data)
        return max((segment.end for segment in self._segments), default=0)

    @property
    def length(self) -> int:
        return self.end - self.start

    @property
    def image_base(self) -> int:
        return self.start if self._image_base is None else self._image_base

    def _spans(self, addr: int, length: int) -> Iterator[tuple[str, int, int]]:
        position = addr
        end = addr + length
        while position < end:
            segment = next((s for s in self._segments if s.start <= position < s.end), None)
            if segment is None:
                return
            relative = position - segment.start
            stop = min(end, segment.end)
            if relative < segment.data_length:
                count = min(stop, segment.start + segment.data_length) - position
                yield "data", segment.data_offset + relative, count
            else:
                count = stop - position
                yield "zero", 0, count
            position += count

    # -- raw storage (used by undo) ---------------------------------------------

    def _store(self, offset: int, data: bytes) -> None:
        assert self._data is not None
        self._data[offset : offset + len(data)] = data

    def _load(self, offset: int, length: int) -> bytes:
        assert self._data is not None
        return bytes(self._data[offset : offset + length])

    # -- public API ----------------------------------------------------------------

    def read(self, addr: int, length: int) -> bytes:
        if addr < 0 or length < 0:
            raise ValueError("length and address must both be positive")
        if self._parent is None:
            assert self._data is not None
            return bytes(self._data[addr : addr + length])
        out = bytearray()
        for kind, target, count in self._spans(addr, length):
            if kind == "data":
                chunk = self._parent.read(target, count)
                out += chunk
                if len(chunk) != count:
                    break
            else:
                out += bytes(count)
        return bytes(out)

    def write(self, addr: int, data: Any, except_on_relocation: bool = True) -> int:
        if not isinstance(data, (bytes, bytearray, str)):
            raise TypeError("Must be bytes, bytearray, or str")
        payload = data.encode("charmap") if isinstance(data, str) else bytes(data)
        if except_on_relocation and any(addr <= reloc < addr + len(payload) for reloc in self.relocations):
            raise RelocationWriteException("Attempting to write to a location which has a relocation")
        if self._parent is None:
            assert self._data is not None
            if addr < 0 or addr >= len(self._data):
                return 0
            count = min(len(payload), len(self._data) - addr)
            old = bytes(self._data[addr : addr + count])
            self._data[addr : addr + count] = payload[:count]
            self.file._record(self, addr, old)
            written = count
        else:
            written = 0
            for kind, target, count in self._spans(addr, len(payload)):
                if kind != "data":
                    break
                done = self._parent.write(target, payload[written : written + count], False)
                written += done
                if done != count:
                    break
        if written:
            self.writes.append((addr, payload[:written]))
        return written

    def is_valid_offset(self, addr: int) -> bool:
        return addr >= 0 and len(self.read(addr, 1)) == 1

    def show_markdown_report(self, title: str, contents: str, plaintext: str = "") -> None:
        # Records the view so tests can tell a view-bound report (whose links
        # navigate) from the module-level one (view None).
        reports.append(
            {"kind": "markdown", "title": title, "contents": contents, "plaintext": plaintext, "view": self}
        )

    def store_metadata(self, key: str, md: Any, flags: Any = None, isAuto: Any = None) -> None:
        if not isinstance(key, str):
            raise TypeError("key must be a str")
        if not isinstance(md, (str, int, float, bool, bytes, list, dict)):
            raise TypeError(f"cannot store {type(md).__name__} as metadata")
        self.metadata_store[key] = md

    def query_metadata(self, key: str) -> Any:
        if key not in self.metadata_store:
            raise KeyError(key)
        return self.metadata_store[key]

    def remove_metadata(self, key: str) -> None:
        self.metadata_store.pop(key, None)

    def undoable_transaction(self) -> Any:
        return self.file.undoable_transaction()

    def begin_undo_actions(self, anonymous_allowed: bool = True) -> str:
        return self.file.begin_undo_actions(anonymous_allowed)

    def commit_undo_actions(self, id: str | None = None) -> None:
        self.file.commit_undo_actions(id)

    def revert_undo_actions(self, id: str | None = None) -> None:
        self.file.revert_undo_actions(id)

    def forget_undo_actions(self, id: str | None = None) -> None:
        self.file.forget_undo_actions(id)

    def undo(self) -> bool:
        return self.file.undo()

    def redo(self) -> bool:
        return self.file.redo()


BinaryView = FakeBinaryView
FileMetadata = FakeFileMetadata
Segment = FakeSegment


def reset() -> None:
    """Forget every registration, answer, report and log message."""
    PluginCommand.reset()
    Settings.reset()
    BackgroundTaskThread.started.clear()
    BackgroundTaskThread.cancel_after_updates = None
    _answers.clear()
    interaction_calls.clear()
    reports.clear()
    message_boxes.clear()
    log.reset()
    set_ui_enabled(True)
