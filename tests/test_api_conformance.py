"""Compare the fake API and Patch Ledger's call sites with the real Binary Ninja API.

The real ``binaryninja`` package is never imported (it needs the licensed native
core); its Python sources are parsed with ``ast``.  The module is skipped when no
installation is found.  Set ``BN_API_PATH`` to the directory that contains the
``binaryninja`` package to check a specific installation.
"""

from __future__ import annotations

import ast
import inspect
import os
from typing import Any

import binaryninja as fake
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _candidates():
    configured = os.environ.get("BN_API_PATH")
    if configured:
        yield configured
    local = os.environ.get("LOCALAPPDATA")
    if local:
        yield os.path.join(local, "Programs", "Vector35", "BinaryNinja", "python")
    yield os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Vector35", "BinaryNinja", "python")
    yield "/Applications/Binary Ninja.app/Contents/Resources/python"
    yield os.path.expanduser("~/binaryninja/python")
    yield "/opt/binaryninja/python"


def _find_api() -> str | None:
    for base in _candidates():
        package = os.path.join(base, "binaryninja")
        if os.path.isfile(os.path.join(package, "binaryview.py")):
            return package
    return None


API = _find_api()
pytestmark = pytest.mark.skipif(API is None, reason="Binary Ninja's Python API sources were not found")

_TREES: dict[str, ast.Module] = {}


def _module(name: str) -> ast.Module:
    if name not in _TREES:
        assert API is not None
        with open(os.path.join(API, name + ".py"), encoding="utf-8") as handle:
            _TREES[name] = ast.parse(handle.read())
    return _TREES[name]


def _definition(module: str, qualname: str) -> ast.AST:
    scope: list[ast.stmt] = _module(module).body
    node: ast.AST | None = None
    for part in qualname.split("."):
        matches = [n for n in scope if isinstance(n, (ast.ClassDef, ast.FunctionDef)) and n.name == part]
        assert matches, f"{module}.{qualname} does not exist in the real API"
        node = matches[0]
        scope = node.body  # type: ignore[attr-defined]
    assert node is not None
    return node


def _real_parameters(module: str, qualname: str) -> list[str]:
    func = _definition(module, qualname)
    assert isinstance(func, ast.FunctionDef)
    args = func.args
    names = [arg.arg for arg in args.posonlyargs + args.args]
    if names and names[0] in ("self", "cls"):
        names = names[1:]
    return names + [arg.arg for arg in args.kwonlyargs]


def _is_property(node: ast.AST) -> bool:
    return isinstance(node, ast.FunctionDef) and any(
        isinstance(decorator, ast.Name) and decorator.id == "property" for decorator in node.decorator_list
    )


# (real module, qualified name, fake object): every API function Patch Ledger calls.
FUNCTIONS: list[tuple[str, str, Any]] = [
    ("plugin", "PluginCommand.register", fake.PluginCommand.register),
    ("plugin", "PluginCommand.register_for_address", fake.PluginCommand.register_for_address),
    ("plugin", "BackgroundTaskThread.__init__", fake.BackgroundTaskThread.__init__),
    ("plugin", "BackgroundTaskThread.start", fake.BackgroundTaskThread.start),
    ("settings", "Settings.register_group", fake.Settings.register_group),
    ("settings", "Settings.register_setting", fake.Settings.register_setting),
    ("settings", "Settings.contains", fake.Settings.contains),
    ("settings", "Settings.get_bool", fake.Settings.get_bool),
    ("settings", "Settings.set_bool", fake.Settings.set_bool),
    ("interaction", "get_text_line_input", fake.get_text_line_input),
    ("interaction", "get_choice_input", fake.get_choice_input),
    ("interaction", "get_open_filename_input", fake.get_open_filename_input),
    ("interaction", "get_save_filename_input", fake.get_save_filename_input),
    ("interaction", "show_message_box", fake.show_message_box),
    ("interaction", "show_markdown_report", fake.show_markdown_report),
    ("mainthread", "execute_on_main_thread", fake.execute_on_main_thread),
    ("mainthread", "execute_on_main_thread_and_wait", fake.execute_on_main_thread_and_wait),
    ("log", "log_info", fake.log_info),
    ("log", "log_warn", fake.log_warn),
    ("log", "log_error", fake.log_error),
    ("log", "Logger.__init__", fake.log.Logger.__init__),
    ("log", "Logger.log_info", fake.log.Logger.log_info),
    ("log", "Logger.log_warn", fake.log.Logger.log_warn),
    ("log", "Logger.log_error", fake.log.Logger.log_error),
    ("binaryview", "BinaryView.read", fake.FakeBinaryView.read),
    ("binaryview", "BinaryView.write", fake.FakeBinaryView.write),
    ("binaryview", "BinaryView.store_metadata", fake.FakeBinaryView.store_metadata),
    ("binaryview", "BinaryView.show_markdown_report", fake.FakeBinaryView.show_markdown_report),
    ("binaryview", "BinaryView.query_metadata", fake.FakeBinaryView.query_metadata),
    ("binaryview", "BinaryView.undoable_transaction", fake.FakeBinaryView.undoable_transaction),
    ("binaryview", "BinaryView.begin_undo_actions", fake.FakeBinaryView.begin_undo_actions),
    ("binaryview", "BinaryView.commit_undo_actions", fake.FakeBinaryView.commit_undo_actions),
    ("binaryview", "BinaryView.revert_undo_actions", fake.FakeBinaryView.revert_undo_actions),
    ("filemetadata", "FileMetadata.undoable_transaction", fake.FakeFileMetadata.undoable_transaction),
]

PROPERTIES = [
    ("binaryview", "BinaryView", ["parent_view", "segments", "start", "length", "image_base", "address_size", "file", "view_type"]),
    ("binaryview", "Segment", ["start", "length", "data_offset", "data_length"]),
    ("filemetadata", "FileMetadata", ["session_id", "original_filename", "filename", "project_file"]),
    ("project", "ProjectFile", ["name"]),
    ("plugin", "BackgroundTask", ["progress", "cancelled", "can_cancel", "finished"]),
]

ENUMS = {
    "MessageBoxButtonSet": fake.MessageBoxButtonSet,
    "MessageBoxIcon": fake.MessageBoxIcon,
    "MessageBoxButtonResult": fake.MessageBoxButtonResult,
    "SettingsScope": fake.SettingsScope,
    "ModificationStatus": fake.ModificationStatus,
}


@pytest.mark.parametrize("module, qualname, fake_object", FUNCTIONS, ids=[f"{m}.{q}" for m, q, _ in FUNCTIONS])
def test_fake_signatures_match_the_real_api(module, qualname, fake_object):
    real = _real_parameters(module, qualname)
    parameters = list(inspect.signature(fake_object).parameters.values())
    if parameters and parameters[0].name in ("self", "cls"):
        parameters = parameters[1:]
    names = [p.name for p in parameters if p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)]
    assert names == real[: len(names)], f"fake {qualname}{names} differs from real {real}"
    assert len(names) >= len([n for n in real if n != "handle"]), f"fake {qualname} lacks parameters of {real}"


@pytest.mark.parametrize("module, cls, names", PROPERTIES, ids=[f"{m}.{c}" for m, c, _ in PROPERTIES])
def test_used_properties_exist_in_the_real_api(module, cls, names):
    body = _definition(module, cls).body  # type: ignore[attr-defined]
    properties = {node.name for node in body if _is_property(node)}
    missing = sorted(set(names) - properties)
    assert not missing, f"{cls} lacks properties {missing}"


@pytest.mark.parametrize("name", sorted(ENUMS))
def test_enum_values_match_the_real_api(name):
    node = _definition("enums", name)
    real = {
        target.id: statement.value.value
        for statement in node.body  # type: ignore[attr-defined]
        if isinstance(statement, ast.Assign) and isinstance(statement.value, ast.Constant)
        for target in statement.targets
        if isinstance(target, ast.Name)
    }
    assert {key: member.value for key, member in ENUMS[name].__members__.items()} == real


def test_top_level_names_used_by_the_plugin_are_exported():
    tree = _module("__init__")
    star_imports = {node.module for node in tree.body if isinstance(node, ast.ImportFrom) and node.names[0].name == "*"}
    assert {"plugin", "settings", "interaction", "enums", "mainthread", "binaryview"} <= star_imports
    log_names = {
        alias.name
        for node in tree.body
        if isinstance(node, ast.ImportFrom) and node.module == "log"
        for alias in node.names
    }
    assert {"log_info", "log_warn", "log_error"} <= log_names
    assert any(isinstance(node, ast.FunctionDef) and node.name == "core_ui_enabled" for node in tree.body)
    for module in ("plugin", "settings", "interaction", "enums", "mainthread"):
        assert not any(
            isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets)
            for node in _module(module).body
        ), f"{module} defines __all__, star exports may hide names"


def test_get_text_line_input_returns_undecoded_bytes():
    """Why the plugin decodes the result: the real function returns ``c_char_p.value``."""
    func = _definition("interaction", "get_text_line_input")
    decodes = [n for n in ast.walk(func) if isinstance(n, ast.Attribute) and n.attr == "decode"]
    assert not decodes


def _plugin_call_sites() -> list[tuple[str, ast.Call]]:
    """``bn.<function>(...)`` and ``bn.<Class>.<method>(...)`` calls in the plugin."""
    calls = []
    for name in ("plugin.py", "bn_adapter.py"):
        with open(os.path.join(ROOT, "patch_ledger", name), encoding="utf-8") as handle:
            tree = ast.parse(handle.read())
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                continue
            target = node.func
            if isinstance(target.value, ast.Name) and target.value.id == "bn":
                calls.append((target.attr, node))
            elif (
                isinstance(target.value, ast.Attribute)
                and isinstance(target.value.value, ast.Name)
                and target.value.value.id == "bn"
            ):
                calls.append((f"{target.value.attr}.{target.attr}", node))
    return calls


_LOCATIONS = {
    "core_ui_enabled": "__init__",
    "get_text_line_input": "interaction",
    "get_choice_input": "interaction",
    "get_open_filename_input": "interaction",
    "get_save_filename_input": "interaction",
    "show_message_box": "interaction",
    "show_markdown_report": "interaction",
    "execute_on_main_thread": "mainthread",
    "execute_on_main_thread_and_wait": "mainthread",
    "PluginCommand.register": "plugin",
    "PluginCommand.register_for_address": "plugin",
    "Settings": None,
}


def test_plugin_call_sites_fit_the_real_signatures():
    seen = set()
    for name, call in _plugin_call_sites():
        assert name in _LOCATIONS, f"bn.{name} is used but not checked against the real API"
        seen.add(name)
        module = _LOCATIONS[name]
        if module is None:
            continue
        real = _real_parameters(module, name)
        assert len(call.args) <= len(real), f"bn.{name} gets {len(call.args)} positional arguments"
        for keyword in call.keywords:
            assert keyword.arg in real, f"bn.{name} has no parameter {keyword.arg!r}"
    assert {"show_message_box", "PluginCommand.register", "PluginCommand.register_for_address"} <= seen
