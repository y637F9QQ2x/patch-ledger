"""The plugin entry point must work under whatever folder name Binary Ninja uses."""

from __future__ import annotations

import importlib.util
import os
import sys
import uuid

import binaryninja as bn
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _load_root(name: str):
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(ROOT, "__init__.py"), submodule_search_locations=[ROOT]
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def package_name():
    name = "installed_" + uuid.uuid4().hex[:12]
    yield name
    for key in [key for key in sys.modules if key == name or key.startswith(name + ".")]:
        del sys.modules[key]


def _plugin(package_name: str):
    return sys.modules[f"{package_name}.patch_ledger.plugin"]


def test_registers_under_a_random_package_name(package_name):
    _load_root(package_name)
    names = bn.PluginCommand.names()
    assert len(names) == len(set(names)) == 23
    assert "Patch Ledger\\Show Ledger" in names
    assert "Patch Ledger\\Toggle Patch Here" in names
    assert "Patch Ledger\\Export\\IPS..." in names
    assert {entry["kind"] for entry in bn.PluginCommand.registered} == {"global", "address"}
    plugin = _plugin(package_name)
    assert plugin._REGISTERED is True
    assert bn.Settings.groups == {"patch_ledger": "Patch Ledger"}
    assert set(bn.Settings.schema) == {key for key, _ in plugin.SETTINGS}
    assert not bn.log.find("warn")
    # The modules really live under the random name: nothing was hardcoded.
    assert f"{package_name}.patch_ledger.core.formats" in sys.modules
    assert f"{package_name}.patch_ledger.bn_adapter" in sys.modules


def test_second_register_call_is_a_no_op(package_name):
    _load_root(package_name)
    plugin = _plugin(package_name)
    registered = list(bn.PluginCommand.registered)
    schema = dict(bn.Settings.schema)
    assert plugin.register() is False
    assert plugin.register() is False
    assert bn.PluginCommand.registered == registered
    assert bn.Settings.schema == schema
    assert not bn.log.find("warn")


def test_missing_binaryninja_is_tolerated(package_name, monkeypatch):
    monkeypatch.setitem(sys.modules, "binaryninja", None)
    _load_root(package_name)  # the ImportError is swallowed by the entry point
    assert bn.PluginCommand.registered == []


def test_unrelated_import_error_propagates(package_name, monkeypatch):
    """A broken module of the plugin itself must not be hidden by the entry point."""
    monkeypatch.setitem(sys.modules, f"{package_name}.patch_ledger.core.hexutil", None)
    with pytest.raises(ImportError):
        _load_root(package_name)
    assert bn.PluginCommand.registered == []


def test_registering_settings_again_does_not_warn(package_name):
    _load_root(package_name)
    plugin = _plugin(package_name)
    plugin._register_settings()  # e.g. after the module was reloaded
    assert set(bn.Settings.schema) == {key for key, _ in plugin.SETTINGS}
    assert not bn.log.find("warn")


def test_a_second_installation_does_not_warn(package_name):
    _load_root(package_name)
    second = "installed_" + uuid.uuid4().hex[:12]
    try:
        _load_root(second)  # another copy of the plugin registers the same settings
        assert sys.modules[f"{second}.patch_ledger.plugin"]._REGISTERED is True
    finally:
        for key in [key for key in sys.modules if key == second or key.startswith(second + ".")]:
            del sys.modules[key]
    assert not bn.log.find("warn")


def test_registered_callbacks_are_guarded(package_name):
    _load_root(package_name)
    for entry in bn.PluginCommand.registered:
        assert hasattr(entry["action"], "__wrapped__"), entry["name"]
        if entry["is_valid"] is not None:
            args = (object(), 0) if entry["kind"] == "address" else (object(),)
            assert entry["is_valid"](*args) is False
            entry["action"](*args)  # a broken view is reported, never raised
    assert bn.log.find("error")


def test_registered_commands_work_end_to_end(package_name, sample):
    _load_root(package_name)
    patch_bytes = bn.PluginCommand.find("Patch Ledger\\Patch Bytes Here...")
    bn.queue_answers("get_text_line_input", "90")
    patch_bytes["action"](sample.view, 0x401010)
    assert sample.raw_bytes(0x410, 1) == b"\x90"
    toggle = bn.PluginCommand.find("Patch Ledger\\Toggle Patch Here")
    assert toggle["is_valid"](sample.view, 0x401010) is True
    assert toggle["is_valid"](sample.view, 0x401011) is False
    toggle["action"](sample.view, 0x401010)
    assert sample.raw_bytes(0x410, 1) == sample.original[0x410:0x411]
    bn.PluginCommand.find("Patch Ledger\\Show Ledger")["action"](sample.view)
    assert "| 1 | disabled | 0x401010 |" in bn.reports[-1]["contents"]
