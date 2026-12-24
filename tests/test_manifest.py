"""plugin.json must satisfy the Binary Ninja extension repository rules."""

from __future__ import annotations

import json
import os
import re

import pytest

from patch_ledger import __version__

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

REQUIRED = {
    "pluginmetadataversion": int,
    "name": str,
    "type": list,
    "api": list,
    "description": str,
    "longdescription": str,
    "license": dict,
    "platforms": list,
    "installinstructions": dict,
    "dependencies": dict,
    "version": str,
    "author": str,
    "minimumbinaryninjaversion": int,
}
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)(\.(0|[1-9]\d*))?$")
SERVER_VERSION_RE = re.compile(r"^v?(\d+)([.-](\d+))?([.-](\d+))?$")
ALLOWED_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
FORBIDDEN_NAME_WORDS = ("binary ninja", "binja", "plugin", "extension")
PLATFORMS = ["Darwin", "Linux", "Windows"]


@pytest.fixture(scope="module")
def manifest() -> dict:
    with open(os.path.join(ROOT, "plugin.json"), encoding="utf-8") as handle:
        return json.load(handle)


def _read(name: str) -> str:
    with open(os.path.join(ROOT, name), encoding="utf-8", newline="") as handle:
        return handle.read()


def test_required_keys_and_types(manifest):
    for key, kind in REQUIRED.items():
        assert key in manifest, f"missing key {key}"
        value = manifest[key]
        assert isinstance(value, kind) and not isinstance(value, bool), f"{key} has type {type(value).__name__}"
    assert set(manifest) == set(REQUIRED), "unexpected keys in plugin.json"


def test_metadata_version(manifest):
    assert manifest["pluginmetadataversion"] == 2


def test_version(manifest):
    version = manifest["version"]
    assert VERSION_RE.fullmatch(version)
    assert SERVER_VERSION_RE.fullmatch(version)
    assert len(version) <= 16 and not version.startswith("v")
    assert version == "1.0.5" == __version__


def test_types(manifest):
    types = manifest["type"]
    assert types and set(types) <= ALLOWED_TYPES
    assert len(types) == len(set(types))
    assert all(isinstance(item, str) for item in types)
    assert types == ["helper", "ui"]


def test_api(manifest):
    assert manifest["api"] == ["python3"]


def test_platforms_and_install_instructions(manifest):
    assert manifest["platforms"] == PLATFORMS
    instructions = manifest["installinstructions"]
    assert sorted(instructions) == PLATFORMS
    assert all(isinstance(text, str) and text.strip() for text in instructions.values())
    for platform in PLATFORMS:
        assert instructions[platform] == "Install via the Extension Manager (Plugins > Manage Extensions)."


def test_name(manifest):
    name = manifest["name"]
    assert 1 <= len(name) <= 64 and name.strip() == name
    lowered = name.lower()
    for word in FORBIDDEN_NAME_WORDS:
        assert word not in lowered, f"name must not contain {word!r}"
    assert name == "Patch Ledger"


def test_descriptions(manifest):
    description = manifest["description"]
    assert 0 < len(description) <= 256 and "\n" not in description
    assert description == "Track, group, toggle and export byte patches"


def test_longdescription(manifest):
    """The Extension Manager shows a longdescription of 100+ characters instead of README.md,
    whose relative [LICENSE](LICENSE) link would not resolve there."""
    from patch_ledger import plugin

    long = manifest["longdescription"]
    assert 100 <= len(long) < 4000
    assert "## Features" in long and "## Usage" in long
    assert "`Plugins > Patch Ledger`" in long and "`Settings > Patch Ledger`" in long
    for _, name, _, _, _ in plugin.command_table():
        leaf = name.rpartition("\\")[2]
        assert leaf in long, leaf
    # Only absolute links: relative ones would not resolve in the Extension Manager.
    assert not re.search(r"\]\((?!https://)", long)
    # Prior art is credited, without any claim of superiority.
    for name in ("Lunar IPS", "Floating IPS", "IDA Pro", "x64dbg", "Prior art"):
        assert name in long, name
    assert "No code from these projects is used" in long and "not affiliated with or endorsed by" in long
    lowered = long.lower()
    for claim in ("first", "the only", "best", "better", "faster", "superior"):
        assert claim not in lowered, claim


def test_license_matches_license_file(manifest):
    license_info = manifest["license"]
    assert set(license_info) == {"name", "text"}
    assert license_info["name"] == "MIT"
    on_disk = _read("LICENSE").replace("\r\n", "\n")
    assert license_info["text"].replace("\r\n", "\n") == on_disk
    assert on_disk.startswith("MIT License\n\nCopyright (c) 2026 Kazuma Matsumoto\n")


def test_author_and_minimum_version(manifest):
    assert manifest["author"] == "Kazuma Matsumoto" and len(manifest["author"]) <= 128
    minimum = manifest["minimumbinaryninjaversion"]
    assert isinstance(minimum, int) and not isinstance(minimum, bool) and minimum >= 0
    assert minimum == 10601


def test_dependencies_are_empty(manifest):
    assert manifest["dependencies"] == {}
    assert not os.path.exists(os.path.join(ROOT, "requirements.txt"))


def test_manifest_file_encoding():
    raw = _read("plugin.json")
    assert not raw.startswith("\ufeff") and raw.endswith("\n")
    json.loads(raw)


def test_manifest_is_lf_and_canonically_formatted():
    """plugin.json is LF only and exactly json.dumps(indent=2, ensure_ascii=False) + LF."""
    raw = _read("plugin.json")
    assert "\r" not in raw
    assert raw == json.dumps(json.loads(raw), indent=2, ensure_ascii=False) + "\n"


def test_repository_layout():
    for name in ("plugin.json", "LICENSE", "README.md", "__init__.py", ".gitignore", "pyproject.toml"):
        assert os.path.isfile(os.path.join(ROOT, name)), name
    for name in ("__init__.py", "plugin.py", "bn_adapter.py", "core/__init__.py"):
        assert os.path.isfile(os.path.join(ROOT, "patch_ledger", name)), name


def test_readme_images_use_absolute_urls():
    readme = _read("README.md")
    for target in re.findall(r"!\[[^\]]*\]\(([^)]+)\)", readme):
        assert target.startswith("https://raw.githubusercontent.com/"), target


def test_gitignore_entries():
    entries = set(_read(".gitignore").split())
    assert {"__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/"} <= entries


def test_pytest_configuration():
    text = _read("pyproject.toml")
    assert "[tool.pytest.ini_options]" in text
    assert 'testpaths = ["tests"]' in text
    assert 'addopts = "--import-mode=importlib -q"' in text


def test_coverage_configuration():
    text = _read("pyproject.toml")
    assert "[tool.coverage.report]" in text
    assert 'include = ["patch_ledger/core/*"]' in text
    assert "fail_under = 90" in text
    assert "branch = true" in text


def test_line_endings_are_normalized_by_git():
    with open(os.path.join(ROOT, ".gitattributes"), "rb") as handle:
        assert handle.read() == b"* text=auto eol=lf\n"


def test_workflows():
    ci = _read(".github/workflows/ci.yml")
    assert "fail-fast: false" in ci
    assert "os: [ubuntu-latest, windows-latest]" in ci
    assert "macos" not in ci.lower()  # no macOS job anywhere (matrix, include or extra job)
    assert 'python-version: ["3.10", "3.11", "3.12", "3.13"]' in ci
    assert "python -m coverage run -m pytest tests/" in ci and "python -m coverage report" in ci
    release = _read(".github/workflows/release.yml")
    assert "uses: Vector35/plugin_actions@v1" in release


def test_readme_hygiene():
    readme = _read("README.md")
    assert "Kazuma " + "Matsumoto" not in readme  # the name belongs in LICENSE and plugin.json only
    lowered = readme.lower()
    for phrase in ("co-authored" + "-by", "generated " + "with", "anthro" + "pic", "clau" + "de", "chat" + "gpt", "open" + "ai"):
        assert phrase not in lowered, phrase
    for prefix in ("c:" + "/users", "c:" + "\\users", "c:" + "/tools", "c:" + "\\tools", "/ho" + "me/", "/Us" + "ers/"):
        assert prefix.lower() not in lowered, prefix
    assert readme.rstrip().endswith("MIT, see [LICENSE](LICENSE).")


def test_readme_documents_everything():
    from patch_ledger import plugin

    readme = _read("README.md")
    for heading in ("## Installation", "## Usage", "## Settings", "## Limitations", "## Prior art", "## Development", "## License"):
        assert heading in readme, heading
    for name in (
        "IDA Pro",
        "Hex-Rays",
        "IDA Patcher",
        "HexRabbit",
        "BSD-3-Clause",
        "Patching",
        "Markus Gaasedelen",
        "x64dbg",
        "GPL-3.0",
        "Lunar IPS",
        "FuSoYa",
        "Floating IPS",
        "Alcaro",
        "Atmosphère",
        "GPL-2.0",
        "keypatch",
        "lwerdna",
        "Unlicense",
    ):
        assert name in readme, name
    assert "No code from these projects is used; this implementation follows the public" in readme
    assert "not affiliated with or endorsed by" in readme
    prior_art = readme.partition("## Prior art")[2].partition("\n## ")[0]
    assert "grateful" in prior_art
    lowered = prior_art.lower()
    for claim in ("first", "the only", "best", "better", "faster", "superior"):
        assert claim not in lowered, claim
    for _, name, _, _, _ in plugin.command_table():
        assert "Plugins > " + name.replace("\\", " > ") in readme, name
    for key, properties in plugin.SETTINGS:
        assert f"`{key}`" in readme and properties["title"] in readme, key
