"""Test configuration: the fake ``binaryninja`` package must win over any real one."""

from __future__ import annotations

import os
import sys

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(TESTS_DIR)
FAKE_DIR = os.path.join(TESTS_DIR, "fake_binaryninja")

# Order matters: this runs before any test module imports the plugin.
for _path in (REPO_ROOT, FAKE_DIR):
    while _path in sys.path:
        sys.path.remove(_path)
    sys.path.insert(0, _path)
for _name in [name for name in sys.modules if name == "binaryninja" or name.startswith("binaryninja.")]:
    del sys.modules[_name]

import random  # noqa: E402
from dataclasses import dataclass  # noqa: E402

import binaryninja  # noqa: E402  (the fake, by construction)
import pytest  # noqa: E402

assert getattr(binaryninja, "FAKE", False), "the real binaryninja module was imported"

RAW_SIZE = 0x1800


def pe_like_segments() -> list:
    """Headers, .text, .rdata (contiguous in memory with .text but not in the file),
    .data with a zero-filled tail, and a bss-only segment.  File bytes from 0x1600 on
    are an overlay that no segment maps."""
    segment = binaryninja.FakeSegment
    return [
        segment(0x400000, 0x400, 0x0, 0x400),
        segment(0x401000, 0x1000, 0x400, 0x1000, executable=True),
        segment(0x402000, 0x100, 0x1500, 0x100),
        segment(0x403000, 0x1000, 0x1400, 0x100, writable=True),
        segment(0x405000, 0x100, 0x0, 0, writable=True),
    ]


@dataclass
class Sample:
    raw: binaryninja.FakeBinaryView
    view: binaryninja.FakeBinaryView
    path: str
    original: bytes

    def raw_bytes(self, offset: int, length: int) -> bytes:
        return self.raw.read(offset, length)


@pytest.fixture(autouse=True)
def _fresh_fake_api():
    """Every test starts with an empty fake API state."""
    binaryninja.reset()
    yield
    binaryninja.reset()


@pytest.fixture
def bn():
    return binaryninja


@pytest.fixture
def sample(tmp_path) -> Sample:
    """A PE-like analysis view over a Raw view whose bytes also exist on disk."""
    rng = random.Random(0x5A3E)
    original = bytes(rng.getrandbits(8) for _ in range(RAW_SIZE))
    path = tmp_path / "sample.exe"
    path.write_bytes(original)
    file = binaryninja.FakeFileMetadata(str(path))
    raw = binaryninja.FakeBinaryView(original, file=file)
    view = binaryninja.FakeBinaryView(
        parent=raw, segments=pe_like_segments(), view_type="PE", image_base=0x400000, address_size=8
    )
    return Sample(raw=raw, view=view, path=str(path), original=original)
