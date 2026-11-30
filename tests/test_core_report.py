from __future__ import annotations

import pytest

from patch_ledger.core.errors import ParseError
from patch_ledger.core.hexutil import format_hex, hex_preview, parse_hex_bytes
from patch_ledger.core.models import UNMAPPED, Patch
from patch_ledger.core.report import (
    STATE_DISABLED,
    STATE_DRIFTED,
    STATE_ENABLED,
    STATE_UNREADABLE,
    patch_state,
    render_markdown,
    render_text,
)


def _ledger():
    first = Patch(0x401000, 0x400, b"\x74\x05", b"\xeb\x05", group="crack", note="skip check")
    second = Patch(UNMAPPED, 0x1700, b"", bytes(range(20)), enabled=False)
    third = Patch(0x401001, 0x401, b"\x05", b"\x90", note="a|b <script>*x*_y_`z`\nnext")
    return [first, second, third]


class TestReport:
    def test_states(self):
        first, second, third = _ledger()
        assert patch_state(first) == STATE_ENABLED
        assert patch_state(second) == STATE_DISABLED
        assert patch_state(first, drifted={first.patch_id}) == STATE_DRIFTED
        assert patch_state(first, drifted={first.patch_id}, unreadable={first.patch_id}) == STATE_UNREADABLE

    def test_markdown(self):
        first, second, third = _ledger()
        text = render_markdown(
            [first, second, third],
            title="Patch Ledger: a|b.exe",
            drifted={third.patch_id},
            conflicts=[(first, third), (first, Patch(0, 0, b"", b"\x00"))],
        )
        lines = text.splitlines()
        assert lines[0] == "# Patch Ledger: a\\|b.exe"
        assert lines[2] == "3 patches, 2 enabled, 1 disabled, 23 bytes, 1 group, 1 modified since recorded"
        assert "| # | State | Address | File offset | Size | Original | Patched | Group | Note |" in lines
        assert "| 1 | enabled | 0x401000 | 0x400 | 2 | `74 05` | `EB 05` | crack | skip check |" in lines
        row = next(line for line in lines if line.startswith("| 2 |"))
        assert row == "| 2 | disabled | - | 0x1700 | 20 | `?` | `00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F ...` |  |  |"
        row = next(line for line in lines if line.startswith("| 3 |"))
        assert "modified" in row
        assert "a\\|b &lt;script&gt;\\*x\\*\\_y\\_\\`z\\` next" in row
        assert "<script>" not in text
        assert "## Conflicts" in lines
        assert "- #1 (0x401000) overlaps #3 (0x401001)" in lines
        assert sum(1 for line in lines if "overlaps" in line) == 1  # unknown patches are ignored

    def test_markdown_empty(self):
        text = render_markdown([], title="T")
        assert text.splitlines() == ["# T", "", "0 patches, 0 enabled, 0 disabled, 0 bytes, 0 groups"]
        assert "|" not in text and "Conflicts" not in text

    def test_text(self):
        first, second, third = _ledger()
        text = render_text(
            [first, second, third],
            title="Ledger",
            unreadable={second.patch_id},
            conflicts=[(first, third)],
        )
        lines = text.splitlines()
        assert lines[:3] == ["Ledger", "======", "3 patches, 2 enabled, 1 disabled, 23 bytes, 1 group, 1 unreadable"]
        assert lines[4] == (
            "#1 enabled addr=0x401000 offset=0x400 size=2 original=[74 05] patched=[EB 05] "
            "group='crack' note='skip check'"
        )
        assert lines[5].startswith("#2 unreadable addr=- offset=0x1700 size=20 original=[?]")
        assert lines[-1] == "  #1 (0x401000) overlaps #3 (0x401001)"
        file_only = Patch(UNMAPPED, 0x10, b"", b"\x00")
        other = Patch(UNMAPPED, 0x10, b"", b"\x01")
        assert "(offset 0x10)" in render_text([file_only, other], title="x", conflicts=[(file_only, other)])

    def test_singular_summary(self):
        text = render_text([Patch(1, 1, b"\x00", b"\x01", group="g")], title="x")
        assert "1 patch, 1 enabled, 0 disabled, 1 bytes, 1 group" in text


class TestHex:
    @pytest.mark.parametrize(
        "text, expected",
        [
            ("90", b"\x90"),
            ("90 90", b"\x90\x90"),
            ("EB05", b"\xeb\x05"),
            ("eb 05\tc3\n", b"\xeb\x05\xc3"),
            ("0x90,0x91", b"\x90\x91"),
            ("0X90; 0x91: 92", b"\x90\x91\x92"),
            ("\\x90\\x91", b"\x90\x91"),
            ("  48 8B 05  ", b"\x48\x8b\x05"),
        ],
    )
    def test_parse(self, text, expected):
        assert parse_hex_bytes(text) == expected

    @pytest.mark.parametrize("text", ["", "   ", "9", "0x", "zz", "90 9", "0x9", "90-90", "0x0x90", "9 0"])
    def test_parse_rejects(self, text):
        with pytest.raises(ParseError):
            parse_hex_bytes(text)

    def test_parse_limits(self):
        assert parse_hex_bytes("00" * 8, max_size=8) == bytes(8)
        with pytest.raises(ParseError):
            parse_hex_bytes("00" * 9, max_size=8)
        with pytest.raises(ParseError):
            parse_hex_bytes("0" * 200, max_size=8)
        with pytest.raises(ParseError):
            parse_hex_bytes(b"90")  # type: ignore[arg-type]

    def test_format(self):
        assert format_hex(b"\x00\xab") == "00 AB"
        assert format_hex(b"\x00\xab", sep="") == "00AB"
        assert format_hex(b"") == ""
        assert hex_preview(b"\x01\x02", 2) == "01 02"
        assert hex_preview(b"\x01\x02\x03", 2) == "01 02 ..."
        with pytest.raises(ValueError):
            hex_preview(b"", 0)
