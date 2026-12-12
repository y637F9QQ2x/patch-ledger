from __future__ import annotations

import pytest

from patch_ledger.core.errors import ParseError
from patch_ledger.core.hexutil import format_hex, hex_preview, parse_hex_bytes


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
