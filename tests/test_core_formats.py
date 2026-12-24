from __future__ import annotations

import importlib
import io
import json
import os
import pkgutil
import random
import re
import threading
import time

import pytest

from patch_ledger import core
from patch_ledger.core import formats
from patch_ledger.core.differ import apply_patches
from patch_ledger.core.errors import FormatError, NewerVersionError, ParseError
from patch_ledger.core.formats import (
    DIF,
    FORMATS,
    IPS,
    IPS32,
    JSON,
    X64DBG,
    get_format,
    patches_from_json,
    patches_to_json,
    select_module,
)
from patch_ledger.core.models import UNMAPPED, Patch

IPS_EOF_OFFSET = 0x454F46
IPS32_EOF_OFFSET = 0x45454F46


def record_offsets(data: bytes, offset_size: int, eof: bytes) -> list[int]:
    """Record start offsets of a (valid) IPS/IPS32 encoding."""
    position = 5
    offsets = []
    while data[position : position + offset_size] != eof:
        offsets.append(int.from_bytes(data[position : position + offset_size], "big"))
        position += offset_size
        size = int.from_bytes(data[position : position + 2], "big")
        position += 2 + (size if size else 3)
    return offsets


def file_patches(rng: random.Random, base: bytes, count: int, max_size: int = 64) -> list[Patch]:
    patches = []
    for _ in range(count):
        start = rng.randrange(0, len(base) - 1)
        size = rng.randrange(1, min(max_size, len(base) - start) + 1)
        if rng.random() < 0.3:
            patched = bytes([rng.getrandbits(8)]) * size
        else:
            patched = bytes(rng.getrandbits(8) for _ in range(size))
        patches.append(Patch(UNMAPPED, start, base[start : start + size], patched))
    return patches


def applied(base: bytes, patches: list[Patch], space: str = "file", offset: int = 0) -> bytes:
    return apply_patches(base, patches, space=space, base=offset)


# ------------------------------------------------------------------------- IPS


class TestIPS:
    def test_known_answer(self):
        data = IPS.dumps([Patch(UNMAPPED, 0x10, b"", b"\xaa\xbb")])
        assert data == b"PATCH" + bytes.fromhex("000010 0002 aabb") + b"EOF"

    def test_known_answer_rle(self):
        data = IPS.dumps([Patch(UNMAPPED, 0x20, b"", b"\x00" * 20)])
        assert data == b"PATCH" + bytes.fromhex("000020 0000 0014 00") + b"EOF"
        literal = IPS.dumps([Patch(UNMAPPED, 0x20, b"", b"\x00" * 20)], rle=False)
        assert literal == b"PATCH" + bytes.fromhex("000020 0014") + b"\x00" * 20 + b"EOF"

    def test_rle_threshold(self):
        fifteen = IPS.dumps([Patch(UNMAPPED, 0, b"", b"\x07" * 15)])
        sixteen = IPS.dumps([Patch(UNMAPPED, 0, b"", b"\x07" * 16)])
        assert fifteen == b"PATCH" + bytes.fromhex("000000 000f") + b"\x07" * 15 + b"EOF"
        assert sixteen == b"PATCH" + bytes.fromhex("000000 0000 0010 07") + b"EOF"

    def test_mixed_literal_and_rle_records(self):
        payload = b"\x01\x02" + b"\xcc" * 40 + b"\x03"
        data = IPS.dumps([Patch(UNMAPPED, 0x100, b"", payload)])
        assert record_offsets(data, 3, b"EOF") == [0x100, 0x102, 0x12A]
        (decoded,) = IPS.loads(data)
        assert (decoded.file_offset, decoded.patched) == (0x100, payload)

    def test_reader_semantics(self):
        data = (
            b"PATCH"
            + bytes.fromhex("000005 0002 aabb")  # literal
            + bytes.fromhex("000007 0000 0003 cc")  # RLE, adjacent -> merged
            + bytes.fromhex("000006 0001 dd")  # overlapping, later wins
            + bytes.fromhex("000100 0001 ee")
            + b"EOF"
        )
        decoded = IPS.loads(data)
        assert [(p.addr, p.file_offset, p.original, p.patched) for p in decoded] == [
            (UNMAPPED, 5, b"", bytes.fromhex("aaddcccccc")),
            (UNMAPPED, 0x100, b"", b"\xee"),
        ]

    def test_empty_patch_list(self):
        assert IPS.dumps([]) == b"PATCHEOF"
        assert IPS.loads(b"PATCHEOF") == []

    def test_random_round_trips(self):
        rng = random.Random(0x1957)
        for _ in range(200):
            base = bytes(rng.getrandbits(8) for _ in range(2048))
            patches = file_patches(rng, base, rng.randrange(1, 15))
            for rle in (True, False):
                decoded = IPS.loads(IPS.dumps(patches, rle=rle))
                assert applied(base, decoded) == applied(base, patches)
                assert all(p.addr == UNMAPPED and p.original == b"" for p in decoded)

    def test_large_patch_is_split_into_max_size_records(self):
        rng = random.Random(7)
        payload = bytes(rng.getrandbits(8) for _ in range(2 * 0xFFFF + 1))
        data = IPS.dumps([Patch(UNMAPPED, 0x100, b"", payload)])
        assert record_offsets(data, 3, b"EOF") == [0x100, 0x100 + 0xFFFF, 0x100 + 2 * 0xFFFF]
        (decoded,) = IPS.loads(data)
        assert decoded.patched == payload

    def test_long_rle_run_is_split(self):
        data = IPS.dumps([Patch(UNMAPPED, 0, b"", b"\x01" * 0x10001)])
        assert data == b"PATCH" + bytes.fromhex("000000 0000 ffff 01 00ffff 0000 0002 01") + b"EOF"

    # -- the "EOF" offset edge case ------------------------------------------

    def test_patch_at_eof_offset_uses_read_byte(self):
        patch = Patch(UNMAPPED, IPS_EOF_OFFSET, b"", b"\x11\x22")
        requested = []

        def read_byte(offset):
            requested.append(offset)
            return 0xAB

        data = IPS.dumps([patch], read_byte=read_byte)
        assert requested == [IPS_EOF_OFFSET - 1]
        assert data == b"PATCH" + bytes.fromhex("454f45 0003 ab1122") + b"EOF"
        (decoded,) = IPS.loads(data)
        assert (decoded.file_offset, decoded.patched) == (IPS_EOF_OFFSET - 1, b"\xab\x11\x22")
        # Applying the decoded patch to a file whose byte at 0x454F45 is 0xAB is
        # identical to applying the original patch.
        window = bytearray(b"\xab\x00\x00\x00")
        window_base = IPS_EOF_OFFSET - 1
        assert applied(bytes(window), [decoded], offset=window_base) == applied(
            bytes(window), [patch], offset=window_base
        )

    @pytest.mark.parametrize("value", [None, 256, -1, True, "a"])
    def test_patch_at_eof_offset_without_usable_byte(self, value):
        patch = Patch(UNMAPPED, IPS_EOF_OFFSET, b"", b"\x11")
        with pytest.raises(FormatError, match="EOF"):
            IPS.dumps([patch], read_byte=lambda offset: value)
        with pytest.raises(FormatError):
            IPS.dumps([patch])

    def test_patch_at_eof_offset_merges_with_neighbour(self):
        before = Patch(UNMAPPED, IPS_EOF_OFFSET - 2, b"", b"\x01\x02")
        at = Patch(UNMAPPED, IPS_EOF_OFFSET, b"", b"\x03")
        data = IPS.dumps([at, before])
        assert record_offsets(data, 3, b"EOF") == [IPS_EOF_OFFSET - 2]
        (decoded,) = IPS.loads(data)
        assert decoded.patched == b"\x01\x02\x03"

    def test_record_split_never_lands_on_eof_offset(self):
        rng = random.Random(0xE0F)
        payload = bytes(rng.getrandbits(8) for _ in range(0x20000))
        start = IPS_EOF_OFFSET - 0xFFFF  # the natural split point is exactly 0x454F46
        data = IPS.dumps([Patch(UNMAPPED, start, b"", payload)])
        offsets = record_offsets(data, 3, b"EOF")
        assert IPS_EOF_OFFSET not in offsets
        assert IPS_EOF_OFFSET - 1 in offsets
        (decoded,) = IPS.loads(data)
        assert (decoded.file_offset, decoded.patched) == (start, payload)

    def test_rle_split_never_lands_on_eof_offset(self):
        start = IPS_EOF_OFFSET - 0xFFFF
        payload = b"\x5a" * 0x20000
        data = IPS.dumps([Patch(UNMAPPED, start, b"", payload)])
        offsets = record_offsets(data, 3, b"EOF")
        assert IPS_EOF_OFFSET not in offsets
        (decoded,) = IPS.loads(data)
        assert (decoded.file_offset, decoded.patched) == (start, payload)

    def test_rle_run_starting_at_eof_offset_is_moved_back(self):
        payload = b"\x41" * 10 + b"\x00" * 32  # the zero run starts at 0x454F46
        start = IPS_EOF_OFFSET - 10
        data = IPS.dumps([Patch(UNMAPPED, start, b"", payload)])
        assert IPS_EOF_OFFSET not in record_offsets(data, 3, b"EOF")
        (decoded,) = IPS.loads(data)
        assert (decoded.file_offset, decoded.patched) == (start, payload)
        same_value = b"\x00" * 10 + b"\x01" + b"\x00" * 32
        data = IPS.dumps([Patch(UNMAPPED, IPS_EOF_OFFSET - 11, b"", same_value)])
        assert IPS_EOF_OFFSET not in record_offsets(data, 3, b"EOF")
        assert IPS.loads(data)[0].patched == same_value

    def test_single_byte_record_before_eof_offset_is_absorbed(self):
        payload = b"\x41" + b"\x00" * 32  # the zero run would start at 0x454F46
        data = IPS.dumps([Patch(UNMAPPED, IPS_EOF_OFFSET - 1, b"", payload)])
        assert data == b"PATCH" + bytes.fromhex("454f45 0021") + payload + b"EOF"
        assert IPS.loads(data)[0].patched == payload

    def test_random_patches_around_eof_offset(self):
        rng = random.Random(0x454F46)
        window = 600
        window_base = IPS_EOF_OFFSET - 300
        base = bytes(rng.getrandbits(8) for _ in range(window))
        for _ in range(150):
            patches = []
            for _ in range(rng.randrange(1, 6)):
                start = rng.randrange(0, window - 1)
                size = rng.randrange(1, min(80, window - start) + 1)
                patched = bytes([rng.getrandbits(8)]) * size if rng.random() < 0.4 else bytes(
                    rng.getrandbits(8) for _ in range(size)
                )
                patches.append(Patch(UNMAPPED, window_base + start, b"", patched))
            data = IPS.dumps(patches, read_byte=lambda offset: base[offset - window_base])
            assert IPS_EOF_OFFSET not in record_offsets(data, 3, b"EOF")
            decoded = IPS.loads(data)
            assert applied(base, decoded, offset=window_base) == applied(base, patches, offset=window_base)

    # -- limits and malformed input --------------------------------------------

    def test_offset_limit(self):
        IPS.dumps([Patch(UNMAPPED, 0xFFFFFF, b"", b"\x01\x02")])
        with pytest.raises(FormatError, match="IPS32"):
            IPS.dumps([Patch(UNMAPPED, 0x1000000, b"", b"\x01")])
        with pytest.raises(FormatError):
            IPS.dumps([Patch(UNMAPPED, 0xFFFFFF, b"", bytes(range(256)) * 256)])

    def test_writer_rejects(self):
        with pytest.raises(FormatError, match="file offset"):
            IPS.dumps([Patch(0x1000, UNMAPPED, b"", b"\x01")])
        with pytest.raises(TypeError):
            IPS.dumps(["not a patch"])  # type: ignore[list-item]

    def test_truncation_suffix_is_accepted(self):
        data = b"PATCH" + bytes.fromhex("000010 0001 aa") + b"EOF" + b"\x00\x20\x00"
        assert [(p.file_offset, p.patched) for p in IPS.loads(data)] == [(0x10, b"\xaa")]

    @pytest.mark.parametrize(
        "data, message",
        [
            (b"", "header"),
            (b"PATC", "header"),
            (b"IPS32EEOF", "header"),
            (b"PATCH", "EOF"),
            (b"PATCHEO", "EOF"),
            (b"PATCH\x00\x00\x10", "size"),
            (b"PATCH\x00\x00\x10\x00", "size"),
            (b"PATCH\x00\x00\x10\x00\x05abc", "truncated"),
            (b"PATCH\x00\x00\x10\x00\x00\x00", "RLE"),
            (b"PATCH\x00\x00\x10\x00\x00\x00\x00\x41EOF", "zero"),
            (b"PATCHEOF\x00", "after"),
            (b"PATCHEOF\x00\x00\x00\x00", "after"),
            (b"PATCH\x00\x00\x10\x00\x01\x41", "EOF"),
        ],
    )
    def test_malformed(self, data, message):
        with pytest.raises(ParseError, match=message):
            IPS.loads(data)

    def test_rejects_text(self):
        with pytest.raises(TypeError):
            IPS.loads("PATCHEOF")
        with pytest.raises(TypeError):
            IPS.read(io.StringIO("PATCHEOF"))

    def test_limits(self, monkeypatch):
        rle_record = bytes.fromhex("000000 0000 ffff 00")
        monkeypatch.setattr(formats, "MAX_TOTAL_BYTES", 0x20000)
        with pytest.raises(ParseError, match="patched bytes"):
            IPS.loads(b"PATCH" + rle_record * 3 + b"EOF")
        with pytest.raises(ParseError, match="patched bytes"):
            IPS.loads(b"PATCH" + (bytes.fromhex("000000 ffff") + bytes(0xFFFF)) * 3 + b"EOF")
        monkeypatch.setattr(formats, "MAX_RECORDS", 2)
        with pytest.raises(ParseError, match="records"):
            IPS.loads(b"PATCH" + bytes.fromhex("000000 0001 00") * 3 + b"EOF")
        monkeypatch.setattr(formats, "MAX_RECORDS", 100)
        monkeypatch.setattr(formats, "MAX_PATCHES", 2)
        three = b"".join(bytes.fromhex(f"0000{n:02x} 0001 00") for n in (0, 2, 4))
        with pytest.raises(ParseError, match="patches"):
            IPS.loads(b"PATCH" + three + b"EOF")
        monkeypatch.setattr(formats, "MAX_INPUT_SIZE", 10)
        with pytest.raises(ParseError, match="larger"):
            IPS.loads(b"PATCH" + bytes(20) + b"EOF")
        with pytest.raises(ParseError, match="larger"):
            IPS.read(io.BytesIO(b"PATCH" + bytes(20) + b"EOF"))

    def test_streams(self):
        patch = Patch(UNMAPPED, 3, b"", b"\x01\x02")
        stream = io.BytesIO()
        IPS.write([patch], stream)
        stream.seek(0)
        assert [(p.file_offset, p.patched) for p in IPS.read(stream)] == [(3, b"\x01\x02")]

        class Trickle(io.RawIOBase):
            """Returns one byte per read() call."""

            def __init__(self, data):
                self._data = data

            def readable(self):
                return True

            def read(self, size=-1):
                chunk, self._data = self._data[:1], self._data[1:]
                return chunk

        assert len(IPS.read(Trickle(stream.getvalue()))) == 1
        assert IPS.read(io.BytesIO(b"PATCHEOF")) == []
        assert IPS.read(b"PATCHEOF") == [] and IPS.read(memoryview(b"PATCHEOF")) == []
        with pytest.raises(ParseError):
            IPS.read(io.BytesIO(b""))
        with pytest.raises(TypeError):
            IPS.read(object())


class TestIPS32:
    def test_known_answer(self):
        data = IPS32.dumps([Patch(UNMAPPED, 0x01000000, b"", b"\xaa")])
        assert data == b"IPS32" + bytes.fromhex("01000000 0001 aa") + b"EEOF"
        (decoded,) = IPS32.loads(data)
        assert decoded.file_offset == 0x01000000

    def test_rle_and_round_trip(self):
        rng = random.Random(0x3232)
        for _ in range(100):
            base = bytes(rng.getrandbits(8) for _ in range(1024))
            patches = [p.copy(file_offset=p.file_offset + 0x7FFF0000) for p in file_patches(rng, base, 6)]
            decoded = IPS32.loads(IPS32.dumps(patches))
            assert applied(base, decoded, offset=0x7FFF0000) == applied(base, patches, offset=0x7FFF0000)

    def test_eeof_offset_edge_case(self):
        patch = Patch(UNMAPPED, IPS32_EOF_OFFSET, b"", b"\x01")
        with pytest.raises(FormatError):
            IPS32.dumps([patch])
        data = IPS32.dumps([patch], read_byte=lambda offset: 0x7F)
        assert record_offsets(data, 4, b"EEOF") == [IPS32_EOF_OFFSET - 1]
        assert IPS32.loads(data)[0].patched == b"\x7f\x01"
        # The 3-byte IPS marker value is an ordinary offset for IPS32.
        assert IPS32.dumps([Patch(UNMAPPED, IPS_EOF_OFFSET, b"", b"\x01")])

    def test_split_avoids_eeof_offset(self):
        payload = bytes(range(256)) * 512
        start = IPS32_EOF_OFFSET - 0xFFFF
        data = IPS32.dumps([Patch(UNMAPPED, start, b"", payload)])
        assert IPS32_EOF_OFFSET not in record_offsets(data, 4, b"EEOF")
        assert IPS32.loads(data)[0].patched == payload

    def test_random_patches_around_eeof_offset(self):
        rng = random.Random(0x45454F46)
        window_base = IPS32_EOF_OFFSET - 200
        base = bytes(rng.getrandbits(8) for _ in range(400))
        for _ in range(100):
            patches = []
            for _ in range(rng.randrange(1, 5)):
                start = rng.randrange(0, 399)
                size = rng.randrange(1, min(60, 400 - start) + 1)
                patched = bytes([rng.getrandbits(8)]) * size if rng.random() < 0.4 else bytes(
                    rng.getrandbits(8) for _ in range(size)
                )
                patches.append(Patch(UNMAPPED, window_base + start, b"", patched))
            data = IPS32.dumps(patches, read_byte=lambda offset: base[offset - window_base])
            assert IPS32_EOF_OFFSET not in record_offsets(data, 4, b"EEOF")
            decoded = IPS32.loads(data)
            assert applied(base, decoded, offset=window_base) == applied(base, patches, offset=window_base)

    def test_offset_limit(self):
        IPS32.dumps([Patch(UNMAPPED, 0xFFFFFFFF, b"", b"\x01")])
        with pytest.raises(FormatError):
            IPS32.dumps([Patch(UNMAPPED, 0x100000000, b"", b"\x01")])

    def test_truncation_suffix_and_errors(self):
        good = b"IPS32" + bytes.fromhex("00000010 0001 aa") + b"EEOF"
        assert len(IPS32.loads(good + b"\x00\x00\x01\x00")) == 1
        for bad in (good + b"\x00", good[:-1], b"PATCHEOF", b"IPS32", b"IPS32\x00\x00\x00\x10\x00"):
            with pytest.raises(ParseError):
                IPS32.loads(bad)


# ------------------------------------------------------------------------- DIF


DIF_SAMPLE = (
    "This difference file has been created by Patch Ledger\n"
    "\n"
    "sample.exe\n"
    "00001000: 74 EB\n"
    "00001001: 05 90\n"
)


class TestDIF:
    def test_known_answer(self):
        patch = Patch(UNMAPPED, 0x1000, b"\x74\x05", b"\xeb\x90")
        assert DIF.dumps([patch], filename="sample.exe").decode() == DIF_SAMPLE

    def test_unchanged_bytes_are_omitted(self):
        patch = Patch(0x401000, 0x1000, b"\x74\x05\x90", b"\xeb\x05\xc3")
        text = DIF.dumps([patch]).decode()
        assert text.splitlines()[3:] == ["00001000: 74 EB", "00001002: 90 C3"]
        assert text.splitlines()[2] == "input"

    def test_reads_ida_style_file(self):
        raw = (
            "\ufeffThis difference file has been created by IDA\r\n"
            "\r\n"
            "calc.exe\r\n"
            "000000000000A2E1: 74 EB\r\n"
            "000000000000a2e2: 05 90\r\n"
            "\r\n"
            "0000000000000010:00 01\r\n"
        ).encode("utf-8")
        patches = DIF.loads(raw)
        assert [(p.addr, p.file_offset, p.original, p.patched) for p in patches] == [
            (UNMAPPED, 0x10, b"\x00", b"\x01"),
            (UNMAPPED, 0xA2E1, b"\x74\x05", b"\xeb\x90"),
        ]

    def test_header_only_and_unsorted_input(self):
        assert DIF.loads(b"This difference file has been created by IDA\n\nfile.bin\n") == []
        assert DIF.loads(b"THIS DIFFERENCE FILE was made by hand") == []
        text = "This difference file\nname\n00000003: 00 03\n00000001: 00 01\n00000002: 00 02\n"
        (patch,) = DIF.loads(text)
        assert (patch.file_offset, patch.patched) == (1, b"\x01\x02\x03")

    def test_width(self):
        patch = Patch(UNMAPPED, 0x1_0000_0000, b"\x00", b"\x01")
        assert DIF.dumps([patch]).decode().splitlines()[3] == "0000000100000000: 00 01"
        assert DIF.dumps([Patch(UNMAPPED, 5, b"\x00", b"\x01")], width=4).decode().splitlines()[3] == "0005: 00 01"
        with pytest.raises(FormatError):
            DIF.dumps([Patch(UNMAPPED, 0x10000, b"\x00", b"\x01")], width=4)
        for width in (0, 17, True, "8"):
            with pytest.raises(ValueError):
                DIF.dumps([Patch(UNMAPPED, 5, b"\x00", b"\x01")], width=width)

    def test_round_trip_keeps_original_bytes(self):
        rng = random.Random(0xD1F)
        for _ in range(150):
            base = bytes(rng.getrandbits(8) for _ in range(1500))
            patches = file_patches(rng, base, rng.randrange(1, 10))
            decoded = DIF.loads(DIF.dumps(patches, filename="x.bin"))
            assert applied(base, decoded) == applied(base, patches)
            for patch in decoded:
                assert patch.original == base[patch.file_offset : patch.file_end]

    def test_writer_rejects(self):
        with pytest.raises(FormatError, match="original"):
            DIF.dumps([Patch(UNMAPPED, 1, b"", b"\x01")])
        with pytest.raises(FormatError, match="file offset"):
            DIF.dumps([Patch(1, UNMAPPED, b"\x00", b"\x01")])
        with pytest.raises(FormatError):
            DIF.dumps([Patch(UNMAPPED, 1, b"\x00", b"\x01")], filename="a\nb")
        assert DIF.dumps([], filename="  ").decode().splitlines()[2] == "input"
        assert DIF.dumps([], filename=None).decode().splitlines()[2] == "input"  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            DIF.dumps([], filename=5)  # type: ignore[arg-type]
        with pytest.raises(FormatError, match="too long"):
            DIF.dumps([], filename="x" * formats.MAX_LINE_LENGTH)
        with pytest.raises(TypeError):
            DIF.dumps(["patch"])  # type: ignore[list-item]

    def test_text_input_limit(self, monkeypatch):
        monkeypatch.setattr(formats, "MAX_INPUT_SIZE", 16)
        with pytest.raises(ParseError, match="larger"):
            DIF.loads("This difference file\n" + "\n" * 20)
        with pytest.raises(ParseError, match="larger"):
            DIF.loads(b"This difference file\n" + b"\n" * 20)
        with pytest.raises(ParseError, match="larger"):
            IPS.read(b"PATCH" + bytes(20))

    def test_non_utf8_file_name_is_tolerated(self):
        raw = b"This difference file\n\nna\xefve.exe\n00000001: 00 01\n"
        assert len(DIF.loads(raw)) == 1

    @pytest.mark.parametrize(
        "text, message",
        [
            ("", "header"),
            ("\n\n", "header"),
            ("00000001: 00 01\n", "header"),
            ("This difference file\nname\nother name\n", "not a DIF record"),
            ("This difference file\n00000001: 00 01\nbroken\n", "not a DIF record"),
            ("This difference file\n00000001: 00 01\n00000001: 00 02\n", "more than once"),
            ("This difference file\nname\n00000001: 000 01\n", "not a DIF record"),
            ("This difference file\nname\n00000000000000001: 00 01\n", "not a DIF record"),
            ("This difference file\nname\n00000001 00 01\n", "not a DIF record"),
            ("This difference file\nFFFFFFFFFFFFFFFF: 00 01\nname\n", "not a DIF record"),
        ],
    )
    def test_malformed(self, text, message):
        with pytest.raises(ParseError, match=message):
            DIF.loads(text)

    def test_limits(self, monkeypatch):
        long_line = "This difference file\n" + "x" * (formats.MAX_LINE_LENGTH + 10) + "\n"
        with pytest.raises(ParseError, match="longer"):
            DIF.loads(long_line)
        monkeypatch.setattr(formats, "MAX_LINES", 5)
        with pytest.raises(ParseError, match="lines"):
            DIF.loads("This difference file\n" + "\n" * 10)
        monkeypatch.setattr(formats, "MAX_LINES", 1000)
        monkeypatch.setattr(formats, "MAX_RECORDS", 2)
        with pytest.raises(ParseError, match="records"):
            DIF.loads("This difference file\nn\n" + "".join(f"{i:08X}: 00 01\n" for i in range(3)))
        monkeypatch.setattr(formats, "MAX_RECORDS", 100)
        monkeypatch.setattr(formats, "MAX_PATCHES", 1)
        with pytest.raises(ParseError, match="patches"):
            DIF.loads("This difference file\nn\n00000001: 00 01\n00000005: 00 01\n")

    def test_last_offset_of_the_address_space(self):
        (patch,) = DIF.loads("This difference file\nn\nFFFFFFFFFFFFFFFF: 00 01\n")
        assert patch.file_offset == 0xFFFFFFFFFFFFFFFF


# ----------------------------------------------------------------------- x64dbg


X64_SAMPLE = ">sample.exe\n0000000000001000:74->EB\n0000000000001001:05->90\n"


class TestX64dbg:
    def test_known_answer(self):
        patch = Patch(0x401000, UNMAPPED, b"\x74\x05", b"\xeb\x90")
        assert X64DBG.dumps([patch], module="sample.exe", image_base=0x400000).decode() == X64_SAMPLE

    def test_32bit_width_and_unchanged_bytes(self):
        patch = Patch(0x401000, 0x400, b"\x74\x05\x90", b"\xeb\x05\xc3")
        text = X64DBG.dumps([patch], module="app.exe", image_base=0x400000, width=8).decode()
        assert text == ">app.exe\n00001000:74->EB\n00001002:90->C3\n"

    def test_reads_with_image_base(self):
        (patch,) = X64DBG.loads(X64_SAMPLE.encode(), image_base=0x140000000)
        assert (patch.addr, patch.file_offset) == (0x140001000, UNMAPPED)
        assert (patch.original, patch.patched) == (b"\x74\x05", b"\xeb\x90")
        (rva,) = X64DBG.loads(X64_SAMPLE)
        assert rva.addr == 0x1000

    def test_reads_x64dbg_style_variations(self):
        raw = (
            ">Calc.EXE\r\n"
            "0000000140001000 : 74 -> eb\r\n"
            "\r\n"
            "0x1001:0x5->0x90\r\n"
            "\t1003:0->1\n"
        )
        patches = X64DBG.loads(raw, module="calc.exe")
        assert [(p.addr, p.original, p.patched) for p in patches] == [
            (0x1001, b"\x05", b"\x90"),
            (0x1003, b"\x00", b"\x01"),
            (0x140001000, b"\x74", b"\xeb"),
        ]

    def test_modules(self):
        raw = ">a.dll\n1000:00->01\n>b.dll\n2000:00->02\n>a.dll\n1001:00->03\n"
        modules = X64DBG.loads_modules(raw)
        assert list(modules) == ["a.dll", "b.dll"]
        assert [(p.addr, p.patched) for p in modules["a.dll"]] == [(0x1000, b"\x01\x03")]
        assert X64DBG.read_modules(io.BytesIO(raw.encode())).keys() == modules.keys()
        with pytest.raises(ParseError, match="several modules"):
            X64DBG.loads(raw)
        assert X64DBG.loads(raw, module="B.DLL")[0].patched == b"\x02"
        with pytest.raises(ParseError, match="no patches for module"):
            X64DBG.loads(raw, module="c.dll")
        assert X64DBG.loads(">only.exe\n") == []
        assert X64DBG.loads("") == []

    def test_select_module(self):
        one = [Patch(1, UNMAPPED, b"", b"\x01")]
        assert select_module({}, None) == []
        assert select_module({"x": one}, None) == one
        assert select_module({"X.exe": one, "x.exe": []}, "x.exe") == []
        with pytest.raises(ParseError, match="no patches"):
            select_module({"X.exe": one, "x.EXE": one}, "x.exe")

    def test_select_module_messages_list_short_names_in_full(self):
        one = [Patch(1, UNMAPPED, b"", b"\x01")]
        modules = {"b.dll": one, "a.dll": one}
        with pytest.raises(ParseError) as excinfo:
            select_module(modules, None)
        assert str(excinfo.value) == "file has patches for several modules: a.dll, b.dll"
        with pytest.raises(ParseError) as excinfo:
            select_module(modules, "c.dll")
        assert str(excinfo.value) == "no patches for module 'c.dll' (file has: a.dll, b.dll)"
        with pytest.raises(ParseError, match=r"\(file has: none\)"):
            select_module({}, "c.dll")

    def test_select_module_messages_are_bounded(self):
        """4096 modules with 4095-character names (what loads_modules accepts) and a
        long requested name still give an error message under 1 KiB."""
        one = [Patch(1, UNMAPPED, b"", b"\x01")]
        many = {f"{n:04d}" + "m" * 4091: one for n in range(4096)}
        with pytest.raises(ParseError, match="several modules: 0000m") as excinfo:
            select_module(many, None)
        assert len(str(excinfo.value)) <= 1024 and str(excinfo.value).endswith("and 4086 more")
        with pytest.raises(ParseError, match="no patches for module 'qqq") as excinfo:
            select_module(many, "q" * 5000)
        assert len(str(excinfo.value)) <= 1024 and "and 4086 more" in str(excinfo.value)

    def test_round_trip(self):
        rng = random.Random(0x1337)
        for _ in range(150):
            base = bytes(rng.getrandbits(8) for _ in range(1200))
            image_base = rng.choice((0x400000, 0x140000000, 0))
            patches = [
                Patch(image_base + p.file_offset, UNMAPPED, p.original, p.patched)
                for p in file_patches(rng, base, rng.randrange(1, 8))
            ]
            data = X64DBG.dumps(patches, module="m.exe", image_base=image_base)
            decoded = X64DBG.loads(data, image_base=image_base)
            assert applied(base, decoded, "addr", image_base) == applied(base, patches, "addr", image_base)
            for patch in decoded:
                start = patch.addr - image_base
                assert patch.original == base[start : start + patch.size]

    def test_writer_rejects(self):
        good = Patch(0x401000, UNMAPPED, b"\x00", b"\x01")
        with pytest.raises(FormatError, match="below the image base"):
            X64DBG.dumps([good], module="m", image_base=0x500000)
        with pytest.raises(FormatError, match="virtual address"):
            X64DBG.dumps([Patch(UNMAPPED, 1, b"\x00", b"\x01")], module="m", image_base=0)
        with pytest.raises(FormatError, match="original"):
            X64DBG.dumps([Patch(1, UNMAPPED, b"", b"\x01")], module="m", image_base=0)
        with pytest.raises(FormatError):
            X64DBG.dumps([good], module="a\nb", image_base=0)
        with pytest.raises(FormatError):
            X64DBG.dumps([good], module="   ", image_base=0)
        with pytest.raises(FormatError, match="RVA"):
            X64DBG.dumps([good], module="m", image_base=0, width=4)
        with pytest.raises(ValueError):
            X64DBG.dumps([good], module="m", image_base=-1)
        with pytest.raises(ValueError):
            X64DBG.loads(X64_SAMPLE, image_base=True)
        with pytest.raises(TypeError):
            X64DBG.dumps([good], module=None, image_base=0)  # type: ignore[arg-type]

    @pytest.mark.parametrize(
        "text, message",
        [
            ("1000:00->01\n", "before the first"),
            (">\n1000:00->01\n", "empty module name"),
            (">m\n1000:00-01\n", "not an x64dbg"),
            (">m\n1000:000->01\n", "not an x64dbg"),
            (">m\n10000000000000000:00->01\n", "not an x64dbg"),
            (">m\nzz:00->01\n", "not an x64dbg"),
            (">m\n1000:00->01\n1000:00->02\n", "more than once"),
        ],
    )
    def test_malformed(self, text, message):
        with pytest.raises(ParseError, match=message):
            X64DBG.loads(text)

    def test_limits(self, monkeypatch):
        with pytest.raises(ParseError, match="overflows"):
            X64DBG.loads(">m\nFFFFFFFFFFFFFFF0:00->01\n", image_base=0x100)
        monkeypatch.setattr(formats, "MAX_MODULES", 2)
        with pytest.raises(ParseError, match="modules"):
            X64DBG.loads(">a\n>b\n>c\n")
        monkeypatch.setattr(formats, "MAX_RECORDS", 1)
        with pytest.raises(ParseError, match="records"):
            X64DBG.loads(">a\n1:00->01\n2:00->01\n")
        monkeypatch.setattr(formats, "MAX_RECORDS", 100)
        monkeypatch.setattr(formats, "MAX_PATCHES", 1)
        with pytest.raises(ParseError, match="patches"):
            X64DBG.loads(">a\n1:00->01\n>b\n1:00->01\n", module="a")


# ------------------------------------------------------------------------- JSON


class TestJSON:
    def test_document_structure(self):
        patch = Patch(0x401000, 0x400, b"\x74", b"\xeb", group="g", note="n", enabled=False)
        document = json.loads(JSON.dumps([patch]))
        assert document == {
            "format": "patch-ledger",
            "version": 1,
            "patches": [
                {
                    "id": patch.patch_id,
                    "addr": 0x401000,
                    "file_offset": 0x400,
                    "original": "74",
                    "patched": "eb",
                    "group": "g",
                    "note": "n",
                    "enabled": False,
                }
            ],
        }

    def test_round_trip_is_lossless(self):
        patches = [
            Patch(0x401000, 0x400, b"\x74\x05", b"\xeb\x05", group="crack", note="\u30b8\u30e3\u30f3\u30d7", enabled=False),
            Patch(UNMAPPED, 0x1700, b"", b"\x00" * 5),
            Patch(0x403300, UNMAPPED, b"\x00", b"\x01", patch_id="custom-1"),
        ]
        assert JSON.loads(JSON.dumps(patches)) == patches
        assert JSON.loads(JSON.dumps(patches, indent=None)) == patches
        assert patches_from_json(patches_to_json(patches)) == patches
        assert " " not in patches_to_json(patches[1:2])

    def test_minimal_entries_and_bom(self):
        text = '\ufeff{"version": 1, "patches": [{"addr": 16, "file_offset": null, "patched": "90"}]}'
        (patch,) = JSON.loads(text.encode("utf-8"))
        assert (patch.addr, patch.file_offset, patch.patched, patch.enabled) == (16, UNMAPPED, b"\x90", True)

    @pytest.mark.parametrize(
        "text, message",
        [
            ("", "invalid JSON"),
            ("{", "invalid JSON"),
            ("[]", "must be an object"),
            ('{"version": 1, "patches": []', "invalid JSON"),
            ('{"format": "other", "version": 1, "patches": []}', "not a Patch Ledger"),
            ('{"patches": []}', "version"),
            ('{"version": true, "patches": []}', "version"),
            ('{"version": "1", "patches": []}', "version"),
            ('{"version": 2, "patches": []}', "unsupported version"),
            ('{"version": 1}', "'patches' must be a list"),
            ('{"version": 1, "patches": {}}', "'patches' must be a list"),
            ('{"version": 1, "patches": [5]}', "patch #0"),
            ('{"version": 1, "patches": [{"addr": 1, "file_offset": 1, "patched": "9"}]}', "patch #0"),
            ('{"version": 1, "patches": [{"addr": 1, "file_offset": 1, "patched": ""}]}', "patch #0"),
            ('{"version": 1, "patches": [{"addr": null, "file_offset": null, "patched": "90"}]}', "patch #0"),
            ('{"version": 1, "patches": [{"addr": -2, "file_offset": 1, "patched": "90"}]}', "patch #0"),
            (
                '{"version": 1, "patches": [{"addr": 1, "file_offset": 1, "patched": "90", "original": "0000"}]}',
                "patch #0",
            ),
            (
                '{"version": 1, "patches": [{"id": "a", "addr": 1, "file_offset": 1, "patched": "90"},'
                ' {"id": "a", "addr": 2, "file_offset": 2, "patched": "90"}]}',
                "duplicate id",
            ),
            ('{"version": 1, "version": 1, "patches": []}', "duplicate key"),
            ('{"version": 1.0, "patches": []}', "floating point"),
            ('{"version": 1, "patches": [], "x": NaN}', "NaN"),
            ('{"version": 1, "patches": [], "x": -Infinity}', "Infinity"),
            ('{"version": 1, "patches": [], "x": 1' + "0" * 60 + "}", "too long"),
            ('{"version": 1, "patches": [], "x": ' + "[" * 100000 + "]" * 100000 + "}", "invalid JSON"),
        ],
    )
    def test_malformed(self, text, message):
        with pytest.raises(ParseError, match=message):
            JSON.loads(text)

    def test_invalid_utf8(self):
        with pytest.raises(ParseError, match="UTF-8"):
            JSON.loads(b'{"version": 1, "patches": [], "x": "\xff"}')

    @pytest.mark.parametrize("patch_id", ["x" * (1 << 20), "\U000f0000" * (256 * 1024 // 4)])
    def test_a_huge_invalid_id_gives_a_short_message(self, patch_id):
        """The message reaches the log and a message box, so it must not repeat the id."""
        entry = {"id": patch_id, "addr": 4096, "file_offset": 0, "patched": "90"}
        document = {"format": "patch-ledger", "version": 1, "patches": [entry]}
        for data in (json.dumps(document).encode("ascii"), json.dumps(document, ensure_ascii=False).encode("utf-8")):
            with pytest.raises(ParseError, match="patch #0: invalid patch id") as excinfo:
                JSON.loads(data)
            assert len(str(excinfo.value)) <= 1024

    def test_limits(self, monkeypatch):
        entry = '{"addr": 1, "file_offset": 1, "patched": "' + "00" * 10 + '"}'
        monkeypatch.setattr(formats, "MAX_PATCHES", 1)
        with pytest.raises(ParseError, match="more than 1 patches"):
            JSON.loads('{"version": 1, "patches": [%s, %s]}' % (entry, entry.replace('"addr": 1', '"addr": 2')))
        monkeypatch.setattr(formats, "MAX_PATCHES", 10)
        monkeypatch.setattr(formats, "MAX_TOTAL_BYTES", 15)
        with pytest.raises(ParseError, match="patched bytes"):
            JSON.loads('{"version": 1, "patches": [%s, %s]}' % (entry, entry))
        monkeypatch.setattr(formats, "MAX_INPUT_SIZE", 8)
        with pytest.raises(ParseError, match="larger"):
            patches_from_json('{"version": 1, "patches": []}')
        with pytest.raises(TypeError):
            patches_from_json(b"{}")  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            patches_to_json([object()])  # type: ignore[list-item]


# --------------------------------------------------------------------- registry


class TestRegistry:
    def test_lookup(self):
        assert get_format("IPS") is IPS and get_format("ips32") is IPS32
        assert set(FORMATS) == {"ips", "ips32", "dif", "json", "x64dbg"}
        with pytest.raises(ValueError):
            get_format("bsdiff")
        with pytest.raises(ValueError):
            get_format(None)  # type: ignore[arg-type]
        assert repr(IPS) == "<IPSFormat ips>"

    @pytest.mark.parametrize("name", sorted(FORMATS))
    def test_stream_round_trip(self, name):
        fmt = FORMATS[name]
        patch = Patch(0x401000, 0x400, b"\x74\x05", b"\xeb\x05")
        options = {"module": "m.exe", "image_base": 0x400000} if name == "x64dbg" else {}
        stream = io.BytesIO()
        fmt.write([patch], stream, **options)
        stream.seek(0)
        read_options = {"image_base": 0x400000} if name == "x64dbg" else {}
        (decoded,) = fmt.read(stream, **read_options)
        assert decoded.patched[:1] == b"\xeb"
        if fmt.binary:
            with pytest.raises(TypeError):
                fmt.loads("text")
        else:
            assert fmt.loads(stream.getvalue().decode("utf-8"), **read_options)
            assert fmt.read(io.StringIO(stream.getvalue().decode("utf-8")), **read_options)

    def test_base_class_is_abstract(self):
        base = formats.PatchFormat()
        with pytest.raises(NotImplementedError):
            base.dumps([])
        with pytest.raises(NotImplementedError):
            base.loads(b"")

    def test_mixed_stream_types_are_rejected(self):
        class Mixed:
            def __init__(self):
                self.parts = [b"PATCH", "EOF"]

            def read(self, size=-1):
                return self.parts.pop(0) if self.parts else b""

        with pytest.raises(TypeError):
            IPS.read(Mixed())

        class Weird:
            def read(self, size=-1):
                return 5

        with pytest.raises(TypeError):
            IPS.read(Weird())
        with pytest.raises(TypeError):
            DIF.loads(5)
        with pytest.raises(TypeError):
            IPS.loads(5)

    def test_registry_is_read_only(self):
        with pytest.raises(TypeError):
            FORMATS["x"] = IPS  # type: ignore[index]
        assert not isinstance(FORMATS, dict)
        assert FORMATS["ips"] is IPS and sorted(FORMATS) == ["dif", "ips", "ips32", "json", "x64dbg"]


def test_core_modules_keep_no_mutable_module_state():
    """No module of the core binds a dict, list, set or bytearray at module level."""
    names = [info.name for info in pkgutil.iter_modules(core.__path__)]
    assert {"formats", "manager", "report", "differ", "models"} <= set(names)
    for name in names:
        module = importlib.import_module(f"patch_ledger.core.{name}")
        for attribute, value in vars(module).items():
            if attribute.startswith("__") and attribute.endswith("__"):
                continue  # __all__, __builtins__, __annotations__, ...
            assert not isinstance(value, (dict, list, set, bytearray)), f"{name}.{attribute}"


# ---------------------------------------------------------------- RLE planning


def _reference_runs(data: bytes) -> list[tuple[int, int]]:
    """The single whole-buffer regex the windowed search replaces."""
    return [match.span() for match in re.finditer(rb"(.)\1{15,}", data, re.DOTALL)]


def _planted(rng: random.Random, size: int, window: int) -> bytes:
    """Random bytes with runs of 15, 16, 17 and longer bytes, many across window edges."""
    if rng.random() < 0.3:
        data = bytearray(rng.choice((0, 1)) for _ in range(size))  # many natural runs
    else:
        data = bytearray(rng.getrandbits(8) for _ in range(size))
    for _ in range(rng.randrange(1, 14)):
        length = rng.choice((15, 16, 17, rng.randrange(1, 40), window + 5, 2 * window + 17, 3 * window))
        length = min(length, size)
        if rng.random() < 0.6:
            edge = window * rng.randrange(1, max(2, size // window + 1))
            start = edge - rng.randrange(0, 20)
        else:
            start = rng.randrange(0, size)
        start = max(0, min(start, size - length))
        data[start : start + length] = bytes([rng.getrandbits(8)]) * length
    return bytes(data)


class TestRleRuns:
    @pytest.mark.parametrize("window", [17, 31, 64, 4096])
    def test_equals_the_whole_buffer_regex(self, window):
        rng = random.Random(0x16 + window)
        for _ in range(250):
            size = rng.randrange(0, 3 * window + 200) if window < 4096 else rng.randrange(0, 9000)
            data = _planted(rng, size, window) if size else b""
            assert list(formats._rle_runs(data, window=window)) == _reference_runs(data)

    def test_edge_cases(self):
        for window in (17, 31, 64):
            for length in (15, 16, 17, window - 1, window, window + 1, 5 * window):
                for start in range(0, 2 * window + 3):
                    data = bytes(i % 7 + 3 for i in range(start)) + b"\x01" * length + b"\x02\x03"
                    assert list(formats._rle_runs(data, window=window)) == _reference_runs(data)
        assert list(formats._rle_runs(b"\x00" * 100, window=17)) == [(0, 100)]
        assert list(formats._rle_runs(b"\x00" * 15)) == []
        assert list(formats._rle_runs(b"")) == []
        for window in (0, 15, 16):
            with pytest.raises(ValueError):
                list(formats._rle_runs(b"\x00" * 32, window=window))

    @pytest.mark.parametrize("fmt", [IPS, IPS32], ids=["ips", "ips32"])
    def test_encodings_match_the_whole_buffer_regex(self, fmt, monkeypatch):
        rng = random.Random(0x1E5 + fmt.offset_size)
        cases = []
        for _ in range(120):
            base = bytes(rng.getrandbits(8) for _ in range(3000))
            patches = []
            for _ in range(rng.randrange(1, 8)):
                start = rng.randrange(0, 2900)
                size = rng.randrange(1, min(200, 3000 - start) + 1)
                pieces = bytearray()
                while len(pieces) < size:
                    if rng.random() < 0.5:
                        pieces += bytes([rng.getrandbits(8)]) * rng.randrange(1, 40)
                    else:
                        pieces += bytes(rng.getrandbits(8) for _ in range(rng.randrange(1, 10)))
                patches.append(Patch(UNMAPPED, start, base[start : start + size], bytes(pieces[:size])))
            cases.append(patches)
        cases.append([Patch(UNMAPPED, 0, b"", b"\x00" * 0x20005)])  # longer than one record
        windowed = [fmt.dumps(patches) for patches in cases]
        monkeypatch.setattr(formats, "_rle_runs", lambda data, window=None: iter(_reference_runs(data)))
        assert [fmt.dumps(patches) for patches in cases] == windowed

    @pytest.mark.skipif(os.environ.get("PATCH_LEDGER_PERF") != "1", reason="set PATCH_LEDGER_PERF=1")
    def test_long_runs_release_the_gil(self):
        size = 32 << 20
        for data in (b"\x00" * size, random.Random(5).randbytes(size)):
            gaps: list[float] = []
            done = threading.Event()

            def ticker() -> None:
                last = time.perf_counter()
                while not done.is_set():
                    time.sleep(0.001)
                    now = time.perf_counter()
                    gaps.append(now - last)
                    last = now

            thread = threading.Thread(target=ticker)
            thread.start()
            try:
                list(formats._rle_runs(data))
            finally:
                done.set()
                thread.join()
            assert max(gaps) < 0.2


# ---------------------------------------------------------- batched text writers


def _reference_dif(patches, *, filename="input", width=None) -> bytes:
    """DIFFormat.dumps as it was before the output was written in batches."""
    name = formats._plain_name(filename, "filename", default="input")
    merged = formats._prepare(patches, space="file", need_original=True)
    highest = max((patch.file_end - 1 for patch in merged), default=0)
    digits = width if width is not None else (8 if highest <= 0xFFFFFFFF else 16)
    lines = [DIF.header, "", name]
    for patch in merged:
        for index, (old, new) in enumerate(zip(patch.original, patch.patched)):
            if old != new:
                lines.append(f"{patch.file_offset + index:0{digits}X}: {old:02X} {new:02X}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def _reference_x64dbg(patches, *, module, image_base, width=16) -> bytes:
    """X64dbgFormat.dumps as it was before the output was written in batches."""
    merged = formats._prepare(patches, space="va", need_original=True)
    lines = [">" + module]
    for patch in merged:
        for index, (old, new) in enumerate(zip(patch.original, patch.patched)):
            if old != new:
                lines.append(f"{patch.addr + index - image_base:0{width}X}:{old:02X}->{new:02X}")
    return ("\n".join(lines) + "\n").encode("utf-8")


class TestBatchedWriters:
    def _cases(self, seed):
        rng = random.Random(seed)
        base = bytes(rng.getrandbits(8) for _ in range(160_000))
        cases = []
        for _ in range(40):
            cases.append(file_patches(rng, base, rng.randrange(1, 12)))
        big = Patch(UNMAPPED, 5000, base[5000:75_000], bytes(byte ^ 0x5A for byte in base[5000:75_000]))
        cases.append([big] + file_patches(rng, base, 5))  # more than 65,536 changed bytes
        return cases

    def test_dif_output_is_unchanged(self):
        for patches in self._cases(0xD1FF):
            assert DIF.dumps(patches, filename="x.bin") == _reference_dif(patches, filename="x.bin")
        assert DIF.dumps([]) == _reference_dif([])

    def test_x64dbg_output_is_unchanged(self):
        for patches in self._cases(0x1338):
            moved = [Patch(0x400000 + p.file_offset, UNMAPPED, p.original, p.patched) for p in patches]
            assert X64DBG.dumps(moved, module="m.exe", image_base=0x400000) == _reference_x64dbg(
                moved, module="m.exe", image_base=0x400000
            )
        assert X64DBG.dumps([], module="m", image_base=0) == _reference_x64dbg([], module="m", image_base=0)

    def test_batch_boundary(self, monkeypatch):
        monkeypatch.setattr(formats, "_WRITE_BATCH", 3)
        patch = Patch(UNMAPPED, 0x10, bytes(10), bytes(range(1, 11)))
        assert DIF.dumps([patch]) == _reference_dif([patch])
        moved = Patch(0x1010, UNMAPPED, bytes(10), bytes(range(1, 11)))
        assert X64DBG.dumps([moved], module="m", image_base=0x1000) == _reference_x64dbg(
            [moved], module="m", image_base=0x1000
        )


# ------------------------------------------------------------------ JSON limits


class TestJSONVersionsAndLimits:
    def test_newer_versions_are_reported_as_such(self):
        for version in (2, 99):
            with pytest.raises(NewerVersionError, match="newer Patch Ledger"):
                patches_from_json('{"format": "patch-ledger", "version": %d, "patches": []}' % version)
            with pytest.raises(NewerVersionError):
                JSON.loads(b'{"version": %d, "patches": []}' % version)
        for version in (0, -1):
            with pytest.raises(ParseError, match="unsupported version") as excinfo:
                patches_from_json('{"version": %d, "patches": []}' % version)
            assert not isinstance(excinfo.value, NewerVersionError)

    def test_the_text_limit_can_be_lifted(self, monkeypatch):
        text = '{"version": 1, "patches": []}'
        monkeypatch.setattr(formats, "MAX_INPUT_SIZE", 8)
        with pytest.raises(ParseError, match="larger than 8"):
            patches_from_json(text)
        assert patches_from_json(text, max_chars=None) == []
        assert patches_from_json(text, max_chars=len(text)) == []
        with pytest.raises(ParseError, match="larger than 4"):
            patches_from_json(text, max_chars=4)
        entry = '{"addr": 1, "file_offset": 1, "patched": "9090"}'
        monkeypatch.setattr(formats, "MAX_PATCHES", 0)
        with pytest.raises(ParseError, match="patches"):
            patches_from_json('{"version": 1, "patches": [%s]}' % entry, max_chars=None)
        monkeypatch.setattr(formats, "MAX_PATCHES", 10)
        monkeypatch.setattr(formats, "MAX_TOTAL_BYTES", 1)
        with pytest.raises(ParseError, match="patched bytes"):
            patches_from_json('{"version": 1, "patches": [%s]}' % entry, max_chars=None)


def test_x64dbg_rebase_matches_loads():
    rvas = select_module(X64DBG.loads_modules(X64_SAMPLE), None)
    rebased = X64DBG.rebase(rvas, 0x140000000)
    loaded = X64DBG.loads(X64_SAMPLE, image_base=0x140000000)
    assert [(p.addr, p.original, p.patched) for p in rebased] == [(p.addr, p.original, p.patched) for p in loaded]
    assert [p.addr for p in rvas] == [0x1000]  # the input is not modified
    same = X64DBG.rebase(rvas, 0)
    assert same == rvas and same is not rvas
    for bad in (-1, True, "0"):
        with pytest.raises(ValueError):
            X64DBG.rebase(rvas, bad)  # type: ignore[arg-type]
    with pytest.raises(ParseError, match="overflows"):
        X64DBG.rebase([Patch(0xFFFFFFFFFFFFFFF0, UNMAPPED, b"", b"\x01")], 0x100)


class TestTruncationSuffix:
    def test_ips_reports_the_requested_size(self):
        body = b"PATCH" + bytes.fromhex("000010 0001 aa") + b"EOF"
        patches, truncation = IPS.loads_with_truncation(body + b"\x00\x20\x00")
        assert [(p.file_offset, p.patched) for p in patches] == [(0x10, b"\xaa")]
        assert truncation == 0x2000
        def shape(items):
            return [(p.addr, p.file_offset, p.original, p.patched) for p in items]

        plain, none = IPS.loads_with_truncation(body)
        assert none is None and shape(plain) == shape(IPS.loads(body))
        loaded = IPS.loads(body + b"\x00\x20\x00")  # loads() keeps its list result
        assert isinstance(loaded, list) and shape(loaded) == shape(patches)

    def test_ips32_reports_the_requested_size(self):
        body = b"IPS32" + bytes.fromhex("00000010 0001 aa") + b"EEOF"
        patches, truncation = IPS32.loads_with_truncation(body + b"\x01\x00\x00\x00")
        assert len(patches) == 1 and truncation == 0x01000000
        assert IPS32.loads_with_truncation(body)[1] is None
        assert IPS32.loads_with_truncation(b"IPS32EEOF\x00\x00\x00\x00") == ([], 0)

    def test_errors_are_unchanged(self):
        with pytest.raises(ParseError, match="after"):
            IPS.loads_with_truncation(b"PATCHEOF\x00")
        with pytest.raises(TypeError):
            IPS.loads_with_truncation("PATCHEOF")


class TestTextInputSizeCheckedBeforeDecoding:
    """Oversized byte input is refused by its byte length, before it is decoded."""

    def test_multibyte_utf8_over_the_byte_limit_is_refused(self, monkeypatch):
        monkeypatch.setattr(formats, "MAX_INPUT_SIZE", 12)
        data = "\u65e5" * 5  # 5 characters, 15 bytes of UTF-8
        assert len(data) <= 12 < len(data.encode("utf-8"))
        with pytest.raises(ParseError, match="larger than 12 bytes"):
            DIF.loads(data.encode("utf-8"))
        with pytest.raises(ParseError, match="larger than 12 bytes"):
            JSON.loads(data.encode("utf-8"))
        with pytest.raises(ParseError, match="larger than 12 bytes"):
            X64DBG.loads_modules(bytearray(data.encode("utf-8")))

    def test_oversized_bytes_are_refused_by_byte_count(self, monkeypatch):
        monkeypatch.setattr(formats, "MAX_INPUT_SIZE", 4)
        for strict in (True, False):
            with pytest.raises(ParseError, match="larger than 4 bytes"):
                formats._text_input(memoryview(b"0123456789"), strict=strict)
            with pytest.raises(ParseError, match="larger than 4 bytes"):
                formats._text_input(b"\xff" * 5, strict=strict)  # invalid UTF-8 is not decoded first

    def test_text_input_keeps_the_character_limit(self, monkeypatch):
        monkeypatch.setattr(formats, "MAX_INPUT_SIZE", 4)
        with pytest.raises(ParseError, match="larger than 4 characters"):
            DIF.loads("x" * 5)
        assert formats._text_input(b"abcd", strict=True) == "abcd"
