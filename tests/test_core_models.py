from __future__ import annotations

import dataclasses

import pytest

from patch_ledger.core.models import (
    ADDRESS_LIMIT,
    MAX_ADDRESS,
    MAX_GROUP_LENGTH,
    MAX_NOTE_LENGTH,
    UNMAPPED,
    Patch,
    Segment,
    WriteOp,
    new_patch_id,
)


class TestPatch:
    def test_defaults_and_geometry(self):
        patch = Patch(0x401000, 0x400, b"\x74\x05", b"\xeb\x05")
        assert patch.size == 2
        assert patch.end == 0x401002
        assert patch.file_end == 0x402
        assert patch.enabled is True
        assert patch.group == "" and patch.note == ""
        assert len(patch.patch_id) == 32
        int(patch.patch_id, 16)
        assert patch.has_addr and patch.has_file_offset and patch.has_original

    def test_ids_are_unique(self):
        assert len({new_patch_id() for _ in range(1000)}) == 1000
        assert len({Patch(0, 0, b"", b"\x00").patch_id for _ in range(200)}) == 200

    def test_bytes_like_inputs_are_normalised(self):
        patch = Patch(0, 0, bytearray(b"\x01"), memoryview(b"\x02"))
        assert type(patch.original) is bytes and patch.original == b"\x01"
        assert type(patch.patched) is bytes and patch.patched == b"\x02"

    def test_unknown_locations_and_original(self):
        file_only = Patch(UNMAPPED, 5, b"", b"\x90")
        assert not file_only.has_original and not file_only.has_addr
        assert file_only.end == UNMAPPED and file_only.file_end == 6
        va_only = Patch(0x10, UNMAPPED, b"", b"\x90\x90")
        assert va_only.file_end == UNMAPPED and va_only.end == 0x12
        assert not va_only.has_file_offset

    def test_last_byte_of_the_address_space(self):
        patch = Patch(MAX_ADDRESS, MAX_ADDRESS, b"", b"\x00")
        assert patch.end == ADDRESS_LIMIT

    @pytest.mark.parametrize(
        "kwargs, error",
        [
            ({"addr": UNMAPPED, "file_offset": UNMAPPED}, ValueError),
            ({"patched": b""}, ValueError),
            ({"original": b"\x00"}, ValueError),
            ({"addr": -2}, ValueError),
            ({"addr": True}, TypeError),
            ({"addr": 1.0}, TypeError),
            ({"file_offset": "0"}, TypeError),
            ({"file_offset": ADDRESS_LIMIT}, ValueError),
            ({"addr": MAX_ADDRESS}, ValueError),
            ({"file_offset": MAX_ADDRESS}, ValueError),
            ({"original": "ab"}, TypeError),
            ({"patched": [1, 2]}, TypeError),
            ({"group": None}, TypeError),
            ({"group": "g" * (MAX_GROUP_LENGTH + 1)}, ValueError),
            ({"note": 5}, TypeError),
            ({"note": "n" * (MAX_NOTE_LENGTH + 1)}, ValueError),
            ({"enabled": 1}, TypeError),
            ({"patch_id": ""}, ValueError),
            ({"patch_id": "bad id!"}, ValueError),
            ({"patch_id": "x" * 65}, ValueError),
            ({"patch_id": 123}, TypeError),
        ],
    )
    def test_validation(self, kwargs, error):
        base = {"addr": 0x1000, "file_offset": 0x10, "original": b"\x00\x00", "patched": b"\x90\x90"}
        base.update(kwargs)
        with pytest.raises(error):
            Patch(**base)

    @pytest.mark.parametrize("patch_id", ["x" * 1_000_000, "\U000f0000" * 100_000, "x" * 65])
    def test_rejected_ids_are_echoed_only_in_part(self, patch_id):
        """A hostile id must not make the error message (shown in the UI) unbounded."""
        with pytest.raises(ValueError) as excinfo:
            Patch(0, 0, b"", b"\x00", patch_id=patch_id)
        message = str(excinfo.value)
        assert message.startswith("invalid patch id ") and message.endswith("...")
        assert message == f"invalid patch id {patch_id[:64]!r}..."
        assert len(message) <= 700

    def test_short_rejected_ids_are_echoed_in_full(self):
        for patch_id in ("bad id!", "", "y" * 63 + "!"):
            with pytest.raises(ValueError) as excinfo:
                Patch(0, 0, b"", b"\x00", patch_id=patch_id)
            assert str(excinfo.value) == f"invalid patch id {patch_id!r}"

    def test_limits_are_inclusive(self):
        Patch(0, 0, b"", b"\x00", group="g" * MAX_GROUP_LENGTH, note="n" * MAX_NOTE_LENGTH)
        Patch(0, 0, b"", b"\x00", patch_id="a" * 64)
        Patch(0, 0, b"", b"\x00", patch_id="custom-id_1.2:3")

    def test_covers(self):
        patch = Patch(0x100, 0x10, b"", b"\x00\x00\x00")
        assert [patch.covers_addr(a) for a in (0xFF, 0x100, 0x102, 0x103)] == [False, True, True, False]
        assert [patch.covers_file_offset(o) for o in (0xF, 0x10, 0x12, 0x13)] == [False, True, True, False]
        va_only = Patch(0x100, UNMAPPED, b"", b"\x00")
        assert not va_only.covers_file_offset(0)
        assert not Patch(UNMAPPED, 0x100, b"", b"\x00").covers_addr(0x100)

    def test_copy_keeps_id_and_validates(self):
        patch = Patch(1, 2, b"\x00", b"\x01", group="g")
        clone = patch.copy(note="hello")
        assert clone.patch_id == patch.patch_id and clone.note == "hello" and clone.group == "g"
        assert clone is not patch
        with pytest.raises(ValueError):
            patch.copy(patched=b"")

    def test_same_content_ignores_metadata(self):
        first = Patch(1, 2, b"\x00", b"\x01", group="a", note="x", enabled=False)
        second = Patch(1, 2, b"\x00", b"\x01")
        assert first.same_content(second)
        assert not first.same_content(second.copy(addr=3))
        assert first != second  # dataclass equality includes ids and metadata

    def test_dict_round_trip(self):
        patch = Patch(0x401000, 0x400, b"\x74\x05", b"\xeb\x05", group="crack", note="jmp", enabled=False)
        data = patch.to_dict()
        assert data == {
            "id": patch.patch_id,
            "addr": 0x401000,
            "file_offset": 0x400,
            "original": "7405",
            "patched": "eb05",
            "group": "crack",
            "note": "jmp",
            "enabled": False,
        }
        assert Patch.from_dict(data) == patch

    def test_dict_uses_null_for_unknown_locations(self):
        data = Patch(UNMAPPED, 7, b"", b"\x01").to_dict()
        assert data["addr"] is None and data["file_offset"] == 7 and data["original"] == ""
        again = Patch.from_dict(data)
        assert again.addr == UNMAPPED and again.original == b""

    def test_from_dict_defaults(self):
        patch = Patch.from_dict({"addr": 5, "file_offset": None, "patched": "90"})
        assert patch.addr == 5 and patch.file_offset == UNMAPPED
        assert patch.original == b"" and patch.group == "" and patch.note == "" and patch.enabled
        assert len(patch.patch_id) == 32

    def test_from_dict_accepts_minus_one_and_spaced_hex(self):
        patch = Patch.from_dict({"addr": -1, "file_offset": 3, "patched": "90 90", "original": "00 00"})
        assert patch.addr == UNMAPPED and patch.patched == b"\x90\x90"

    @pytest.mark.parametrize(
        "data, error",
        [
            ([], TypeError),
            ({"file_offset": 1, "patched": "90"}, ValueError),
            ({"addr": 1, "patched": "90"}, ValueError),
            ({"addr": 1, "file_offset": 1}, ValueError),
            ({"addr": "1", "file_offset": 1, "patched": "90"}, TypeError),
            ({"addr": True, "file_offset": 1, "patched": "90"}, TypeError),
            ({"addr": 1, "file_offset": 1, "patched": 90}, TypeError),
            ({"addr": 1, "file_offset": 1, "patched": "zz"}, ValueError),
            ({"addr": 1, "file_offset": 1, "patched": "909"}, ValueError),
            ({"addr": 1, "file_offset": 1, "patched": "90", "original": "0000"}, ValueError),
            ({"addr": 1, "file_offset": 1, "patched": "90", "group": 1}, TypeError),
            ({"addr": 1, "file_offset": 1, "patched": "90", "enabled": "yes"}, TypeError),
            ({"addr": 1, "file_offset": 1, "patched": "90", "id": 5}, TypeError),
            ({"addr": None, "file_offset": None, "patched": "90"}, ValueError),
            ({"addr": 1, "file_offset": 1, "patched": ""}, ValueError),
        ],
    )
    def test_from_dict_rejects(self, data, error):
        with pytest.raises(error):
            Patch.from_dict(data)

    def test_from_dict_ignores_unknown_keys(self):
        patch = Patch.from_dict({"addr": 1, "file_offset": 2, "patched": "90", "future": [1, 2]})
        assert patch.size == 1


class TestSegment:
    def test_geometry(self):
        segment = Segment(0x401000, 0x400, 0x200)
        assert segment.vend == 0x401200 and segment.file_end == 0x600
        assert segment.contains_va(0x401000) and segment.contains_va(0x4011FF)
        assert not segment.contains_va(0x401200) and not segment.contains_va(0x400FFF)
        assert segment.contains_file(0x400) and not segment.contains_file(0x600)

    def test_empty_segment_contains_nothing(self):
        segment = Segment(0x1000, 0, 0)
        assert not segment.contains_va(0x1000) and not segment.contains_file(0)

    @pytest.mark.parametrize(
        "args, error",
        [
            ((-1, 0, 1), ValueError),
            ((0, -1, 1), ValueError),
            ((0, 0, -1), ValueError),
            ((True, 0, 1), TypeError),
            ((0, 0.5, 1), TypeError),
            ((MAX_ADDRESS, 0, 2), ValueError),
            ((0, MAX_ADDRESS, 2), ValueError),
        ],
    )
    def test_validation(self, args, error):
        with pytest.raises(error):
            Segment(*args)

    def test_frozen(self):
        with pytest.raises(dataclasses.FrozenInstanceError):
            Segment(0, 0, 1).size = 2  # type: ignore[misc]


class TestWriteOp:
    def test_normalises_and_freezes(self):
        op = WriteOp(1, UNMAPPED, bytearray(b"\x00"), "id")
        assert type(op.data) is bytes and op.patch_id == "id"
        with pytest.raises(dataclasses.FrozenInstanceError):
            op.addr = 2  # type: ignore[misc]

    @pytest.mark.parametrize(
        "args, error",
        [
            ((UNMAPPED, UNMAPPED, b"\x00"), ValueError),
            ((-5, 0, b"\x00"), ValueError),
            ((0, 0, "x"), TypeError),
            ((False, 0, b"\x00"), TypeError),
        ],
    )
    def test_validation(self, args, error):
        with pytest.raises(error):
            WriteOp(*args)
