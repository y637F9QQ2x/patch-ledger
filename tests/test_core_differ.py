from __future__ import annotations

import random

import pytest

from patch_ledger.core.differ import apply_patches, coalesce, diff_bytes, merge_runs
from patch_ledger.core.errors import LedgerError
from patch_ledger.core.models import MAX_NOTE_LENGTH, UNMAPPED, Patch


def _summary(patches):
    return [(p.addr, p.file_offset, p.original.hex(), p.patched.hex()) for p in patches]


class TestDiffBytes:
    def test_known_answer(self):
        original = bytes.fromhex("00112233445566778899")
        modified = bytes.fromhex("00ff2233eeee66778800")
        assert _summary(diff_bytes(original, modified, 0x1000)) == [
            (0x1001, 1, "11", "ff"),
            (0x1004, 4, "4455", "eeee"),
            (0x1009, 9, "99", "00"),
        ]

    def test_identical_and_empty(self):
        assert diff_bytes(b"", b"") == []
        assert diff_bytes(b"abc", b"abc") == []
        assert diff_bytes(bytes(10000), bytes(10000)) == []

    def test_everything_different(self):
        patches = diff_bytes(b"\x00" * 9000, b"\xff" * 9000)
        assert _summary(patches) == [(0, 0, "00" * 9000, "ff" * 9000)]

    def test_bases(self):
        patches = diff_bytes(b"\x00\x00", b"\x00\x01", 0x400000, base_offset=0x200)
        assert _summary(patches) == [(0x400001, 0x201, "00", "01")]
        file_only = diff_bytes(b"\x00", b"\x01", UNMAPPED, base_offset=7)
        assert _summary(file_only) == [(UNMAPPED, 7, "00", "01")]
        va_only = diff_bytes(b"\x00", b"\x01", 9, base_offset=UNMAPPED)
        assert _summary(va_only) == [(9, UNMAPPED, "00", "01")]

    def test_accepts_bytearray_and_memoryview(self):
        patches = diff_bytes(bytearray(b"\x00\x01"), memoryview(b"\x00\x02"))
        assert _summary(patches) == [(1, 1, "01", "02")]

    def test_max_patches_boundary(self):
        original = bytes(20)
        modified = bytes([1, 0] * 10)  # ten separate runs
        assert len(diff_bytes(original, modified)) == 10
        assert len(diff_bytes(original, modified, max_patches=10)) == 10
        with pytest.raises(LedgerError, match="more than 9 differing runs"):
            diff_bytes(original, modified, max_patches=9)
        with pytest.raises(LedgerError):
            diff_bytes(original, modified, max_patches=0)
        assert diff_bytes(original, original, max_patches=0) == []
        tail = bytes([0] * 19 + [1])  # the last run is emitted after the loop
        assert len(diff_bytes(original, tail, max_patches=1)) == 1
        with pytest.raises(LedgerError):
            diff_bytes(original, bytes([1] + [0] * 18 + [1]), max_patches=1)

    @pytest.mark.parametrize(
        "args, kwargs, error",
        [
            ((b"\x00", b"\x00\x00"), {}, ValueError),
            ((b"\x00", b"\x01", UNMAPPED), {"base_offset": UNMAPPED}, ValueError),
            (("ab", b"\x00\x00"), {}, TypeError),
            ((b"\x00", None), {}, TypeError),
            ((b"\x00", b"\x01", -5), {}, ValueError),
            ((b"\x00", b"\x01", 1 << 64), {}, ValueError),
            ((b"\x00", b"\x01", True), {}, TypeError),
            ((b"\x00", b"\x01"), {"base_offset": "0"}, TypeError),
        ],
    )
    def test_rejects(self, args, kwargs, error):
        with pytest.raises(error):
            diff_bytes(*args, **kwargs)

    @pytest.mark.parametrize("positions", [(4095, 4096), (4094, 4095, 4096, 4097), (4096,), (8191, 8192, 8193), (0, 12287)])
    def test_runs_across_internal_chunks(self, positions):
        original = bytes(12288)
        modified = bytearray(original)
        for position in positions:
            modified[position] = 0xAA
        patches = diff_bytes(original, bytes(modified))
        assert apply_patches(original, patches) == bytes(modified)
        expected_runs = []
        for position in sorted(positions):
            if expected_runs and expected_runs[-1][1] == position:
                expected_runs[-1][1] = position + 1
            else:
                expected_runs.append([position, position + 1])
        assert [(p.file_offset, p.file_end) for p in patches] == [tuple(run) for run in expected_runs]

    def test_random_buffer_pairs_reconstruct(self):
        rng = random.Random(0xD1FF)
        for _ in range(300):
            length = rng.randrange(0, 6000)
            original = bytes(rng.getrandbits(8) for _ in range(length))
            modified = bytearray(original)
            mode = rng.choice(("sparse", "dense", "runs"))
            if length:
                if mode == "sparse":
                    for _ in range(rng.randrange(0, 20)):
                        modified[rng.randrange(length)] ^= rng.randrange(1, 256)
                elif mode == "dense":
                    for index in range(length):
                        if rng.random() < 0.3:
                            modified[index] = rng.getrandbits(8)
                else:
                    for _ in range(rng.randrange(0, 6)):
                        start = rng.randrange(length)
                        end = min(length, start + rng.randrange(1, 700))
                        for index in range(start, end):
                            modified[index] = (modified[index] + 1) & 0xFF
            base = rng.randrange(0, 1 << 40)
            patches = diff_bytes(original, bytes(modified), base, base_offset=0)
            assert apply_patches(original, patches) == bytes(modified)
            assert apply_patches(original, patches, space="addr", base=base) == bytes(modified)
            previous_end = -1
            for patch in patches:
                start = patch.file_offset
                assert patch.addr == base + start
                assert patch.original == original[start : patch.file_end]
                assert patch.patched == bytes(modified[start : patch.file_end])
                assert patch.original[0] != patch.patched[0]
                assert patch.original[-1] != patch.patched[-1]
                assert start > previous_end  # maximal runs leave a gap of at least one byte
                previous_end = patch.file_end


class TestCoalesce:
    def test_adjacent_merge(self):
        first = Patch(0x100, 0x10, b"\x00\x01", b"\xa0\xa1", group="g", note="one")
        second = Patch(0x102, 0x12, b"\x02", b"\xa2", note="two")
        (merged,) = coalesce([first, second])
        assert _summary([merged]) == [(0x100, 0x10, "000102", "a0a1a2")]
        assert merged.patch_id == first.patch_id and merged.group == "g"
        assert merged.note == "one; two"

    def test_non_adjacent_stay_separate(self):
        first = Patch(0x100, 0x10, b"\x00", b"\xa0")
        second = Patch(0x102, 0x12, b"\x02", b"\xa2")
        assert coalesce([second, first]) == [first, second]

    def test_overlap_later_wins_and_first_original(self):
        first = Patch(0x100, UNMAPPED, b"\x00\x01\x02", b"\x11\x11\x11")
        second = Patch(0x101, UNMAPPED, b"\x11\x11\x03", b"\x22\x22\x22")
        (merged,) = coalesce([first, second])
        assert _summary([merged]) == [(0x100, UNMAPPED, "00010203", "11222222")]
        (reverse,) = coalesce([second, first])
        assert _summary([reverse]) == [(0x100, UNMAPPED, "00111103", "11111122")]
        assert reverse.patch_id == second.patch_id

    def test_contained_patch(self):
        outer = Patch(UNMAPPED, 0x20, b"\x00" * 6, b"\xff" * 6)
        inner = Patch(UNMAPPED, 0x22, b"\xff\xff", b"\x01\x02")
        (merged,) = coalesce([outer, inner])
        assert _summary([merged]) == [(UNMAPPED, 0x20, "00" * 6, "ffff0102ffff")]

    def test_different_mapping_delta_is_not_merged(self):
        first = Patch(0x1000, 0x100, b"", b"\x01")
        second = Patch(0x1001, 0x900, b"", b"\x02")
        assert len(coalesce([first, second])) == 2

    def test_spaces_never_mix(self):
        va_only = Patch(0x10, UNMAPPED, b"", b"\x01")
        file_only = Patch(UNMAPPED, 0x11, b"", b"\x02")
        both = Patch(0x11, 0x11, b"", b"\x03")
        result = coalesce([va_only, file_only, both])
        assert len(result) == 3
        assert result[-1] is file_only  # file-only patches sort last

    def test_va_only_patches_merge_by_address(self):
        merged = coalesce([Patch(0x10, UNMAPPED, b"", b"\x01"), Patch(0x11, UNMAPPED, b"", b"\x02")])
        assert _summary(merged) == [(0x10, UNMAPPED, "", "0102")]

    def test_unknown_original_propagates(self):
        known = Patch(UNMAPPED, 0, b"\x00", b"\x01")
        unknown = Patch(UNMAPPED, 1, b"", b"\x02")
        (merged,) = coalesce([known, unknown])
        assert merged.original == b"" and merged.patched == b"\x01\x02"

    def test_original_known_when_covered_by_other_patches(self):
        unknown = Patch(UNMAPPED, 1, b"", b"\x02")
        known = Patch(UNMAPPED, 0, b"\x00\x09\x08", b"\x01\x01\x01")
        (merged,) = coalesce([unknown, known])
        assert merged.original == b"\x00\x09\x08" and merged.patched == b"\x01\x01\x01"

    def test_metadata_and_notes(self):
        first = Patch(0, 0, b"", b"\x00", group="a", note="same", enabled=False)
        second = Patch(1, 1, b"", b"\x00", group="b", note="same")
        third = Patch(2, 2, b"", b"\x00", note="")
        (merged,) = coalesce([first, second, third])
        assert merged.group == "a" and merged.note == "same" and merged.enabled is False

    def test_singletons_are_returned_unchanged(self):
        patch = Patch(0, 0, b"", b"\x00")
        assert coalesce([patch])[0] is patch
        assert coalesce([]) == []

    def test_output_is_sorted(self):
        patches = [Patch(addr, addr, b"", b"\x00") for addr in (50, 10, 30)]
        assert [p.addr for p in coalesce(patches)] == [10, 30, 50]

    def test_type_check(self):
        with pytest.raises(TypeError):
            coalesce([object()])  # type: ignore[list-item]

    def test_random_application_equivalence(self):
        rng = random.Random(0xC0A1)
        for _ in range(400):
            size = 300
            base = bytes(rng.getrandbits(8) for _ in range(size))
            patches = []
            for _ in range(rng.randrange(1, 12)):
                start = rng.randrange(size - 1)
                length = rng.randrange(1, min(40, size - start) + 1)
                patched = bytes(rng.getrandbits(8) for _ in range(length))
                patches.append(Patch(UNMAPPED, start, base[start : start + length], patched))
            merged = coalesce(patches)
            assert apply_patches(base, merged) == apply_patches(base, patches)
            for patch in merged:
                assert patch.original == base[patch.file_offset : patch.file_end]
            ends = [(p.file_offset, p.file_end) for p in merged]
            assert all(prev[1] < cur[0] for prev, cur in zip(ends, ends[1:]))
            assert coalesce(merged) == merged


class TestMergeRuns:
    def test_basic(self):
        assert merge_runs([(5, b"\x05"), (0, b"\x00\x01"), (2, b"\x02"), (9, b"")]) == [
            (0, b"\x00\x01\x02"),
            (5, b"\x05"),
        ]

    def test_overlap_later_wins(self):
        assert merge_runs([(0, b"\x00\x00\x00"), (1, b"\x11"), (2, b"\x22\x22")]) == [
            (0, b"\x00\x11\x22\x22")
        ]
        assert merge_runs([(1, b"\x11"), (0, b"\x00\x00\x00")]) == [(0, b"\x00\x00\x00")]

    def test_empty(self):
        assert merge_runs([]) == []


class TestApplyPatches:
    def test_by_address_with_base(self):
        patch = Patch(0x1001, UNMAPPED, b"", b"\xff")
        assert apply_patches(b"\x00\x00\x00", [patch], space="addr", base=0x1000) == b"\x00\xff\x00"

    def test_rejects(self):
        with pytest.raises(ValueError):
            apply_patches(b"\x00", [Patch(UNMAPPED, 1, b"", b"\x01")])
        with pytest.raises(ValueError):
            apply_patches(b"\x00", [Patch(UNMAPPED, 0, b"", b"\x01")], space="addr")
        with pytest.raises(ValueError):
            apply_patches(b"\x00\x00", [Patch(5, 5, b"", b"\x01")], space="addr", base=6)
        with pytest.raises(ValueError):
            apply_patches(b"\x00", [], space="va")
        with pytest.raises(TypeError):
            apply_patches("text", [])  # type: ignore[arg-type]


class TestMergedNoteLimit:
    def test_overlong_merged_notes_end_with_a_marker_within_the_limit(self):
        notes = ["a" * 3000, "b" * 3000, "c" * 10]
        patches = [Patch(index, index, b"", b"\x00", note=note) for index, note in enumerate(notes)]
        (merged,) = coalesce(patches)
        joined = "; ".join(notes)
        assert len(merged.note) == MAX_NOTE_LENGTH
        assert merged.note.endswith(f" ... (shortened from {len(joined)} characters in 3 notes)")
        assert "cut:" not in merged.note  # the number is the original length, not the removed count
        assert joined.startswith(merged.note[: MAX_NOTE_LENGTH - 64])

    def test_merged_notes_that_fit_are_joined_unchanged(self):
        notes = ["a" * 2000, "b" * (MAX_NOTE_LENGTH - 2002)]
        patches = [Patch(index, index, b"", b"\x00", note=note) for index, note in enumerate(notes)]
        (merged,) = coalesce(patches)
        assert merged.note == "; ".join(notes) and len(merged.note) == MAX_NOTE_LENGTH
