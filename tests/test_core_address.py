from __future__ import annotations

import random

import pytest

from patch_ledger.core.address import (
    file_to_va,
    resolve,
    resolve_from_file,
    resolve_from_va,
    split_file_range,
    split_va_range,
    va_to_file,
)
from patch_ledger.core.errors import AddressError
from patch_ledger.core.models import UNMAPPED, Patch, Segment

# A PE-like layout: headers, .text, then .data after a virtual gap.  .data is
# contiguous with .text in the file but not in memory, and file bytes from 0x1600
# on are not mapped by any segment (an overlay).
SEGMENTS = [
    Segment(0x400000, 0x0, 0x400),
    Segment(0x401000, 0x400, 0x1000),
    Segment(0x403000, 0x1400, 0x200),
]


@pytest.mark.parametrize(
    "addr, offset",
    [
        (0x400000, 0x0),
        (0x4003FF, 0x3FF),
        (0x401000, 0x400),
        (0x401234, 0x634),
        (0x401FFF, 0x13FF),
        (0x403000, 0x1400),
        (0x4031FF, 0x15FF),
    ],
)
def test_known_mappings(addr, offset):
    assert va_to_file(addr, SEGMENTS) == offset
    assert file_to_va(offset, SEGMENTS) == addr


@pytest.mark.parametrize("addr", [0x3FFFFF, 0x400400, 0x400FFF, 0x402000, 0x403200, 0])
def test_unmapped_virtual_addresses(addr):
    with pytest.raises(AddressError):
        va_to_file(addr, SEGMENTS)
    assert va_to_file(addr, SEGMENTS, default=UNMAPPED) == UNMAPPED
    assert va_to_file(addr, SEGMENTS, default=None) is None


@pytest.mark.parametrize("offset", [0x1600, 0x1FFF, 0x10000])
def test_unmapped_file_offsets(offset):
    with pytest.raises(AddressError):
        file_to_va(offset, SEGMENTS)
    assert file_to_va(offset, SEGMENTS, default=-7) == -7


def test_address_error_is_a_lookup_error():
    with pytest.raises(LookupError):
        va_to_file(0, [])


def test_first_segment_wins_when_segments_overlap():
    aliases = [Segment(0x1000, 0, 0x100), Segment(0x2000, 0, 0x100)]
    assert file_to_va(0x10, aliases) == 0x1010
    assert file_to_va(0x10, list(reversed(aliases))) == 0x2010
    overlapping_va = [Segment(0x1000, 0x500, 0x100), Segment(0x1080, 0x900, 0x100)]
    assert va_to_file(0x1090, overlapping_va) == 0x590
    assert va_to_file(0x1100, overlapping_va) == 0x980


def test_every_mapped_byte_round_trips():
    for segment in SEGMENTS:
        for addr in range(segment.vaddr, segment.vend, 7):
            assert file_to_va(va_to_file(addr, SEGMENTS), SEGMENTS) == addr


def test_split_va_range_pieces():
    assert split_va_range(0x4003FE, 4, SEGMENTS) == [(0x4003FE, 0x3FE, 2), (0x400400, UNMAPPED, 2)]
    assert split_va_range(0x401FFE, 0x1004, SEGMENTS) == [
        (0x401FFE, 0x13FE, 2),
        (0x402000, UNMAPPED, 0x1000),
        (0x403000, 0x1400, 2),
    ]
    assert split_va_range(0x401000, 4, SEGMENTS) == [(0x401000, 0x400, 4)]
    assert split_va_range(0x10, 4, SEGMENTS) == [(0x10, UNMAPPED, 4)]


def test_split_file_range_pieces():
    assert split_file_range(0x3FE, 4, SEGMENTS) == [(0x3FE, 0x4003FE, 2), (0x400, 0x401000, 2)]
    assert split_file_range(0x13FE, 4, SEGMENTS) == [(0x13FE, 0x401FFE, 2), (0x1400, 0x403000, 2)]
    assert split_file_range(0x15FE, 4, SEGMENTS) == [(0x15FE, 0x4031FE, 2), (0x1600, UNMAPPED, 2)]


def test_split_joins_contiguous_mappings():
    contiguous = [Segment(0x1000, 0, 0x10), Segment(0x1010, 0x10, 0x10)]
    assert split_va_range(0x1008, 0x10, contiguous) == [(0x1008, 0x8, 0x10)]
    assert split_file_range(0x8, 0x10, contiguous) == [(0x8, 0x1008, 0x10)]


def test_split_ignores_empty_segments():
    assert split_va_range(0x1000, 2, [Segment(0x1000, 0, 0), Segment(0x1000, 5, 2)]) == [(0x1000, 5, 2)]


def _random_segments(rng):
    segments = []
    for _ in range(rng.randrange(1, 6)):
        segments.append(Segment(rng.randrange(0, 400), rng.randrange(0, 400), rng.randrange(0, 80)))
    return segments


def test_split_matches_per_byte_lookup():
    rng = random.Random(0xADD7)
    for _ in range(400):
        segments = _random_segments(rng)
        start = rng.randrange(0, 450)
        size = rng.randrange(1, 120)
        for split, lookup in ((split_va_range, va_to_file), (split_file_range, file_to_va)):
            pieces = split(start, size, segments)
            assert sum(piece[2] for piece in pieces) == size
            position = start
            for source, target, length in pieces:
                assert source == position
                for delta in range(length):
                    expected = lookup(source + delta, segments, default=UNMAPPED)
                    actual = UNMAPPED if target == UNMAPPED else target + delta
                    assert actual == expected
                position += length


def test_resolve_from_va_splits_across_mappings():
    layout = [Segment(0x500000, 0x2000, 0x10), Segment(0x500010, 0x3000, 0x10)]
    patch = Patch(0x50000E, UNMAPPED, b"\x01\x02\x03\x04", b"\xa1\xa2\xa3\xa4", group="g", note="n", enabled=False)
    first, second = resolve_from_va([patch], layout)
    assert (first.addr, first.file_offset, first.original, first.patched) == (0x50000E, 0x200E, b"\x01\x02", b"\xa1\xa2")
    assert (second.addr, second.file_offset, second.original, second.patched) == (0x500010, 0x3000, b"\x03\x04", b"\xa3\xa4")
    assert first.patch_id == patch.patch_id and second.patch_id != patch.patch_id
    assert all(p.group == "g" and p.note == "n" and p.enabled is False for p in (first, second))


def test_resolve_from_va_marks_gaps_unmapped():
    first, second = resolve_from_va([Patch(0x401FFE, UNMAPPED, b"", b"\x01\x02\x03")], SEGMENTS)
    assert (first.addr, first.file_offset, first.patched) == (0x401FFE, 0x13FE, b"\x01\x02")
    assert (second.addr, second.file_offset, second.patched) == (0x402000, UNMAPPED, b"\x03")


def test_resolve_from_va_leaves_bss_unmapped():
    (patch,) = resolve_from_va([Patch(0x403300, UNMAPPED, b"", b"\x90")], SEGMENTS)
    assert patch.file_offset == UNMAPPED and patch.addr == 0x403300


def test_resolve_from_va_keeps_unknown_original():
    pieces = resolve_from_va([Patch(0x4003FF, UNMAPPED, b"", b"\x01\x02")], SEGMENTS)
    assert [p.original for p in pieces] == [b"", b""]
    assert [(p.addr, p.file_offset) for p in pieces] == [(0x4003FF, 0x3FF), (0x400400, UNMAPPED)]


def test_resolve_from_file():
    pieces = resolve_from_file([Patch(UNMAPPED, 0x3FE, b"", b"\x01\x02\x03\x04")], SEGMENTS)
    assert [(p.addr, p.file_offset, p.patched) for p in pieces] == [
        (0x4003FE, 0x3FE, b"\x01\x02"),
        (0x401000, 0x400, b"\x03\x04"),
    ]
    (overlay,) = resolve_from_file([Patch(0x1234, 0x1700, b"", b"\x01")], SEGMENTS)
    assert overlay.addr == UNMAPPED  # the stale address is recomputed


def test_resolve_fills_only_missing_locations():
    complete = Patch(0x5, 0x6, b"", b"\x00")
    va_only = Patch(0x401010, UNMAPPED, b"", b"\x00")
    file_only = Patch(UNMAPPED, 0x1401, b"", b"\x00")
    result = resolve([complete, va_only, file_only], SEGMENTS)
    assert result[0] is complete
    assert (result[1].addr, result[1].file_offset) == (0x401010, 0x410)
    assert (result[2].addr, result[2].file_offset) == (0x403001, 0x1401)


def test_resolve_accepts_any_iterable_of_segments():
    assert resolve([Patch(UNMAPPED, 0, b"", b"\x00")], iter(SEGMENTS))[0].addr == 0x400000


@pytest.mark.parametrize(
    "call, error",
    [
        (lambda: resolve_from_va([Patch(UNMAPPED, 0, b"", b"\x00")], SEGMENTS), ValueError),
        (lambda: resolve_from_file([Patch(0, UNMAPPED, b"", b"\x00")], SEGMENTS), ValueError),
        (lambda: split_va_range(0, 0, SEGMENTS), ValueError),
        (lambda: split_file_range(-1, 4, SEGMENTS), ValueError),
        (lambda: split_va_range(0, True, SEGMENTS), TypeError),
        (lambda: va_to_file("0x10", SEGMENTS), TypeError),
        (lambda: file_to_va(1.5, SEGMENTS), TypeError),
        (lambda: va_to_file(0, [(0, 0, 1)]), TypeError),
    ],
)
def test_rejects_bad_input(call, error):
    with pytest.raises(error):
        call()
