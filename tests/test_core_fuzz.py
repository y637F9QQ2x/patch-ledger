"""Seeded mutation fuzzing of every parser.

Each parser must either return well-formed patches or raise ParseError; any other
exception (IndexError, struct.error, UnicodeDecodeError, RecursionError, ...) fails.
A ParseError's text is shown to the user, so it must stay short as well.
"""

from __future__ import annotations

import collections
import json
import random

import pytest

from patch_ledger.core.errors import ParseError
from patch_ledger.core.formats import DIF, FORMATS, IPS, IPS32, JSON, X64DBG, patches_to_json
from patch_ledger.core.hexutil import parse_hex_bytes
from patch_ledger.core.manager import MAX_CLUSTER_SIZE, PatchManager
from patch_ledger.core.models import UNMAPPED, Patch

ITERATIONS = 2500
MAX_MESSAGE = 1024
"""Longest ParseError text any input may produce."""
SEEDS = {"ips": 0x1950, "ips32": 0x3232, "dif": 0xD1F, "json": 0x7505, "x64dbg": 0x1337}
INTERESTING = [0x00, 0xFF, 0x7F, 0x80, 0x45, 0x4F, 0x46, 0x0A, 0x0D, 0x3A, 0x3E, 0x2D, 0x22, 0x7B, 0x5B, 0x30, 0x39]


def _random_patches(rng: random.Random, count: int, *, va: bool) -> list[Patch]:
    patches = []
    position = rng.randrange(0, 0x800)
    for _ in range(count):
        size = rng.randrange(1, 48)
        if rng.random() < 0.3:
            patched = bytes([rng.getrandbits(8)]) * size
        else:
            patched = bytes(rng.getrandbits(8) for _ in range(size))
        original = bytes(byte ^ 0xFF for byte in patched)
        if va:
            patches.append(Patch(0x400000 + position, UNMAPPED, original, patched))
        else:
            patches.append(Patch(UNMAPPED, position, original, patched))
        position += size + rng.randrange(1, 300)
    return patches


def _fixtures(name: str, rng: random.Random) -> list[bytes]:
    fixtures = []
    for _ in range(8):
        count = rng.randrange(1, 7)
        if name == "ips":
            fixtures.append(IPS.dumps(_random_patches(rng, count, va=False)))
        elif name == "ips32":
            patches = [p.copy(file_offset=p.file_offset + 0x01000000) for p in _random_patches(rng, count, va=False)]
            fixtures.append(IPS32.dumps(patches))
        elif name == "dif":
            fixtures.append(DIF.dumps(_random_patches(rng, count, va=False), filename="fuzz.bin"))
        elif name == "json":
            patches = _random_patches(rng, count, va=False) + _random_patches(rng, 2, va=True)
            patches[0] = patches[0].copy(group="grp", note="note ☃", enabled=False)
            fixtures.append(JSON.dumps(patches))
        else:
            fixtures.append(X64DBG.dumps(_random_patches(rng, count, va=True), module="fuzz.exe", image_base=0x400000))
    return fixtures


def _parse(name: str, data: bytes) -> bool:
    """True when the input parsed, False when it was rejected with ParseError."""
    try:
        if name == "x64dbg":
            result = X64DBG.loads(data, image_base=0x400000)
        else:
            result = FORMATS[name].loads(data)
    except ParseError as exc:
        assert len(str(exc)) <= MAX_MESSAGE, str(exc)[:200]
        return False
    assert isinstance(result, list)
    for patch in result:
        assert isinstance(patch, Patch)
        assert patch.size >= 1
        assert patch.addr != UNMAPPED or patch.file_offset != UNMAPPED
        assert not patch.original or len(patch.original) == patch.size
    return True


# ------------------------------------------------------------------ mutators


def truncate(rng, data, name):
    return data[: rng.randrange(0, len(data))]


def bit_flips(rng, data, name):
    buffer = bytearray(data)
    for _ in range(rng.randrange(1, 9)):
        index = rng.randrange(len(buffer))
        buffer[index] ^= 1 << rng.randrange(8)
    return bytes(buffer)


def byte_set(rng, data, name):
    buffer = bytearray(data)
    for _ in range(rng.randrange(1, 4)):
        value = rng.choice(INTERESTING) if rng.random() < 0.6 else rng.getrandbits(8)
        buffer[rng.randrange(len(buffer))] = value
    return bytes(buffer)


def insert(rng, data, name):
    index = rng.randrange(len(data) + 1)
    return data[:index] + bytes(rng.getrandbits(8) for _ in range(rng.randrange(1, 17))) + data[index:]


def delete(rng, data, name):
    start = rng.randrange(len(data))
    return data[:start] + data[start + rng.randrange(1, 33) :]


def duplicate(rng, data, name):
    start = rng.randrange(len(data))
    piece = data[start : start + rng.randrange(1, 64)]
    index = rng.randrange(len(data) + 1)
    return data[:index] + piece * rng.randrange(1, 4) + data[index:]


def append_garbage(rng, data, name):
    return data + bytes(rng.getrandbits(8) for _ in range(rng.randrange(1, 9)))


def _ips_records(data: bytes, offset_size: int, eof: bytes) -> list[tuple[int, int]]:
    """(record position, size) for every record of a valid encoding."""
    records = []
    position = 5
    while data[position : position + offset_size] != eof:
        size = int.from_bytes(data[position + offset_size : position + offset_size + 2], "big")
        records.append((position, size))
        position += offset_size + 2 + (size if size else 3)
    return records


def inflate(rng, data, name):
    """Format-aware corruption of length/offset fields."""
    if name in ("ips", "ips32"):
        offset_size = 3 if name == "ips" else 4
        records = _ips_records(data, offset_size, b"EOF" if name == "ips" else b"EEOF")
        if not records:
            return data + b"\xff\xff"
        position, size = rng.choice(records)
        buffer = bytearray(data)
        choice = rng.randrange(4)
        if choice == 0:  # inflate the size field
            buffer[position + offset_size : position + offset_size + 2] = rng.choice(
                (b"\xff\xff", (len(data)).to_bytes(2, "big"), b"\x80\x00")
            )
        elif choice == 1 and size == 0:  # inflate or zero an RLE run length
            buffer[position + offset_size + 2 : position + offset_size + 4] = rng.choice((b"\xff\xff", b"\x00\x00"))
        elif choice == 2:  # maximal offset
            buffer[position : position + offset_size] = b"\xff" * offset_size
        else:  # turn a literal record into an RLE header (or the reverse)
            buffer[position + offset_size : position + offset_size + 2] = b"\x00\x00" if size else b"\x00\x05"
        return bytes(buffer)
    text = data.decode("utf-8")
    if name == "json":
        document = json.loads(text)
        entry = rng.choice(document["patches"])
        choice = rng.randrange(7)
        if choice == 0:
            entry["addr"] = rng.choice((2**70, -5, "16", None, True, 1.5, [], {}))
        elif choice == 1:
            entry["patched"] = rng.choice(("f" * 7, "", "zz", 5, None, "00" * 70000))
        elif choice == 2:
            entry["original"] = entry["patched"] + "00"
        elif choice == 3:
            document["version"] = rng.choice((0, 2, 99, "1", None, True))
        elif choice == 4:
            del entry[rng.choice(sorted(entry))]
        elif choice == 5:
            document["patches"] = [document["patches"]] * rng.randrange(1, 3)
        else:
            entry["id"] = rng.choice(
                (
                    "",
                    "bad id",
                    "x" * 100,
                    7,
                    document["patches"][0].get("id", "a"),
                    "x" * 100_000,
                    "\U000f0000" * 20_000,
                )
            )
        return json.dumps(document).encode("utf-8")
    lines = text.splitlines()
    first_record = 3 if name == "dif" else 1
    index = rng.randrange(first_record, len(lines)) if len(lines) > first_record else len(lines) - 1
    line = lines[index]
    choice = rng.randrange(5)
    if choice == 0:
        lines[index] = rng.choice(("F" * 16, "1" * 17, "0x" + "F" * 16)) + line[line.index(":") :] if ":" in line else line
    elif choice == 1:
        lines[index] = line.replace(line[-2:], rng.choice(("FFF", "G0", "")))
    elif choice == 2:
        lines.insert(index, line)  # duplicate a record
    elif choice == 3:
        lines[index:index] = [line] * rng.randrange(2, 50)
    else:
        lines[0] = rng.choice((">", "", "This diff", ">" + "m" * 5000))
    return ("\n".join(lines) + "\n").encode("utf-8")


MUTATORS = [truncate, bit_flips, byte_set, insert, delete, duplicate, append_garbage, inflate]


@pytest.mark.parametrize("name", sorted(SEEDS))
def test_mutated_inputs_raise_only_parse_error(name):
    rng = random.Random(SEEDS[name])
    fixtures = _fixtures(name, rng)
    assert all(_parse(name, fixture) for fixture in fixtures)
    outcomes: collections.Counter[tuple[str, bool]] = collections.Counter()
    for _ in range(ITERATIONS):
        mutator = rng.choice(MUTATORS)
        data = mutator(rng, rng.choice(fixtures), name)
        outcomes[mutator.__name__, _parse(name, data)] += 1
    assert sum(outcomes.values()) == ITERATIONS >= 2000
    rejected = sum(count for (_, accepted), count in outcomes.items() if not accepted)
    assert rejected > ITERATIONS // 10  # the mutations really exercise the error paths
    assert {mutator for mutator, _ in outcomes} == {m.__name__ for m in MUTATORS}


@pytest.mark.parametrize("name", ["ips", "ips32"])
def test_every_truncation_of_binary_encodings_is_rejected(name):
    fmt = FORMATS[name]
    for fixture in _fixtures(name, random.Random(SEEDS[name] + 1)):
        for cut in range(len(fixture)):
            with pytest.raises(ParseError):
                fmt.loads(fixture[:cut])


def test_every_truncation_of_json_is_rejected():
    for fixture in _fixtures("json", random.Random(SEEDS["json"] + 1)):
        assert fixture.endswith(b"}\n")
        for cut in range(len(fixture) - 1):
            with pytest.raises(ParseError):
                JSON.loads(fixture[:cut])


@pytest.mark.parametrize("name", ["dif", "x64dbg"])
def test_every_truncation_of_text_encodings_parses_or_fails_cleanly(name):
    for fixture in _fixtures(name, random.Random(SEEDS[name] + 1)):
        for cut in range(len(fixture)):
            _parse(name, fixture[:cut])


@pytest.mark.parametrize("name", sorted(SEEDS))
def test_random_garbage(name):
    rng = random.Random(SEEDS[name] + 2)
    prefixes = [b"", b"PATCH", b"IPS32", b"This difference file\n", b">m.exe\n", b'{"version": 1, "patches": ']
    for _ in range(2000):
        garbage = bytes(rng.getrandbits(8) for _ in range(rng.randrange(0, 120)))
        _parse(name, rng.choice(prefixes) + garbage)


# ------------------------------------------------------------- stored ledgers

LEDGER_ITERATIONS = 2500
LEDGER_SEED = 0x1ED6E


def _ledger_fixtures(rng: random.Random) -> list[dict]:
    """Stored-ledger documents within every limit: a stack and a chain of exactly
    MAX_CLUSTER_SIZE overlapping patches, and small random ledgers in both spaces."""
    stack = [Patch(0x401000, 0x400, b"\x00", bytes([n % 255 + 1])) for n in range(MAX_CLUSTER_SIZE)]
    chain = [Patch(0x402000 + 2 * n, 0x800 + 2 * n, b"\x00" * 3, b"\x01\x02\x03") for n in range(MAX_CLUSTER_SIZE)]
    documents = [json.loads(patches_to_json(stack)), json.loads(patches_to_json(chain))]
    for _ in range(6):
        patches = []
        for _ in range(rng.randrange(1, 24)):
            start = rng.randrange(0, 64)
            size = rng.randrange(1, 6)
            patched = bytes(rng.getrandbits(8) for _ in range(size))
            original = b"" if rng.random() < 0.2 else bytes(rng.getrandbits(8) for _ in range(size))
            if rng.random() < 0.3:
                patch = Patch(0x1000 + start, UNMAPPED, original, patched, enabled=rng.random() < 0.7)
            else:
                patch = Patch(0x1000 + start, start, original, patched, enabled=rng.random() < 0.7)
            patches.append(patch)
        documents.append(json.loads(patches_to_json(patches)))
    return documents


def _fresh_id(rng: random.Random) -> str:
    return f"f{rng.getrandbits(64):x}"


def stack_entries(rng, document):
    """Move several entries onto one location (one cluster grows)."""
    entries = document["patches"]
    target = rng.choice(entries)
    for entry in rng.sample(entries, rng.randrange(1, len(entries) + 1)):
        entry["addr"], entry["file_offset"] = target["addr"], target["file_offset"]


def chain_entries(rng, document):
    """Lay the entries out so that each overlaps its neighbour."""
    base = rng.randrange(0, 0x1000)
    size = rng.randrange(2, 4)
    for index, entry in enumerate(document["patches"]):
        entry["addr"], entry["file_offset"] = 0x400000 + base + index, base + index
        entry["patched"], entry["original"] = "cc" * size, ""


def duplicate_entries(rng, document):
    """Repeat entries, mostly under fresh ids (repeated ids must be rejected)."""
    entries = document["patches"]
    for entry in rng.sample(entries, rng.randrange(1, len(entries) + 1)):
        for _ in range(rng.randrange(1, 4)):
            copy = dict(entry)
            if rng.random() < 0.7:
                copy["id"] = _fresh_id(rng)
            entries.insert(rng.randrange(len(entries) + 1), copy)


def inflate_entries(rng, document):
    """Multiply the whole list under fresh ids (a full cluster becomes 2 to 4 times too big)."""
    entries = document["patches"]
    copies = []
    for _ in range(rng.randrange(1, 4)):
        for entry in entries:
            copy = dict(entry)
            copy["id"] = _fresh_id(rng)
            copies.append(copy)
    entries.extend(copies)


def grow_by_one(rng, document):
    """Put one more patch on top of the first entry (a full cluster becomes one too many)."""
    entry = dict(document["patches"][0])
    entry["id"], entry["original"] = _fresh_id(rng), ""
    document["patches"].append(entry)


def damage_fields(rng, document):
    """Replace one field of one entry by an out-of-spec value."""
    entry = rng.choice(document["patches"])
    key = rng.choice(("addr", "file_offset", "patched", "original", "id", "enabled", "group", "note"))
    entry[key] = rng.choice(
        (None, -1, 0, 2**64, 2**70, "", "zz", "90" * 5, True, [], {}, "x" * 100_000, "\U000f0000" * 5000)
    )


LEDGER_MUTATORS = [stack_entries, chain_entries, duplicate_entries, inflate_entries, grow_by_one, damage_fields]


def _ledger_text(rng: random.Random, documents: list[dict]) -> str:
    """A mutated stored ledger: structural changes, bit flips or truncation."""
    document = json.loads(json.dumps(rng.choice(documents)))  # a deep copy
    choice = rng.randrange(len(LEDGER_MUTATORS) + 2)
    if choice < len(LEDGER_MUTATORS):
        LEDGER_MUTATORS[choice](rng, document)
        return json.dumps(document, separators=(",", ":"))
    data = bytearray(json.dumps(document, separators=(",", ":")).encode("ascii"))
    if choice == len(LEDGER_MUTATORS):
        for _ in range(rng.randrange(1, 9)):
            data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
    else:
        del data[rng.randrange(len(data)) :]
    return data.decode("latin-1")


def _reader(rng: random.Random):
    """A read function that shows each patch's patched, original, zero or no bytes."""
    kinds: dict[str, int] = {}

    def read(patch: Patch) -> bytes | None:
        kind = kinds.setdefault(patch.patch_id, rng.randrange(4))
        if kind == 0:
            return patch.patched
        if kind == 1:
            return patch.original or None
        return bytes(patch.size) if kind == 2 else None

    return read


def test_mutated_stored_ledgers_load_and_reconcile_or_raise_only_parse_error():
    """A stored ledger comes from the analysis database, which may be hostile: loading it
    raises only ParseError, and whatever loads respects the cluster limit and reconciles."""
    rng = random.Random(LEDGER_SEED)
    documents = _ledger_fixtures(rng)
    for document in documents:
        assert PatchManager.from_json(json.dumps(document)).largest_cluster() <= MAX_CLUSTER_SIZE
    outcomes: collections.Counter[str] = collections.Counter()
    for _ in range(LEDGER_ITERATIONS):
        text = _ledger_text(rng, documents)
        try:
            manager = PatchManager.from_json(text)
        except ParseError as exc:
            message = str(exc)
            assert len(message) <= MAX_MESSAGE, message[:200]
            outcomes["overlap" if f"more than {MAX_CLUSTER_SIZE} patches overlap at" in message else "rejected"] += 1
            continue
        assert manager.largest_cluster() <= MAX_CLUSTER_SIZE
        polls: list[int] = []
        result = manager.reconcile(_reader(rng), checkpoint=lambda: polls.append(1))
        ids = set(manager.patches)
        assert set(result.drifted) <= ids and set(result.unreadable) <= ids
        assert set(result.enabled).isdisjoint(result.disabled)
        assert polls or not ids
        outcomes["accepted"] += 1
    assert sum(outcomes.values()) == LEDGER_ITERATIONS >= 2000
    assert outcomes["overlap"] > LEDGER_ITERATIONS // 20  # the load-time cluster limit is exercised
    assert outcomes["accepted"] > LEDGER_ITERATIONS // 10
    assert outcomes["rejected"] > LEDGER_ITERATIONS // 10


# ------------------------------------------------------------- hex user input

HEX_ITERATIONS = 2500
HEX_ALPHABET = "0123456789abcdefABCDEFxX\\ ,;:\t\n-gZé\u3042"


def _hex_text(rng: random.Random) -> str:
    """Hex in the accepted notations, then mutated."""
    data = bytes(rng.getrandbits(8) for _ in range(rng.randrange(1, 24)))
    style = rng.randrange(4)
    if style == 0:
        text = data.hex(" ")
    elif style == 1:
        text = data.hex()
    elif style == 2:
        text = ",".join(f"0x{byte:02X}" for byte in data)
    else:
        text = "".join(f"\\x{byte:02x}" for byte in data)
    chars = list(text)
    for _ in range(rng.randrange(0, 4)):
        choice = rng.randrange(4)
        position = rng.randrange(len(chars) + 1)
        if choice == 0 and chars:
            del chars[min(position, len(chars) - 1)]
        elif choice == 1:
            chars.insert(position, rng.choice(HEX_ALPHABET))
        elif choice == 2 and chars:
            chars[min(position, len(chars) - 1)] = rng.choice(HEX_ALPHABET)
        else:
            chars[position:position] = list(rng.choice(("0x", "\\x", "  ", "0", "00" * rng.randrange(1, 4))))
    return "".join(chars)


def test_mutated_hex_input_raises_only_parse_error():
    rng = random.Random(0x4E58)
    outcomes = collections.Counter()
    for _ in range(HEX_ITERATIONS):
        text = _hex_text(rng)
        max_size = rng.choice((1, 4, 8, 64, 1 << 20))
        try:
            data = parse_hex_bytes(text, max_size=max_size)
        except ParseError:
            outcomes["rejected"] += 1
            continue
        assert isinstance(data, bytes) and 1 <= len(data) <= max_size
        outcomes["accepted"] += 1
    assert sum(outcomes.values()) == HEX_ITERATIONS >= 2000
    assert outcomes["accepted"] > HEX_ITERATIONS // 10 and outcomes["rejected"] > HEX_ITERATIONS // 10


def test_unmutated_hex_notations_round_trip():
    rng = random.Random(0x4E59)
    for _ in range(500):
        data = bytes(rng.getrandbits(8) for _ in range(rng.randrange(1, 64)))
        for text in (
            data.hex(" "),
            data.hex().upper(),
            ", ".join(f"0x{byte:02x}" for byte in data),
            "".join(f"\\x{byte:02X}" for byte in data),
        ):
            assert parse_hex_bytes(text) == data
        assert parse_hex_bytes(data.hex(), max_size=len(data)) == data
        with pytest.raises(ParseError):
            parse_hex_bytes(data.hex() + "00", max_size=len(data))
