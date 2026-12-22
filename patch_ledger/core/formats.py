"""Patch file import and export: IPS, IPS32, IDA DIF, JSON and x64dbg ``.1337``.

Every format object offers ``write(patches, stream)`` / ``read(stream)`` for binary
streams and ``dumps(patches)`` / ``loads(data)`` for in-memory data.  Readers either
return a list of :class:`~.models.Patch` or raise :class:`~.errors.ParseError`; they
never let ``IndexError``, ``struct.error`` or decoding errors escape.  Writers raise
:class:`~.errors.FormatError` when patches cannot be represented.
"""

from __future__ import annotations

import io
import json
import re
from types import MappingProxyType
from typing import Any, Callable, Iterable, Iterator, Mapping

from .differ import coalesce, merge_runs
from .errors import FormatError, NewerVersionError, ParseError
from .models import ADDRESS_LIMIT, UNMAPPED, Patch

__all__ = [
    "DIF",
    "FORMATS",
    "IPS",
    "IPS32",
    "JSON",
    "MAX_INPUT_SIZE",
    "MAX_LINE_LENGTH",
    "MAX_LINES",
    "MAX_MODULES",
    "MAX_PATCHES",
    "MAX_RECORDS",
    "MAX_TOTAL_BYTES",
    "X64DBG",
    "DIFFormat",
    "IPS32Format",
    "IPSFormat",
    "JSONFormat",
    "PatchFormat",
    "X64dbgFormat",
    "get_format",
    "patches_from_json",
    "patches_to_json",
    "select_module",
]

# Hard limits applied by every reader.
MAX_INPUT_SIZE = 64 * 1024 * 1024
MAX_RECORDS = 500_000
MAX_PATCHES = 200_000
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_LINE_LENGTH = 4096
MAX_LINES = 2 * MAX_RECORDS
MAX_MODULES = 4096

IPS_MAX_RECORD = 0xFFFF
RLE_MIN_RUN = 16

_READ_CHUNK = 1 << 20
_RLE_WINDOW = 1 << 20
"""Bytes searched per regex call when looking for RLE runs (bounds how long the GIL is held)."""
_RUN_START = re.compile(rb"(.)\1{%d}" % (RLE_MIN_RUN - 1), re.DOTALL)
_WRITE_BATCH = 65536
"""Text lines the DIF and x64dbg writers collect before encoding them."""
_DIF_RECORD = re.compile(r"([0-9A-Fa-f]{1,16}):[ \t]*([0-9A-Fa-f]{2})[ \t]+([0-9A-Fa-f]{2})")
_X64_RECORD = re.compile(
    r"(?:0[xX])?([0-9A-Fa-f]{1,16}):(?:0[xX])?([0-9A-Fa-f]{1,2})->(?:0[xX])?([0-9A-Fa-f]{1,2})"
)
_JSON_FORMAT_TAG = "patch-ledger"
_JSON_VERSION = 1


# --------------------------------------------------------------------------- input


def _read_input(source: Any) -> bytes | str:
    """Read all data from a stream (or take bytes as-is), enforcing MAX_INPUT_SIZE."""
    limit = MAX_INPUT_SIZE
    if isinstance(source, (bytes, bytearray, memoryview)):
        data = bytes(source)
        if len(data) > limit:
            raise ParseError(f"input is larger than {limit} bytes")
        return data
    read = getattr(source, "read", None)
    if isinstance(source, str) or not callable(read):
        raise TypeError("expected a readable stream or bytes")
    chunks: list[Any] = []
    total = 0
    while True:
        chunk = read(_READ_CHUNK)
        if not chunk:
            break
        if not isinstance(chunk, (bytes, bytearray, str)):
            raise TypeError("stream returned neither bytes nor text")
        chunks.append(chunk)
        total += len(chunk)
        if total > limit:
            raise ParseError(f"input is larger than {limit} bytes")
    if not chunks:
        return b""
    if all(isinstance(chunk, str) for chunk in chunks):
        return "".join(chunks)
    if any(isinstance(chunk, str) for chunk in chunks):
        raise TypeError("stream mixed bytes and text")
    return b"".join(chunks)


def _binary_input(data: Any) -> bytes:
    if isinstance(data, str):
        raise TypeError("this format needs binary data, not text")
    if isinstance(data, (bytes, bytearray, memoryview)):
        raw = bytes(data)
        if len(raw) > MAX_INPUT_SIZE:
            raise ParseError(f"input is larger than {MAX_INPUT_SIZE} bytes")
        return raw
    raise TypeError(f"expected bytes, not {type(data).__name__}")


def _text_input(data: Any, *, strict: bool) -> str:
    if isinstance(data, str):
        text = data
    elif isinstance(data, (bytes, bytearray, memoryview)):
        raw = bytes(data)
        # Refuse oversized input before decoding it (streams are capped by _read_input).
        if len(raw) > MAX_INPUT_SIZE:
            raise ParseError(f"input is larger than {MAX_INPUT_SIZE} bytes")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            if strict:
                raise ParseError("input is not valid UTF-8") from None
            text = raw.decode("latin-1")
    else:
        raise TypeError(f"expected bytes or str, not {type(data).__name__}")
    if len(text) > MAX_INPUT_SIZE:
        raise ParseError(f"input is larger than {MAX_INPUT_SIZE} characters")
    if text.startswith("\ufeff"):
        text = text[1:]
    return text


def _prepare(patches: Iterable[Patch], *, space: str, need_original: bool) -> list[Patch]:
    """Project patches into one location space and merge them for export."""
    items: list[Patch] = []
    for patch in patches:
        if not isinstance(patch, Patch):
            raise TypeError(f"expected Patch, got {type(patch).__name__}")
        if space == "file":
            if patch.file_offset == UNMAPPED:
                raise FormatError(f"patch {patch.patch_id} has no file offset")
            items.append(patch.copy(addr=UNMAPPED))
        else:
            if patch.addr == UNMAPPED:
                raise FormatError(f"patch {patch.patch_id} has no virtual address")
            items.append(patch.copy(file_offset=UNMAPPED))
    merged = coalesce(items)
    if need_original:
        for patch in merged:
            if not patch.original:
                where = patch.file_offset if space == "file" else patch.addr
                raise FormatError(f"patch at {where:#x} has no recorded original bytes")
    return merged


def _runs_to_patches(runs: list[list[Any]], *, space: str) -> list[Patch]:
    """Turn ``[start, original, patched]`` runs into sorted, disjoint patches."""
    runs.sort(key=lambda run: run[0])
    merged: list[list[Any]] = []
    for start, original, patched in runs:
        if merged:
            prev = merged[-1]
            prev_end = prev[0] + len(prev[2])
            if start < prev_end:
                raise ParseError(f"location {start:#x} is listed more than once")
            if start == prev_end:
                prev[1] += original
                prev[2] += patched
                continue
        merged.append([start, bytearray(original), bytearray(patched)])
    if len(merged) > MAX_PATCHES:
        raise ParseError(f"more than {MAX_PATCHES} separate patches")
    result: list[Patch] = []
    for start, original, patched in merged:
        if start + len(patched) > ADDRESS_LIMIT:
            raise ParseError(f"patch at {start:#x} runs past the end of the address space")
        if space == "file":
            result.append(Patch(UNMAPPED, start, bytes(original), bytes(patched)))
        else:
            result.append(Patch(start, UNMAPPED, bytes(original), bytes(patched)))
    return result


def _add_record(runs: list[list[Any]], location: int, old: int, new: int) -> None:
    if runs:
        last = runs[-1]
        if last[0] + len(last[2]) == location:
            last[1].append(old)
            last[2].append(new)
            return
    runs.append([location, bytearray((old,)), bytearray((new,))])


def _lines(text: str) -> Iterator[tuple[int, str]]:
    """Yield ``(line_number, stripped_line)`` for non-blank lines, lazily.

    Lines end at ``\\n``, ``\\r\\n`` or ``\\r``.  Enforces MAX_LINES and MAX_LINE_LENGTH.
    """
    for number, raw_line in enumerate(io.StringIO(text, newline=None), 1):
        if number > MAX_LINES:
            raise ParseError(f"more than {MAX_LINES} lines")
        if len(raw_line) > MAX_LINE_LENGTH + 1:
            raise ParseError(f"line {number} is longer than {MAX_LINE_LENGTH} characters")
        line = raw_line.strip()
        if line:
            yield number, line


def _plain_name(value: Any, what: str, default: str | None = None) -> str:
    if value is None and default is not None:
        return default
    if not isinstance(value, str):
        raise TypeError(f"{what} must be a str")
    name = value.strip()
    if not name:
        if default is not None:
            return default
        raise FormatError(f"{what} must not be empty")
    if "\n" in name or "\r" in name:
        raise FormatError(f"{what} must be a single line")
    if len(name) > MAX_LINE_LENGTH - 1:
        raise FormatError(f"{what} is too long")
    return name


def _check_width(width: Any) -> int:
    if isinstance(width, bool) or not isinstance(width, int) or not 1 <= width <= 16:
        raise ValueError("width must be an int between 1 and 16")
    return width


def _check_image_base(image_base: Any) -> int:
    if isinstance(image_base, bool) or not isinstance(image_base, int) or image_base < 0:
        raise ValueError("image_base must be a non-negative int")
    return image_base


def _rle_runs(data: bytes, window: int = _RLE_WINDOW) -> Iterator[tuple[int, int]]:
    """Yield ``(start, end)`` of every run of :data:`RLE_MIN_RUN` or more equal bytes.

    The result equals the spans of ``re.finditer(rb"(.)\\1{15,}", data, re.DOTALL)``,
    but no single regex or string call looks at more than ``window`` bytes, so the
    GIL is released regularly even for runs or buffers of many megabytes.  A window
    without a match is followed by one that overlaps it by ``RLE_MIN_RUN - 1`` bytes:
    a run that starts any earlier would have matched completely inside the window.
    """
    if window <= RLE_MIN_RUN:
        raise ValueError(f"window must be larger than {RLE_MIN_RUN}")
    size = len(data)
    position = 0
    while position < size:
        stop = min(size, position + window)
        match = _RUN_START.search(data, position, stop)
        if match is None:
            if stop >= size:
                return
            position = stop - (RLE_MIN_RUN - 1)
            continue
        start, end = match.span()
        value = data[start : start + 1]
        while end < size:  # follow the run in bounded slices
            chunk = data[end : min(size, end + window)]
            run = len(chunk) - len(chunk.lstrip(value))
            end += run
            if run < len(chunk):
                break
        yield start, end
        position = end


# ------------------------------------------------------------------------ base class


class PatchFormat:
    """Common interface of all patch file formats."""

    name = ""
    title = ""
    extension = ""
    binary = True

    def dumps(self, patches: Iterable[Patch], **options: Any) -> bytes:
        raise NotImplementedError

    def loads(self, data: Any, **options: Any) -> list[Patch]:
        raise NotImplementedError

    def write(self, patches: Iterable[Patch], stream: Any, **options: Any) -> None:
        """Encode ``patches`` and write the bytes to the binary ``stream``."""
        stream.write(self.dumps(patches, **options))

    def read(self, stream: Any, **options: Any) -> list[Patch]:
        """Read the whole ``stream`` (binary, or text for text formats) and parse it."""
        return self.loads(_read_input(stream), **options)

    def __repr__(self) -> str:
        return f"<{type(self).__name__} {self.name}>"


# ------------------------------------------------------------------------ IPS family


class IPSFormat(PatchFormat):
    """Classic IPS: ``PATCH``, records of 3-byte offset + 2-byte size + data, ``EOF``.

    A record with size 0 is an RLE record (2-byte run length + 1 value byte).  An
    optional 3-byte truncation suffix after ``EOF`` is accepted and ignored (its value
    is reported by :meth:`loads_with_truncation`).
    Because a record offset of 0x454F46 would read as ``EOF``, the writer never starts
    a record there: it moves the boundary back one byte, using the neighbouring patch
    bytes or the ``read_byte`` callback for the byte at 0x454F45.
    """

    name = "ips"
    title = "IPS"
    extension = ".ips"
    magic = b"PATCH"
    eof = b"EOF"
    offset_size = 3
    truncate_size = 3

    @property
    def max_offset(self) -> int:
        return (1 << (8 * self.offset_size)) - 1

    @property
    def eof_offset(self) -> int:
        """The record offset that collides with the end-of-file marker."""
        return int.from_bytes(self.eof, "big")

    def dumps(
        self,
        patches: Iterable[Patch],
        *,
        rle: bool = True,
        read_byte: Callable[[int], int | None] | None = None,
    ) -> bytes:
        """Encode patches by file offset; overlapping patches are applied in order."""
        records = []
        for patch in patches:
            if not isinstance(patch, Patch):
                raise TypeError(f"expected Patch, got {type(patch).__name__}")
            if patch.file_offset == UNMAPPED:
                raise FormatError(f"patch {patch.patch_id} has no file offset")
            records.append((patch.file_offset, patch.patched))
        out = bytearray(self.magic)
        for offset, data in merge_runs(records):
            if offset == self.eof_offset:
                value = read_byte(offset - 1) if read_byte is not None else None
                if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 0xFF:
                    raise FormatError(
                        f"a {self.title} record cannot start at {offset:#x} (it reads as the "
                        f"EOF marker) and the byte at {offset - 1:#x} is unknown"
                    )
                offset -= 1
                data = bytes((value,)) + data
            for start, end, is_rle in self._plan(data, offset, rle):
                record_offset = offset + start
                if record_offset > self.max_offset:
                    hint = "; use IPS32" if self.offset_size == 3 else ""
                    raise FormatError(
                        f"offset {record_offset:#x} does not fit in {self.offset_size} bytes{hint}"
                    )
                out += record_offset.to_bytes(self.offset_size, "big")
                if is_rle:
                    out += b"\x00\x00" + (end - start).to_bytes(2, "big") + data[start : start + 1]
                else:
                    out += (end - start).to_bytes(2, "big") + data[start:end]
        out += self.eof
        return bytes(out)

    def _plan(self, data: bytes, base: int, rle: bool) -> list[tuple[int, int, bool]]:
        """Split one run into records: (start, end, is_rle) relative to ``data``."""
        pieces: list[list[Any]] = []
        position = 0
        if rle:
            for start, end in _rle_runs(data):
                if start > position:
                    pieces.append([position, start, False])
                pieces.append([start, end, True])
                position = end
        if position < len(data):
            pieces.append([position, len(data), False])
        records: list[list[Any]] = []
        for start, end, is_rle in pieces:
            while end - start > IPS_MAX_RECORD:
                records.append([start, start + IPS_MAX_RECORD, is_rle])
                start += IPS_MAX_RECORD
            records.append([start, end, is_rle])
        forbidden = self.eof_offset - base
        index = 0
        while index < len(records):
            start, end, is_rle = records[index]
            if start == forbidden:
                if index == 0:  # pragma: no cover - dumps() moves such runs back first
                    raise FormatError("internal error: run starts at the EOF offset")
                previous = records[index - 1]
                previous[1] -= 1
                start -= 1
                if is_rle and data[start] != data[start + 1]:
                    is_rle = False
                replacement = [[start, end, is_rle]]
                if end - start > IPS_MAX_RECORD:
                    replacement = [
                        [start, start + IPS_MAX_RECORD, is_rle],
                        [start + IPS_MAX_RECORD, end, is_rle],
                    ]
                records[index : index + 1] = replacement
                if previous[1] == previous[0]:
                    del records[index - 1]
                    index -= 1
            index += 1
        # Re-join neighbours of the same kind that fit in one record again (record
        # starts are only ever removed here, so no record can move onto the EOF offset).
        compact: list[list[Any]] = []
        for record in records:
            if compact:
                last = compact[-1]
                same_kind = last[2] == record[2] and (
                    not record[2] or data[last[0]] == data[record[0]]
                )
                if same_kind and record[1] - last[0] <= IPS_MAX_RECORD:
                    last[1] = record[1]
                    continue
            compact.append(list(record))
        return [(start, end, is_rle) for start, end, is_rle in compact]

    def loads(self, data: Any) -> list[Patch]:
        """Parse IPS data; records are merged into disjoint patches (later records win)."""
        return self.loads_with_truncation(data)[0]

    def loads_with_truncation(self, data: Any) -> tuple[list[Patch], int | None]:
        """Like :meth:`loads`, but also return the truncation size after ``EOF``.

        The second item is the output file size the patch file asks for (the optional
        suffix after the end marker), or ``None`` when the file has no such suffix.
        Patch Ledger never changes the file size; callers can tell the user that the
        request was ignored.
        """
        raw = _binary_input(data)
        magic = self.magic
        if raw[: len(magic)] != magic:
            raise ParseError(f"missing {magic.decode()} header")
        size_of_offset = self.offset_size
        length = len(raw)
        position = len(magic)
        records: list[tuple[int, bytes]] = []
        total = 0
        truncation: int | None = None
        while True:
            if position + size_of_offset > length:
                raise ParseError("unexpected end of data before the EOF marker")
            if raw[position : position + size_of_offset] == self.eof:
                position += size_of_offset
                trailing = length - position
                if trailing == self.truncate_size:
                    truncation = int.from_bytes(raw[position:], "big")
                    break
                if trailing == 0:
                    break
                raise ParseError(f"{trailing} unexpected bytes after the EOF marker")
            record_at = position
            offset = int.from_bytes(raw[position : position + size_of_offset], "big")
            position += size_of_offset
            if position + 2 > length:
                raise ParseError(f"record at {record_at:#x}: truncated size field")
            size = int.from_bytes(raw[position : position + 2], "big")
            position += 2
            if size:
                if position + size > length:
                    raise ParseError(f"record at {record_at:#x}: data truncated")
                total += size
                if total > MAX_TOTAL_BYTES:
                    raise ParseError(f"more than {MAX_TOTAL_BYTES} patched bytes")
                payload = raw[position : position + size]
                position += size
            else:
                if position + 3 > length:
                    raise ParseError(f"record at {record_at:#x}: truncated RLE record")
                run = int.from_bytes(raw[position : position + 2], "big")
                value = raw[position + 2]
                position += 3
                if run == 0:
                    raise ParseError(f"record at {record_at:#x}: RLE run of length zero")
                total += run
                if total > MAX_TOTAL_BYTES:
                    raise ParseError(f"more than {MAX_TOTAL_BYTES} patched bytes")
                payload = bytes((value,)) * run
            if len(records) >= MAX_RECORDS:
                raise ParseError(f"more than {MAX_RECORDS} records")
            records.append((offset, payload))
        runs = merge_runs(records)
        if len(runs) > MAX_PATCHES:
            raise ParseError(f"more than {MAX_PATCHES} separate patches")
        patches = [Patch(UNMAPPED, offset, b"", payload) for offset, payload in runs]
        return patches, truncation


class IPS32Format(IPSFormat):
    """IPS32: ``IPS32`` header, 4-byte offsets, ``EEOF`` marker (offset 0x45454F46 avoided)."""

    name = "ips32"
    title = "IPS32"
    extension = ".ips32"
    magic = b"IPS32"
    eof = b"EEOF"
    offset_size = 4
    truncate_size = 4


# ------------------------------------------------------------------------------- DIF


class DIFFormat(PatchFormat):
    """IDA style DIF text: a header line, a blank line, the file name, then one
    ``OFFSET: OO NN`` line per changed byte (file offsets, hex)."""

    name = "dif"
    title = "IDA DIF"
    extension = ".dif"
    binary = False
    header = "This difference file has been created by Patch Ledger"

    def dumps(
        self, patches: Iterable[Patch], *, filename: str = "input", width: int | None = None
    ) -> bytes:
        """Encode changed bytes; every patch needs a file offset and original bytes."""
        name = _plain_name(filename, "filename", default="input")
        merged = _prepare(patches, space="file", need_original=True)
        highest = max((patch.file_end - 1 for patch in merged), default=0)
        digits = _check_width(width) if width is not None else (8 if highest <= 0xFFFFFFFF else 16)
        if highest >= 16**digits:
            raise FormatError(f"offset {highest:#x} does not fit in {digits} hex digits")
        out = bytearray(f"{self.header}\n\n{name}\n".encode("utf-8"))
        batch: list[str] = []
        for patch in merged:
            base = patch.file_offset
            for index, (old, new) in enumerate(zip(patch.original, patch.patched)):
                if old != new:
                    batch.append(f"{base + index:0{digits}X}: {old:02X} {new:02X}\n")
                    if len(batch) >= _WRITE_BATCH:
                        out += "".join(batch).encode("utf-8")
                        batch.clear()
        out += "".join(batch).encode("utf-8")
        return bytes(out)

    def loads(self, data: Any) -> list[Patch]:
        """Parse DIF text into file-offset patches with original bytes."""
        text = _text_input(data, strict=False)
        header_seen = False
        filename_seen = False
        runs: list[list[Any]] = []
        count = 0
        for number, line in _lines(text):
            if not header_seen:
                if not line.lower().startswith("this difference file"):
                    raise ParseError("missing 'This difference file' header")
                header_seen = True
                continue
            match = _DIF_RECORD.fullmatch(line)
            if match is None:
                if count == 0 and not filename_seen:
                    filename_seen = True
                    continue
                raise ParseError(f"line {number}: not a DIF record")
            count += 1
            if count > MAX_RECORDS:
                raise ParseError(f"more than {MAX_RECORDS} records")
            _add_record(
                runs, int(match.group(1), 16), int(match.group(2), 16), int(match.group(3), 16)
            )
        if not header_seen:
            raise ParseError("missing 'This difference file' header")
        return _runs_to_patches(runs, space="file")


# --------------------------------------------------------------------------- x64dbg


def select_module(modules: Mapping[str, list[Patch]], module: str | None) -> list[Patch]:
    """Pick the patches of one module from :meth:`X64dbgFormat.loads_modules` output.

    With ``module=None`` the file must contain at most one module.  Otherwise an exact
    name match wins, then a unique case-insensitive match.  Raises :class:`ParseError`
    when the choice is ambiguous or the module is absent.
    """
    if module is None:
        if not modules:
            return []
        if len(modules) == 1:
            return list(next(iter(modules.values())))
        raise ParseError("file has patches for several modules: " + _module_list(modules))
    if module in modules:
        return list(modules[module])
    matches = [patches for name, patches in modules.items() if name.lower() == module.lower()]
    if len(matches) == 1:
        return list(matches[0])
    available = _module_list(modules) or "none"
    raise ParseError(f"no patches for module {_shown_name(module)} (file has: {available})")


_LISTED_MODULES = 10
"""Most module names an error message lists (keeps every message under 1 KiB)."""
_SHOWN_NAME = 64
"""Most characters of one module name an error message repeats."""


def _shown_name(name: str) -> str:
    """``repr`` of a bounded prefix of a module name taken from the input."""
    return repr(name[:_SHOWN_NAME]) + ("..." if len(name) > _SHOWN_NAME else "")


def _module_list(modules: Mapping[str, Any]) -> str:
    """Sorted module names for an error message, bounded in count and length."""
    names = sorted(modules)
    listed = [
        name if len(name) <= _SHOWN_NAME else name[:_SHOWN_NAME] + "..."
        for name in names[:_LISTED_MODULES]
    ]
    if len(names) > _LISTED_MODULES:
        listed.append(f"and {len(names) - _LISTED_MODULES} more")
    return ", ".join(listed)


class X64dbgFormat(PatchFormat):
    """x64dbg patch file (``*.1337``): ``>module`` lines, then ``RVA:OLD->NEW`` per byte.

    RVAs are relative to the module's image base.
    """

    name = "x64dbg"
    title = "x64dbg 1337"
    extension = ".1337"
    binary = False

    def dumps(
        self,
        patches: Iterable[Patch],
        *,
        module: str,
        image_base: int,
        width: int = 16,
    ) -> bytes:
        """Encode changed bytes; every patch needs a virtual address and original bytes."""
        name = _plain_name(module, "module")
        _check_image_base(image_base)
        digits = _check_width(width)
        limit = 16**digits
        merged = _prepare(patches, space="va", need_original=True)
        out = bytearray(f">{name}\n".encode("utf-8"))
        batch: list[str] = []
        for patch in merged:
            if patch.addr < image_base:
                raise FormatError(
                    f"patch at {patch.addr:#x} lies below the image base {image_base:#x}"
                )
            for index, (old, new) in enumerate(zip(patch.original, patch.patched)):
                if old == new:
                    continue
                rva = patch.addr + index - image_base
                if rva >= limit:
                    raise FormatError(f"RVA {rva:#x} does not fit in {digits} hex digits")
                batch.append(f"{rva:0{digits}X}:{old:02X}->{new:02X}\n")
                if len(batch) >= _WRITE_BATCH:
                    out += "".join(batch).encode("utf-8")
                    batch.clear()
        out += "".join(batch).encode("utf-8")
        return bytes(out)

    def loads_modules(self, data: Any) -> dict[str, list[Patch]]:
        """Parse all sections; patch addresses are RVAs and file offsets are unknown."""
        text = _text_input(data, strict=False)
        sections: dict[str, list[list[Any]]] = {}
        current: list[list[Any]] | None = None
        count = 0
        for number, line in _lines(text):
            if line.startswith(">"):
                name = line[1:].strip()
                if not name:
                    raise ParseError(f"line {number}: empty module name")
                if name not in sections and len(sections) >= MAX_MODULES:
                    raise ParseError(f"more than {MAX_MODULES} modules")
                current = sections.setdefault(name, [])
                continue
            if current is None:
                raise ParseError(f"line {number}: patch record before the first '>module' line")
            match = _X64_RECORD.fullmatch(line.replace(" ", "").replace("\t", ""))
            if match is None:
                raise ParseError(f"line {number}: not an x64dbg patch record")
            count += 1
            if count > MAX_RECORDS:
                raise ParseError(f"more than {MAX_RECORDS} records")
            _add_record(
                current, int(match.group(1), 16), int(match.group(2), 16), int(match.group(3), 16)
            )
        result: dict[str, list[Patch]] = {}
        total = 0
        for name, runs in sections.items():
            patches = _runs_to_patches(runs, space="va")
            total += len(patches)
            if total > MAX_PATCHES:
                raise ParseError(f"more than {MAX_PATCHES} separate patches")
            result[name] = patches
        return result

    def read_modules(self, stream: Any) -> dict[str, list[Patch]]:
        """Stream variant of :meth:`loads_modules`."""
        return self.loads_modules(_read_input(stream))

    def rebase(self, patches: Iterable[Patch], image_base: int) -> list[Patch]:
        """Move RVA patches (from :meth:`loads_modules`) to ``image_base + RVA``."""
        _check_image_base(image_base)
        items = list(patches)
        if not image_base:
            return items
        rebased: list[Patch] = []
        for patch in items:
            if patch.addr + image_base + patch.size > ADDRESS_LIMIT:
                raise ParseError(f"RVA {patch.addr:#x} plus image base overflows")
            rebased.append(patch.copy(addr=patch.addr + image_base))
        return rebased

    def loads(
        self, data: Any, *, image_base: int = 0, module: str | None = None
    ) -> list[Patch]:
        """Parse one module's patches; addresses become ``image_base + RVA``."""
        _check_image_base(image_base)
        return self.rebase(select_module(self.loads_modules(data), module), image_base)


# ----------------------------------------------------------------------------- JSON


def _json_int(text: str) -> int:
    if len(text) > 40:
        raise ParseError("integer literal is too long")
    return int(text)


def _json_float(text: str) -> float:
    raise ParseError("floating point numbers are not allowed")


def _json_constant(text: str) -> float:
    raise ParseError(f"{text} is not allowed")


def _json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ParseError(f"duplicate key {key[:64]!r}")
        result[key] = value
    return result


def patches_to_json(patches: Iterable[Patch], *, indent: int | None = None) -> str:
    """Serialise patches to the Patch Ledger JSON document (version 1)."""
    entries = []
    for patch in patches:
        if not isinstance(patch, Patch):
            raise TypeError(f"expected Patch, got {type(patch).__name__}")
        entries.append(patch.to_dict())
    document = {"format": _JSON_FORMAT_TAG, "version": _JSON_VERSION, "patches": entries}
    if indent is None:
        return json.dumps(document, separators=(",", ":"))
    return json.dumps(document, indent=indent)


_INPUT_LIMIT = -1
"""Default of ``patches_from_json(max_chars=...)``: :data:`MAX_INPUT_SIZE` at call time."""


def patches_from_json(text: str, *, max_chars: int | None = _INPUT_LIMIT) -> list[Patch]:
    """Parse a Patch Ledger JSON document; raises :class:`ParseError` when invalid.

    ``max_chars`` caps the length of ``text`` (default :data:`MAX_INPUT_SIZE`); ``None``
    skips that check, for text that is already in memory such as a stored ledger.  The
    :data:`MAX_PATCHES` and :data:`MAX_TOTAL_BYTES` limits always apply.  A document
    written by a newer release raises :class:`~.errors.NewerVersionError`.
    """
    if not isinstance(text, str):
        raise TypeError("expected str")
    limit = MAX_INPUT_SIZE if max_chars == _INPUT_LIMIT else max_chars
    if limit is not None and len(text) > limit:
        raise ParseError(f"input is larger than {limit} characters")
    try:
        document = json.loads(
            text,
            parse_int=_json_int,
            parse_float=_json_float,
            parse_constant=_json_constant,
            object_pairs_hook=_json_object,
        )
    except ParseError:
        raise
    except (ValueError, RecursionError) as exc:
        raise ParseError(f"invalid JSON: {exc}") from None
    if not isinstance(document, dict):
        raise ParseError("the JSON document must be an object")
    if document.get("format", _JSON_FORMAT_TAG) != _JSON_FORMAT_TAG:
        raise ParseError("not a Patch Ledger JSON document")
    version = document.get("version")
    if isinstance(version, bool) or not isinstance(version, int):
        raise ParseError("missing or invalid 'version'")
    if version > _JSON_VERSION:
        raise NewerVersionError(f"unsupported version {version} (written by a newer Patch Ledger)")
    if version != _JSON_VERSION:
        raise ParseError(f"unsupported version {version}")
    entries = document.get("patches")
    if not isinstance(entries, list):
        raise ParseError("'patches' must be a list")
    if len(entries) > MAX_PATCHES:
        raise ParseError(f"more than {MAX_PATCHES} patches")
    patches: list[Patch] = []
    seen: set[str] = set()
    total = 0
    for index, entry in enumerate(entries):
        try:
            patch = Patch.from_dict(entry)
        except (TypeError, ValueError) as exc:
            raise ParseError(f"patch #{index}: {exc}") from None
        if patch.patch_id in seen:
            raise ParseError(f"patch #{index}: duplicate id {patch.patch_id!r}")
        seen.add(patch.patch_id)
        total += patch.size
        if total > MAX_TOTAL_BYTES:
            raise ParseError(f"more than {MAX_TOTAL_BYTES} patched bytes")
        patches.append(patch)
    return patches


class JSONFormat(PatchFormat):
    """Lossless Patch Ledger JSON: ``{"format", "version": 1, "patches": [...]}``."""

    name = "json"
    title = "Patch Ledger JSON"
    extension = ".json"
    binary = False

    def dumps(self, patches: Iterable[Patch], *, indent: int | None = 2) -> bytes:
        return (patches_to_json(patches, indent=indent) + "\n").encode("utf-8")

    def loads(self, data: Any) -> list[Patch]:
        return patches_from_json(_text_input(data, strict=True))


# ------------------------------------------------------------------------- registry

IPS = IPSFormat()
IPS32 = IPS32Format()
DIF = DIFFormat()
JSON = JSONFormat()
X64DBG = X64dbgFormat()

FORMATS: Mapping[str, PatchFormat] = MappingProxyType(
    {fmt.name: fmt for fmt in (IPS, IPS32, DIF, JSON, X64DBG)}
)
"""Read-only registry of the supported formats by name."""


def get_format(name: str) -> PatchFormat:
    """Return the format registered under ``name`` (case-insensitive)."""
    try:
        return FORMATS[name.lower()]
    except (KeyError, AttributeError):
        raise ValueError(f"unknown patch format {name!r}") from None
