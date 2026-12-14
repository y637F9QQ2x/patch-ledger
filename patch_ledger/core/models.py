"""Plain data model: patches, segments and pending byte writes.

Everything here is pure Python with no Binary Ninja dependency.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field, replace
from typing import Any, Mapping

__all__ = [
    "ADDRESS_LIMIT",
    "MAX_ADDRESS",
    "MAX_GROUP_LENGTH",
    "MAX_NOTE_LENGTH",
    "UNMAPPED",
    "Patch",
    "Segment",
    "WriteOp",
    "new_patch_id",
]

UNMAPPED = -1
"""Sentinel used for an unknown virtual address or an unknown file offset."""

ADDRESS_LIMIT = 1 << 64
MAX_ADDRESS = ADDRESS_LIMIT - 1
MAX_GROUP_LENGTH = 256
MAX_NOTE_LENGTH = 4096

_ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
_MAX_SHOWN_ID = 64
"""Most characters of a rejected patch id that an error message repeats."""


def new_patch_id() -> str:
    """Return a fresh random patch identifier (32 lowercase hex digits)."""
    return uuid.uuid4().hex


def _as_bytes(value: object, name: str) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    raise TypeError(f"{name} must be bytes-like, not {type(value).__name__}")


def _as_int(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int, not {type(value).__name__}")
    return value


def _as_location(value: object, name: str) -> int:
    number = _as_int(value, name)
    if number != UNMAPPED and not 0 <= number <= MAX_ADDRESS:
        raise ValueError(f"{name} {number:#x} is out of range")
    return number


def _as_text(value: object, name: str, limit: int) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a str, not {type(value).__name__}")
    if len(value) > limit:
        raise ValueError(f"{name} is longer than {limit} characters")
    return value


@dataclass
class Patch:
    """One contiguous byte patch.

    ``addr`` is the virtual address in the analysis view and ``file_offset`` the
    offset in the data that backs the view.  Either may be :data:`UNMAPPED`, but not
    both.  ``original`` holds the bytes that were present before the patch was
    applied (empty when unknown) and ``patched`` holds the replacement bytes.
    """

    addr: int
    file_offset: int
    original: bytes
    patched: bytes
    group: str = ""
    note: str = ""
    enabled: bool = True
    patch_id: str = field(default_factory=new_patch_id)

    def __post_init__(self) -> None:
        self.addr = _as_location(self.addr, "addr")
        self.file_offset = _as_location(self.file_offset, "file_offset")
        if self.addr == UNMAPPED and self.file_offset == UNMAPPED:
            raise ValueError("a patch needs a virtual address or a file offset")
        self.original = _as_bytes(self.original, "original")
        self.patched = _as_bytes(self.patched, "patched")
        size = len(self.patched)
        if size == 0:
            raise ValueError("patched bytes must not be empty")
        if self.original and len(self.original) != size:
            raise ValueError(
                f"original has {len(self.original)} bytes but patched has {size}"
            )
        if self.addr != UNMAPPED and self.addr + size > ADDRESS_LIMIT:
            raise ValueError("patch runs past the end of the address space")
        if self.file_offset != UNMAPPED and self.file_offset + size > ADDRESS_LIMIT:
            raise ValueError("patch runs past the largest representable file offset")
        self.group = _as_text(self.group, "group", MAX_GROUP_LENGTH)
        self.note = _as_text(self.note, "note", MAX_NOTE_LENGTH)
        if not isinstance(self.enabled, bool):
            raise TypeError(f"enabled must be a bool, not {type(self.enabled).__name__}")
        if not isinstance(self.patch_id, str):
            raise TypeError(f"patch_id must be a str, not {type(self.patch_id).__name__}")
        if not _ID_RE.fullmatch(self.patch_id):
            # The id may come from a hostile file: echo only a bounded prefix of it.
            shown = self.patch_id[:_MAX_SHOWN_ID]
            more = "..." if len(self.patch_id) > _MAX_SHOWN_ID else ""
            raise ValueError(f"invalid patch id {shown!r}{more}")

    # -- geometry -------------------------------------------------------------

    @property
    def size(self) -> int:
        """Number of patched bytes."""
        return len(self.patched)

    @property
    def end(self) -> int:
        """Exclusive end virtual address, or :data:`UNMAPPED`."""
        return UNMAPPED if self.addr == UNMAPPED else self.addr + len(self.patched)

    @property
    def file_end(self) -> int:
        """Exclusive end file offset, or :data:`UNMAPPED`."""
        if self.file_offset == UNMAPPED:
            return UNMAPPED
        return self.file_offset + len(self.patched)

    @property
    def has_addr(self) -> bool:
        return self.addr != UNMAPPED

    @property
    def has_file_offset(self) -> bool:
        return self.file_offset != UNMAPPED

    @property
    def has_original(self) -> bool:
        return bool(self.original)

    def covers_addr(self, addr: int) -> bool:
        """True when the virtual address ``addr`` lies inside this patch."""
        return self.addr != UNMAPPED and self.addr <= addr < self.addr + len(self.patched)

    def covers_file_offset(self, offset: int) -> bool:
        """True when the file offset ``offset`` lies inside this patch."""
        return (
            self.file_offset != UNMAPPED
            and self.file_offset <= offset < self.file_offset + len(self.patched)
        )

    # -- helpers --------------------------------------------------------------

    def copy(self, **changes: Any) -> Patch:
        """Return a validated copy with ``changes`` applied (the id is kept unless given)."""
        return replace(self, **changes)

    def same_content(self, other: Patch) -> bool:
        """True when both patches describe the same bytes at the same locations."""
        return (
            self.addr == other.addr
            and self.file_offset == other.file_offset
            and self.original == other.original
            and self.patched == other.patched
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialise to plain JSON-compatible types (bytes become lowercase hex)."""
        return {
            "id": self.patch_id,
            "addr": None if self.addr == UNMAPPED else self.addr,
            "file_offset": None if self.file_offset == UNMAPPED else self.file_offset,
            "original": self.original.hex(),
            "patched": self.patched.hex(),
            "group": self.group,
            "note": self.note,
            "enabled": self.enabled,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Patch:
        """Inverse of :meth:`to_dict`.

        ``addr``, ``file_offset`` and ``patched`` are required; ``addr`` and
        ``file_offset`` may be ``null`` (or -1) for an unknown location.  ``original``,
        ``group``, ``note``, ``enabled`` and ``id`` are optional.  Unknown keys are
        ignored.  Raises :class:`ValueError` or :class:`TypeError` on invalid input.
        """
        if not isinstance(data, Mapping):
            raise TypeError(f"patch entry must be an object, not {type(data).__name__}")
        kwargs: dict[str, Any] = {
            "addr": _location_field(data, "addr"),
            "file_offset": _location_field(data, "file_offset"),
            "original": _hex_field(data, "original", required=False),
            "patched": _hex_field(data, "patched", required=True),
            "group": data.get("group", ""),
            "note": data.get("note", ""),
            "enabled": data.get("enabled", True),
        }
        if "id" in data:
            kwargs["patch_id"] = data["id"]
        return cls(**kwargs)


def _location_field(data: Mapping[str, Any], key: str) -> int:
    if key not in data:
        raise ValueError(f"missing required field {key!r}")
    value = data[key]
    if value is None:
        return UNMAPPED
    return _as_int(value, key)


def _hex_field(data: Mapping[str, Any], key: str, *, required: bool) -> bytes:
    if key not in data:
        if required:
            raise ValueError(f"missing required field {key!r}")
        return b""
    value = data[key]
    if not isinstance(value, str):
        raise TypeError(f"{key} must be a hex string, not {type(value).__name__}")
    try:
        return bytes.fromhex(value)
    except ValueError:
        raise ValueError(f"{key} is not valid hex") from None


@dataclass(frozen=True)
class Segment:
    """A file-backed mapping of ``size`` bytes from ``file_offset`` to ``vaddr``."""

    vaddr: int
    file_offset: int
    size: int

    def __post_init__(self) -> None:
        for name in ("vaddr", "file_offset", "size"):
            value = _as_int(getattr(self, name), name)
            if value < 0:
                raise ValueError(f"{name} must not be negative")
        if self.vaddr + self.size > ADDRESS_LIMIT:
            raise ValueError("segment runs past the end of the address space")
        if self.file_offset + self.size > ADDRESS_LIMIT:
            raise ValueError("segment runs past the largest representable file offset")

    @property
    def vend(self) -> int:
        """Exclusive end virtual address."""
        return self.vaddr + self.size

    @property
    def file_end(self) -> int:
        """Exclusive end file offset."""
        return self.file_offset + self.size

    def contains_va(self, addr: int) -> bool:
        return self.vaddr <= addr < self.vaddr + self.size

    def contains_file(self, offset: int) -> bool:
        return self.file_offset <= offset < self.file_offset + self.size


@dataclass(frozen=True)
class WriteOp:
    """Bytes that have to be written so that a view reflects the ledger state.

    Writers should use ``addr`` when it is known and fall back to ``file_offset``.
    """

    addr: int
    file_offset: int
    data: bytes
    patch_id: str = ""

    def __post_init__(self) -> None:
        _as_location(self.addr, "addr")
        _as_location(self.file_offset, "file_offset")
        if self.addr == UNMAPPED and self.file_offset == UNMAPPED:
            raise ValueError("a write needs a virtual address or a file offset")
        object.__setattr__(self, "data", _as_bytes(self.data, "data"))
