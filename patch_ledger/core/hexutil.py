"""Hex string helpers used for user input and reports."""

from __future__ import annotations

import re

from .errors import ParseError

__all__ = ["MAX_HEX_INPUT_BYTES", "format_hex", "hex_preview", "parse_hex_bytes"]

MAX_HEX_INPUT_BYTES = 1 << 20

_SEPARATORS = re.compile(r"[\s,;:]+")
_ESCAPED = re.compile(r"\\[xX]")
_HEX_TOKEN = re.compile(r"(?:0[xX])?([0-9A-Fa-f]+)")


def parse_hex_bytes(text: str, *, max_size: int = MAX_HEX_INPUT_BYTES) -> bytes:
    """Parse user supplied hex such as ``"90 90"``, ``"EB05"``, ``"0x90,0x90"`` or ``"\\x90\\x90"``.

    Every token must contain an even number of hex digits.  Raises :class:`ParseError`
    for empty, malformed or oversized input.
    """
    if not isinstance(text, str):
        raise ParseError("hex input must be text")
    if len(text) > max_size * 6 + 64:
        raise ParseError(f"hex input is longer than {max_size} bytes")
    cleaned = _ESCAPED.sub(" ", text)
    digits: list[str] = []
    for token in _SEPARATORS.split(cleaned.strip()):
        if not token:
            continue
        match = _HEX_TOKEN.fullmatch(token)
        if match is None:
            raise ParseError(f"invalid hex token {token[:32]!r}")
        value = match.group(1)
        if len(value) % 2:
            raise ParseError(f"hex token {token[:32]!r} has an odd number of digits")
        digits.append(value)
    joined = "".join(digits)
    if not joined:
        raise ParseError("no hex bytes given")
    if len(joined) // 2 > max_size:
        raise ParseError(f"hex input is longer than {max_size} bytes")
    return bytes.fromhex(joined)


def format_hex(data: bytes, sep: str = " ") -> str:
    """Uppercase hex with ``sep`` between bytes."""
    return sep.join(f"{byte:02X}" for byte in data)


def hex_preview(data: bytes, limit: int = 16) -> str:
    """Uppercase spaced hex of at most ``limit`` bytes, with ``...`` when truncated."""
    if limit < 1:
        raise ValueError("limit must be positive")
    if len(data) <= limit:
        return format_hex(data)
    return format_hex(data[:limit]) + " ..."
