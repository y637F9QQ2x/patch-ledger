"""Exception hierarchy shared by every Patch Ledger module."""

from __future__ import annotations

__all__ = [
    "AddressError",
    "FormatError",
    "LedgerError",
    "NewerVersionError",
    "ParseError",
    "PatchLedgerError",
    "UnknownPatchError",
]


class PatchLedgerError(Exception):
    """Base class for all errors raised deliberately by Patch Ledger."""


class ParseError(PatchLedgerError, ValueError):
    """Input given to a parser is malformed, truncated or exceeds a hard limit."""


class NewerVersionError(ParseError):
    """A Patch Ledger JSON document uses a format version newer than this release reads."""


class FormatError(PatchLedgerError, ValueError):
    """A set of patches cannot be represented in the requested output format."""


class AddressError(PatchLedgerError, LookupError):
    """An address or file offset is not covered by any segment."""


class LedgerError(PatchLedgerError):
    """A ledger operation cannot be carried out."""


class UnknownPatchError(LedgerError, KeyError):
    """No patch with the requested identifier exists in the ledger."""

    def __str__(self) -> str:  # KeyError would otherwise repr() the message
        return str(self.args[0]) if self.args else "unknown patch"
