from __future__ import annotations

import pytest

from patch_ledger.core import errors
from patch_ledger.core.errors import (
    AddressError,
    FormatError,
    LedgerError,
    NewerVersionError,
    ParseError,
    PatchLedgerError,
    UnknownPatchError,
)


def test_hierarchy():
    for cls in (AddressError, FormatError, LedgerError, NewerVersionError, ParseError, UnknownPatchError):
        assert issubclass(cls, PatchLedgerError)
    assert issubclass(PatchLedgerError, Exception)
    assert issubclass(ParseError, ValueError) and issubclass(FormatError, ValueError)
    assert issubclass(NewerVersionError, ParseError)  # importers that handle ParseError keep working
    assert issubclass(AddressError, LookupError)
    assert issubclass(UnknownPatchError, LedgerError) and issubclass(UnknownPatchError, KeyError)
    assert sorted(errors.__all__) == sorted(
        name for name in vars(errors) if isinstance(getattr(errors, name), type) and not name.startswith("_")
    )


def test_unknown_patch_error_message():
    assert str(UnknownPatchError("no patch with id 'x'")) == "no patch with id 'x'"
    assert str(UnknownPatchError()) == "unknown patch"
    with pytest.raises(KeyError):
        raise UnknownPatchError("missing")


def test_errors_carry_their_message():
    for cls in (AddressError, FormatError, LedgerError, NewerVersionError, ParseError):
        assert str(cls("text")) == "text"
