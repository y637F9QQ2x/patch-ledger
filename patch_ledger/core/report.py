"""Human readable ledger reports (Markdown for the UI, plain text for logs)."""

from __future__ import annotations

import re
from typing import Collection, Iterable, Sequence

from .hexutil import hex_preview
from .models import UNMAPPED, Patch

__all__ = [
    "LINK_PREFIX",
    "MAX_CONFLICT_LINES",
    "MAX_REPORT_ROWS",
    "STATE_DISABLED",
    "STATE_DRIFTED",
    "STATE_ENABLED",
    "STATE_UNREADABLE",
    "patch_state",
    "render_markdown",
    "render_text",
]

STATE_ENABLED = "enabled"
STATE_DISABLED = "disabled"
STATE_DRIFTED = "modified"
STATE_UNREADABLE = "unreadable"

MAX_CONFLICT_LINES = 1000
"""Most overlapping pairs a report lists; further pairs are summarised in one line."""

MAX_REPORT_ROWS = 5000
"""Most patches a report lists; further patches are summarised in one line."""

LINK_PREFIX = "binaryninja://?expr="
"""URL prefix Binary Ninja's report view navigates to (``render_markdown(links=True)``)."""

_PREVIEW = 16
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _conflicts_not_listed(count: int) -> str:
    # The caller may pass a capped conflict list, so the count is a lower bound.
    return f"... at least {count} overlapping pairs; the first {MAX_CONFLICT_LINES} are listed"


def _rows_not_listed(patches: Sequence[Patch]) -> str:
    rest = len(patches) - MAX_REPORT_ROWS
    return (
        f"... {rest} more patch{'es' if rest != 1 else ''} not listed; "
        "export the ledger as JSON for the full list"
    )


def patch_state(patch: Patch, drifted: Collection[str] = (), unreadable: Collection[str] = ()) -> str:
    """Display state: unreadable, modified (bytes match neither state) or the flag."""
    if patch.patch_id in unreadable:
        return STATE_UNREADABLE
    if patch.patch_id in drifted:
        return STATE_DRIFTED
    return STATE_ENABLED if patch.enabled else STATE_DISABLED


def _location(value: int) -> str:
    return "-" if value == UNMAPPED else f"{value:#x}"


def _link(addr: int) -> str:
    """Markdown link that navigates Binary Ninja to ``addr`` (``-`` when unmapped)."""
    if addr == UNMAPPED:
        return "-"
    return f"[{addr:#x}]({LINK_PREFIX}{addr:#x})"


def _printable(text: str) -> str:
    """``text`` with lone surrogates replaced by ``?`` and control characters by spaces.

    Binary Ninja passes reports to its core as NUL-terminated UTF-8, so a NUL would cut
    the report short and a lone surrogate would make encoding it fail.
    """
    return _CONTROL.sub(" ", text.encode("utf-8", "replace").decode("utf-8"))


def _md(text: str) -> str:
    """Escape text for a Markdown table cell (also neutralises inline HTML, links and
    images)."""
    return (
        _printable(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\\", "\\\\")
        .replace("[", "\\[")
        .replace("]", "\\]")
        .replace("!", "\\!")
        .replace("~", "\\~")
        .replace("|", "\\|")
        .replace("`", "\\`")
        .replace("*", "\\*")
        .replace("_", "\\_")
    )


def _conflict_lines(
    patches: Sequence[Patch], conflicts: Iterable[tuple[Patch, Patch]]
) -> list[tuple[int, int, Patch, Patch]]:
    numbers = {patch.patch_id: index for index, patch in enumerate(patches, 1)}
    rows = []
    for first, second in conflicts:
        if first.patch_id in numbers and second.patch_id in numbers:
            rows.append((numbers[first.patch_id], numbers[second.patch_id], first, second))
    rows.sort(key=lambda row: (row[0], row[1]))
    return rows


def _where(patch: Patch) -> str:
    if patch.addr != UNMAPPED:
        return f"{patch.addr:#x}"
    return f"offset {patch.file_offset:#x}"


def _summary(patches: Sequence[Patch], drifted: Collection[str], unreadable: Collection[str]) -> str:
    enabled = sum(1 for patch in patches if patch.enabled)
    groups = {patch.group for patch in patches if patch.group}
    parts = [
        f"{len(patches)} patch{'es' if len(patches) != 1 else ''}",
        f"{enabled} enabled",
        f"{len(patches) - enabled} disabled",
        f"{sum(len(patch.patched) for patch in patches)} bytes",
        f"{len(groups)} group{'s' if len(groups) != 1 else ''}",
    ]
    flagged = sum(1 for patch in patches if patch.patch_id in drifted)
    if flagged:
        parts.append(f"{flagged} modified since recorded")
    missing = sum(1 for patch in patches if patch.patch_id in unreadable)
    if missing:
        parts.append(f"{missing} unreadable")
    return ", ".join(parts)


def render_markdown(
    patches: Sequence[Patch],
    *,
    title: str,
    drifted: Collection[str] = (),
    unreadable: Collection[str] = (),
    conflicts: Iterable[tuple[Patch, Patch]] = (),
    links: bool = False,
) -> str:
    """Markdown table of at most :data:`MAX_REPORT_ROWS` of ``patches`` (numbered from
    1) plus a conflict list of at most :data:`MAX_CONFLICT_LINES` pairs.

    With ``links``, a last ``Go`` column holds a ``binaryninja://?expr=`` link to each
    patch's address (``-`` for patches without one), so a click in Binary Ninja's
    report view navigates to the patch.  The other columns are unchanged."""
    lines = [f"# {_md(title)}", "", _summary(patches, drifted, unreadable), ""]
    if patches:
        header = "| # | State | Address | File offset | Size | Original | Patched | Group | Note |"
        rule = "|---:|---|---|---|---:|---|---|---|---|"
        if links:
            header += " Go |"
            rule += "---|"
        lines.append(header)
        lines.append(rule)
        for number, patch in enumerate(patches[:MAX_REPORT_ROWS], 1):
            original = hex_preview(patch.original, _PREVIEW) if patch.original else "?"
            cells = [
                str(number),
                patch_state(patch, drifted, unreadable),
                _location(patch.addr),
                _location(patch.file_offset),
                str(patch.size),
                f"`{original}`",
                f"`{hex_preview(patch.patched, _PREVIEW)}`",
                _md(patch.group),
                _md(patch.note),
            ]
            if links:
                cells.append(_link(patch.addr))
            lines.append("| " + " | ".join(cells) + " |")
        lines.append("")
        if len(patches) > MAX_REPORT_ROWS:
            lines.append(_rows_not_listed(patches))
            lines.append("")
    rows = _conflict_lines(patches, conflicts)
    if rows:
        lines.append("## Conflicts")
        lines.append("")
        for first_no, second_no, first, second in rows[:MAX_CONFLICT_LINES]:
            lines.append(
                f"- #{first_no} ({_where(first)}) overlaps #{second_no} ({_where(second)})"
            )
        if len(rows) > MAX_CONFLICT_LINES:
            lines.append(f"- {_conflicts_not_listed(len(rows))}")
        lines.append("")
    return "\n".join(lines)


def render_text(
    patches: Sequence[Patch],
    *,
    title: str,
    drifted: Collection[str] = (),
    unreadable: Collection[str] = (),
    conflicts: Iterable[tuple[Patch, Patch]] = (),
) -> str:
    """Plain-text equivalent of :func:`render_markdown`."""
    lines = [title, "=" * len(title), _summary(patches, drifted, unreadable), ""]
    for number, patch in enumerate(patches[:MAX_REPORT_ROWS], 1):
        original = hex_preview(patch.original, _PREVIEW) if patch.original else "?"
        details = [
            f"#{number}",
            patch_state(patch, drifted, unreadable),
            f"addr={_location(patch.addr)}",
            f"offset={_location(patch.file_offset)}",
            f"size={patch.size}",
            f"original=[{original}]",
            f"patched=[{hex_preview(patch.patched, _PREVIEW)}]",
        ]
        if patch.group:
            details.append(f"group={patch.group!r}")
        if patch.note:
            details.append(f"note={patch.note!r}")
        lines.append(" ".join(details))
    if len(patches) > MAX_REPORT_ROWS:
        lines.append(_rows_not_listed(patches))
    rows = _conflict_lines(patches, conflicts)
    if rows:
        lines.append("")
        lines.append("Conflicts:")
        for first_no, second_no, first, second in rows[:MAX_CONFLICT_LINES]:
            lines.append(f"  #{first_no} ({_where(first)}) overlaps #{second_no} ({_where(second)})")
        if len(rows) > MAX_CONFLICT_LINES:
            lines.append(f"  {_conflicts_not_listed(len(rows))}")
    return "\n".join(lines) + "\n"
