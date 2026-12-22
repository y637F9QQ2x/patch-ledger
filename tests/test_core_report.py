from __future__ import annotations

import json

from patch_ledger.core.formats import patches_from_json, patches_to_json
from patch_ledger.core.manager import detect_conflicts
from patch_ledger.core.models import UNMAPPED, Patch
from patch_ledger.core.report import (
    LINK_PREFIX,
    MAX_CONFLICT_LINES,
    STATE_DISABLED,
    STATE_DRIFTED,
    STATE_ENABLED,
    STATE_UNREADABLE,
    patch_state,
    render_markdown,
    render_text,
)


def _ledger():
    first = Patch(0x401000, 0x400, b"\x74\x05", b"\xeb\x05", group="crack", note="skip check")
    second = Patch(UNMAPPED, 0x1700, b"", bytes(range(20)), enabled=False)
    third = Patch(0x401001, 0x401, b"\x05", b"\x90", note="a|b <script>*x*_y_`z`\nnext")
    return [first, second, third]


class TestReport:
    def test_states(self):
        first, second, third = _ledger()
        assert patch_state(first) == STATE_ENABLED
        assert patch_state(second) == STATE_DISABLED
        assert patch_state(first, drifted={first.patch_id}) == STATE_DRIFTED
        assert patch_state(first, drifted={first.patch_id}, unreadable={first.patch_id}) == STATE_UNREADABLE

    def test_markdown(self):
        first, second, third = _ledger()
        text = render_markdown(
            [first, second, third],
            title="Patch Ledger: a|b.exe",
            drifted={third.patch_id},
            conflicts=[(first, third), (first, Patch(0, 0, b"", b"\x00"))],
        )
        lines = text.splitlines()
        assert lines[0] == "# Patch Ledger: a\\|b.exe"
        assert lines[2] == "3 patches, 2 enabled, 1 disabled, 23 bytes, 1 group, 1 modified since recorded"
        assert "| # | State | Address | File offset | Size | Original | Patched | Group | Note |" in lines
        assert "| 1 | enabled | 0x401000 | 0x400 | 2 | `74 05` | `EB 05` | crack | skip check |" in lines
        row = next(line for line in lines if line.startswith("| 2 |"))
        assert row == "| 2 | disabled | - | 0x1700 | 20 | `?` | `00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F ...` |  |  |"
        row = next(line for line in lines if line.startswith("| 3 |"))
        assert "modified" in row
        assert "a\\|b &lt;script&gt;\\*x\\*\\_y\\_\\`z\\` next" in row
        assert "<script>" not in text
        assert "## Conflicts" in lines
        assert "- #1 (0x401000) overlaps #3 (0x401001)" in lines
        assert sum(1 for line in lines if "overlaps" in line) == 1  # unknown patches are ignored

    def test_markdown_empty(self):
        text = render_markdown([], title="T")
        assert text.splitlines() == ["# T", "", "0 patches, 0 enabled, 0 disabled, 0 bytes, 0 groups"]
        assert "|" not in text and "Conflicts" not in text

    def test_text(self):
        first, second, third = _ledger()
        text = render_text(
            [first, second, third],
            title="Ledger",
            unreadable={second.patch_id},
            conflicts=[(first, third)],
        )
        lines = text.splitlines()
        assert lines[:3] == ["Ledger", "======", "3 patches, 2 enabled, 1 disabled, 23 bytes, 1 group, 1 unreadable"]
        assert lines[4] == (
            "#1 enabled addr=0x401000 offset=0x400 size=2 original=[74 05] patched=[EB 05] "
            "group='crack' note='skip check'"
        )
        assert lines[5].startswith("#2 unreadable addr=- offset=0x1700 size=20 original=[?]")
        assert lines[-1] == "  #1 (0x401000) overlaps #3 (0x401001)"
        file_only = Patch(UNMAPPED, 0x10, b"", b"\x00")
        other = Patch(UNMAPPED, 0x10, b"", b"\x01")
        assert "(offset 0x10)" in render_text([file_only, other], title="x", conflicts=[(file_only, other)])

    def test_singular_summary(self):
        text = render_text([Patch(1, 1, b"\x00", b"\x01", group="g")], title="x")
        assert "1 patch, 1 enabled, 0 disabled, 1 bytes, 1 group" in text


class TestHostileText:
    """Imported notes and groups must not break or hide parts of the report."""

    @staticmethod
    def _hostile():
        return [
            Patch(0x10, 0x10, b"\x00", b"\x01", note="\x00hidden"),
            Patch(0x11, 0x10, b"\x00", b"\x02", group="\ud800"),  # overlaps the first by offset
            Patch(0x20, 0x20, b"\x00", b"\x03", note="g\x07h\x7fi\r\nj"),
            Patch(0x30, 0x30, b"\x00", b"\x04"),
        ]

    def _check(self, patches):
        conflicts = detect_conflicts(patches)
        assert conflicts
        markdown = render_markdown(patches, title="t", conflicts=conflicts)
        markdown.encode("utf-8")  # a lone surrogate would raise here
        assert "\x00" not in markdown
        assert not [char for char in markdown if ord(char) < 0x20 and char != "\n"]
        for number in range(1, 5):
            assert f"| {number} |" in markdown
        assert "## Conflicts" in markdown and "- #1 (0x10) overlaps #2 (0x11)" in markdown
        text = render_text(patches, title="t", conflicts=conflicts)
        text.encode("utf-8")
        assert "\x00" not in text and "Conflicts:" in text
        return markdown

    def test_control_characters_and_lone_surrogates(self):
        markdown = self._check(self._hostile())
        assert "|  hidden |" in markdown
        assert "| ? |" in markdown  # the lone surrogate group
        assert "g h i  j" in markdown

    def test_the_same_text_loaded_from_json(self):
        document = json.loads(patches_to_json(self._hostile()))
        assert document["patches"][0]["note"] == "\x00hidden"
        text = json.dumps(document)  # escapes NUL and the lone surrogate as \u0000 / \ud800
        assert "\\u0000" in text and "\\ud800" in text
        self._check(patches_from_json(text))

    def test_links_and_images_are_escaped(self):
        patch = Patch(0x10, 0x10, b"\x00", b"\x01", note="[a](b) ![c](d)", group="~x~")
        markdown = render_markdown([patch], title="t")
        assert "\\[a\\](b) \\!\\[c\\](d)" in markdown
        assert "[a](" not in markdown and "![c]" not in markdown and "[c](" not in markdown
        assert "\\~x\\~" in markdown


class TestConflictLimit:
    @staticmethod
    def _stacked(count):
        return [Patch(0x1000, 0x400, b"\x00", bytes([index % 256])) for index in range(count)]

    def test_markdown_lists_at_most_the_limit(self):
        patches = self._stacked(64)  # 2016 overlapping pairs
        conflicts = detect_conflicts(patches)
        assert len(conflicts) == 2016
        lines = render_markdown(patches, title="t", conflicts=conflicts).splitlines()
        rows = [line for line in lines if line.startswith("- #")]
        assert len(rows) == MAX_CONFLICT_LINES == 1000
        assert lines.count("- ... at least 2016 overlapping pairs; the first 1000 are listed") == 1
        assert rows[0] == "- #1 (0x1000) overlaps #2 (0x1000)"

    def test_text_lists_at_most_the_limit(self):
        patches = self._stacked(64)
        lines = render_text(patches, title="t", conflicts=detect_conflicts(patches)).splitlines()
        assert sum(1 for line in lines if " overlaps " in line) == MAX_CONFLICT_LINES
        assert lines[-1] == "  ... at least 2016 overlapping pairs; the first 1000 are listed"

    def test_a_capped_conflict_list_reports_at_least_its_length(self):
        """Show Ledger asks for MAX_CONFLICT_LINES + 1 pairs; the summary line must
        still give a count (as a lower bound), not just say that pairs are missing."""
        patches = self._stacked(64)
        capped = detect_conflicts(patches, limit=MAX_CONFLICT_LINES + 1)
        assert len(capped) == MAX_CONFLICT_LINES + 1
        expected = "... at least 1001 overlapping pairs; the first 1000 are listed"
        assert f"- {expected}" in render_markdown(patches, title="t", conflicts=capped).splitlines()
        assert render_text(patches, title="t", conflicts=capped).splitlines()[-1] == f"  {expected}"

    def test_exactly_the_limit_needs_no_summary_line(self):
        patches = self._stacked(64)
        conflicts = detect_conflicts(patches)[:MAX_CONFLICT_LINES]
        markdown = render_markdown(patches, title="t", conflicts=conflicts)
        assert "not listed" not in markdown
        assert "not listed" not in render_text(patches, title="t", conflicts=conflicts)


def test_reports_list_at_most_max_report_rows_patches():
    """A 200,000-patch ledger used to become a 200,000-row table (14 MiB of Markdown)
    that Show Ledger handed to the UI thread."""
    from patch_ledger.core import report

    count = report.MAX_REPORT_ROWS + 7
    patches = [Patch(0x400000 + 4 * n, 4 * n, b"\x00\x01", b"\x90\x90") for n in range(count)]
    conflicts = [(patches[0], patches[-1])]
    markdown = render_markdown(patches, title="t", conflicts=conflicts)
    text = render_text(patches, title="t", conflicts=conflicts)
    rows = [line for line in markdown.splitlines() if line.startswith("| ") and line[2].isdigit()]
    assert len(rows) == report.MAX_REPORT_ROWS
    assert sum(1 for line in text.splitlines() if line.startswith("#")) == report.MAX_REPORT_ROWS
    for rendered in (markdown, text):
        assert f"{count} patches" in rendered  # the summary still counts every patch
        assert "... 7 more patches not listed; export the ledger as JSON for the full list" in rendered
        assert f"#1 (0x400000) overlaps #{count}" in rendered
    one_more = patches[: report.MAX_REPORT_ROWS + 1]
    assert "... 1 more patch not listed" in render_text(one_more, title="t")
    exact = patches[: report.MAX_REPORT_ROWS]
    assert "not listed" not in render_markdown(exact, title="t") + render_text(exact, title="t")


class TestAddressLinks:
    def test_links_add_a_go_column_and_leave_the_rest_unchanged(self):
        first, second, third = _ledger()
        plain = render_markdown([first, second, third], title="t").splitlines()
        linked = render_markdown([first, second, third], title="t", links=True).splitlines()
        assert len(plain) == len(linked)
        assert LINK_PREFIX == "binaryninja://?expr="
        header = "| # | State | Address | File offset | Size | Original | Patched | Group | Note | Go |"
        assert header in linked and "|---:|---|---|---|---:|---|---|---|---|---|" in linked
        row = "| 1 | enabled | 0x401000 | 0x400 | 2 | `74 05` | `EB 05` | crack | skip check |"
        assert row in plain and f"{row} [0x401000](binaryninja://?expr=0x401000) |" in linked
        unmapped = next(line for line in linked if line.startswith("| 2 |"))
        assert unmapped.endswith("|  |  | - |")
        for before, after in zip(plain, linked):
            assert after.startswith(before[:-1]) or after == before

    def test_links_are_off_by_default_and_absent_from_text(self):
        patches = list(_ledger())
        assert "binaryninja://" not in render_markdown(patches, title="t")
        assert "binaryninja://" not in render_text(patches, title="t")
