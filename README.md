# Patch Ledger

Track, group, toggle and export byte patches in Binary Ninja.

Patch Ledger keeps a list of the byte patches made to a binary (the "ledger") in the
metadata of the analysis database. Every entry records the virtual address, the file
offset, the original bytes, the patched bytes, an optional group and note, and whether
the patch is currently applied.

## Installation

Install via the Extension Manager (Plugins > Manage Extensions), or clone this
repository into the Binary Ninja user plugins folder.

## Features

### Recording patches

- *Patch Bytes Here...* writes hex bytes at the selected address and records them.
  Accepted input: `90 90`, `EB05`, `0x90,0x90`, `\x90\x90`. A patch that crosses a
  segment boundary is stored as one entry per mapping.
- *Scan for Untracked Patches* compares the file data behind the view with the original
  file on disk (it asks for the file if it cannot be found, and in the UI asks before
  using the path stored in the database) and records every difference that the ledger
  does not already explain. *Scan Against File...* compares with a file you choose.

### Applying and undoing

- Toggle one patch, every patch of a group, or enable/disable all patches. A disabled
  patch shows its original bytes.
- *Revert* restores a patch's original bytes and removes it from the ledger;
  *Revert All Patches...* does this for every patch after a confirmation.
- *Forget* removes a patch from the ledger without changing any bytes.
- The writes of one command are grouped with `undoable_transaction`, so a command is
  undone in one step. If bytes are changed outside Patch Ledger (for example by Undo),
  the ledger updates its enabled flags from the actual bytes the next time one of its
  commands runs. If the view's segments change (for example after rebasing), patch
  addresses are re-derived from the recorded file offsets in the same way.

### Organising

- Groups and notes per patch (*Set Group for Patch Here...*, *Set Note for Patch Here...*).
- *Show Ledger* opens a report with each patch's state, address, file offset, size,
  original and patched bytes, group and note. Patches whose bytes were changed after
  they were recorded are marked `modified`, and overlapping patches are listed as
  conflicts. The last column links to each patch's address; click it to navigate there.

### Import and export

| Format | Locations used | Notes |
|---|---|---|
| IPS | file offsets | `PATCH` ... `EOF`. Offsets up to `0xFFFFFF`, records split at `0xFFFF` bytes, runs of 16+ identical bytes written as RLE records (turned off with `patch_ledger.ipsUseRle`). A record never starts at `0x454F46` (it would read as `EOF`). A 3-byte truncation value after `EOF` is accepted on import and ignored; the import message and the log say so. |
| IPS32 | file offsets | `IPS32` ... `EEOF`, 4-byte offsets; same rules, avoiding offset `0x45454F46`. |
| IDA DIF | file offsets | Header line, blank line, file name, then one `OFFSET: OLD NEW` line per changed byte. |
| x64dbg 1337 | virtual addresses | `>module` lines followed by `RVA:OLD->NEW` per changed byte, RVAs relative to the image base. On import a file with one module is used as is; with several modules the one named like the open file is used, otherwise you are asked to choose. |
| JSON | both | Patch Ledger's own format; keeps disabled patches, groups, notes and ids. |

Imported patches get their missing location from the view's segments and their missing
original bytes from the view. Patches already in the ledger are skipped. DIF, x64dbg
and JSON patches carry original bytes; such a patch is skipped when the view holds
neither those original bytes nor the patched bytes (bytes covered by patches already
in the ledger are not compared). The setting `patch_ledger.verifyOriginalOnImport`
turns this check off. An import is one undo step.

## Usage

Global commands:

- Plugins > Patch Ledger > Show Ledger
- Plugins > Patch Ledger > Scan for Untracked Patches
- Plugins > Patch Ledger > Scan Against File...
- Plugins > Patch Ledger > Toggle Group...
- Plugins > Patch Ledger > Enable All Patches
- Plugins > Patch Ledger > Disable All Patches
- Plugins > Patch Ledger > Revert All Patches...
- Plugins > Patch Ledger > Export > IPS...
- Plugins > Patch Ledger > Export > IPS32...
- Plugins > Patch Ledger > Export > IDA DIF...
- Plugins > Patch Ledger > Export > x64dbg 1337...
- Plugins > Patch Ledger > Export > JSON...
- Plugins > Patch Ledger > Import > IPS...
- Plugins > Patch Ledger > Import > IPS32...
- Plugins > Patch Ledger > Import > IDA DIF...
- Plugins > Patch Ledger > Import > x64dbg 1337...
- Plugins > Patch Ledger > Import > JSON...

Address commands (also in the right-click menu of an address):

- Plugins > Patch Ledger > Patch Bytes Here...
- Plugins > Patch Ledger > Toggle Patch Here
- Plugins > Patch Ledger > Revert Patch Here
- Plugins > Patch Ledger > Forget Patch Here
- Plugins > Patch Ledger > Set Group for Patch Here...
- Plugins > Patch Ledger > Set Note for Patch Here...

When several patches cover the selected address you are asked which one to use.
Show Ledger, the scans, the imports and exports, Toggle Group..., Enable All Patches,
Disable All Patches and Revert All Patches... run as cancellable background tasks; a
cancelled import changes nothing.

## Settings

| Setting | Title | Default | Meaning |
|---|---|---|---|
| `patch_ledger.exportEnabledOnly` | Export Only Enabled Patches | on | IPS, IPS32, DIF and x64dbg exports contain only enabled patches (JSON always contains everything). |
| `patch_ledger.ipsUseRle` | Use RLE Records in IPS Exports | on | Use RLE records in IPS/IPS32 exports. |
| `patch_ledger.applyOnImport` | Apply Imported Patches | on | Write imported patches immediately; when off they are added disabled. |
| `patch_ledger.verifyOriginalOnImport` | Verify Original Bytes on Import | on | Skip imported patches whose recorded original bytes do not match. |

## Overlapping patches

Patches are layered in the order they were added. A byte shows the patched value of
the most recent enabled patch that covers it; if no enabled patch covers it, it shows
the original byte recorded by the oldest patch that covers it. Toggling or reverting
one layer therefore leaves the other layers intact.

## Limitations

- There is no sidebar or table widget; the ledger is shown as a report.
- Patches made with Binary Ninja's own editing features are not recorded automatically.
  Run a scan to add them.
- Scanning needs the unmodified original file, of the same size, and a view whose data
  comes directly from that file (views extracted from containers are not supported).
- The ledger belongs to the view the commands are run on (for example the PE view, not
  the Raw view).
- IPS cannot address offsets above 16 MiB (use IPS32). An export skips the patches its
  format cannot hold: IPS, IPS32 and DIF need a file offset, x64dbg needs a virtual
  address, and DIF and x64dbg also need the original bytes. The number of skipped
  patches is reported.
- Changes in file size (inserted or removed bytes) are not handled.
- Imported files are limited to 64 MiB, 500,000 records, 200,000 separate patches and
  64 MiB of patched bytes.
- The ledger holds at most 200,000 patches and 64 MiB of patched bytes; commands that
  would exceed this are refused. Imports, scans and *Patch Bytes Here...* are also
  refused when they would leave more than 64 patches in one cluster of overlapping
  patches.
- Exports are not limited. When an export is larger than the import limits, the export
  message says "Patch Ledger cannot import this file back (it exceeds the import
  limits)."; the file itself is still valid for other tools.
- *Show Ledger* lists at most 5,000 patches; the rest are summarised in one line
  (export the ledger as JSON for the full list). It lists at most 1,000 overlapping
  pairs.
- A ledger saved by a newer Patch Ledger release is left untouched; commands report
  that the plugin needs an update.

## Prior art

Patch Ledger builds on the work of others. The file formats it reads and writes come
from the tools and communities below, and their authors worked out how to manage
patches in disassemblers and debuggers long before this helper existed. We are
sincerely grateful to them and to everyone who maintains these projects. Patch Ledger
is a modest, independent helper that covers only a small part of what they do; for
their full feature sets, the original tools remain the place to go.

- [IDA Pro](https://hex-rays.com/ida-pro) by Hex-Rays (proprietary) keeps a list of
  patched bytes and writes them as DIF files (File > Produce file > Create DIF file...).
  The DIF import and export here follow the layout of those files.
- [IDA Patcher](https://github.com/HexRabbit/ida-patcher) by HexRabbit (BSD-3-Clause)
  manages patches in IDA Pro with a patch list, a note per patch and patch export and
  import, and [Patching](https://github.com/gaasedelen/patching) by Markus Gaasedelen
  (MIT) provides an interactive patching workflow for IDA Pro. Both cover much of what
  Patch Ledger does, and a good deal more.
- [x64dbg](https://github.com/x64dbg/x64dbg) by the x64dbg contributors (GPL-3.0, with a
  clause for plugins) has a patch dialog that exports and imports the `.1337` patch
  files supported here.
- [Lunar IPS](https://fusoya.eludevisibility.org/lips/) by FuSoYa (freeware) and
  [Floating IPS](https://github.com/Alcaro/Flips) by Alcaro (GPL-3.0 or later) create
  and apply IPS patches.
- [Atmosphère](https://github.com/Atmosphere-NX/Atmosphere) by the Atmosphère-NX
  contributors (GPL-2.0) documents and applies IPS32, the IPS variant with 4-byte
  offsets.
- Binary Ninja by Vector 35 already lets you edit bytes and instructions and save the
  result, and [keypatch](https://github.com/lwerdna/keypatch_binja) by lwerdna
  (Unlicense) assembles patches inside Binary Ninja. Patch Ledger only keeps a list of
  the changes next to these features.

No code from these projects is used; this implementation follows the public
documentation and descriptions of the IPS, IPS32, IDA DIF and x64dbg `.1337` patch
formats. Patch Ledger is not affiliated with or endorsed by Hex-Rays, HexRabbit,
Markus Gaasedelen, the x64dbg project, FuSoYa, Alcaro, the Atmosphère-NX project or
lwerdna.

## Development

The logic lives in `patch_ledger/core` (standard library only, no Binary Ninja
imports); `bn_adapter.py` and `plugin.py` connect it to Binary Ninja. The tests run
without Binary Ninja, using a stand-in for its API in `tests/fake_binaryninja`. When a
Binary Ninja installation is found (or `BN_API_PATH` points at its `python` directory),
`tests/test_api_conformance.py` also checks the stand-in and the plugin's calls against
the real API's Python sources.

```
python -m pip install pytest
python -m pytest tests/ -v
```

Coverage of the core package (requires `coverage`):

```
python -m coverage run -m pytest tests/
python -m coverage report
```

Optional test switches:

| Variable | Effect |
|---|---|
| `BN_API_PATH=<dir>` | Directory containing Binary Ninja's `binaryninja` package, for `tests/test_api_conformance.py` (otherwise the usual install locations are tried). |
| `PATCH_LEDGER_PERF=1` | Runs the timing test that checks long RLE scans release the GIL regularly. |

## License

Patch Ledger contains no third-party code and bundles no third-party data; every test
input is written inline in the tests or generated by them.

MIT, see [LICENSE](LICENSE).
