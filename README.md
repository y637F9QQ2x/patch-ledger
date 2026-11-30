# Patch Ledger

Track, group, toggle and export byte patches in Binary Ninja.

Patch Ledger keeps a list of the byte patches made to a binary (the "ledger") in the
metadata of the analysis database. Every entry records the virtual address, the file
offset, the original bytes, the patched bytes, an optional group and note, and whether
the patch is currently applied.

## Features

**Recording patches**

- *Patch Bytes Here...* writes hex bytes at the selected address and records them.
  Accepted input: `90 90`, `EB05`, `0x90,0x90`, `\x90\x90`. A patch that crosses a
  segment boundary is stored as one entry per mapping.
- *Scan for Untracked Patches* compares the file data behind the view with the original
  file on disk (it asks for the file if it cannot be found) and records every
  difference that the ledger does not already explain. *Scan Against File...* compares
  with a file you choose. Scanning runs as a cancellable background task.

**Applying and undoing**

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

**Organising**

- Groups and notes per patch (*Set Group for Patch Here...*, *Set Note for Patch Here...*).
- *Show Ledger* opens a report with each patch's state, address, file offset, size,
  original and patched bytes, group and note. Patches whose bytes were changed after
  they were recorded are marked `modified`, and overlapping patches are listed as
  conflicts.

**Import and export**

| Format | Locations used | Notes |
|---|---|---|
| IPS | file offsets | `PATCH` ... `EOF`. Offsets up to `0xFFFFFF`, records split at `0xFFFF` bytes, runs of 16+ identical bytes written as RLE records (can be turned off). A record never starts at `0x454F46` (it would read as `EOF`). A 3-byte truncation value after `EOF` is accepted on import and ignored. |
| IPS32 | file offsets | `IPS32` ... `EEOF`, 4-byte offsets; same rules, avoiding offset `0x45454F46`. |
| IDA DIF | file offsets | Header line, blank line, file name, then one `OFFSET: OLD NEW` line per changed byte. |
| x64dbg 1337 | virtual addresses | `>module` lines followed by `RVA:OLD->NEW` per changed byte, RVAs relative to the image base. On import a file with one module is used as is; with several modules the one named like the open file is used, otherwise you are asked to choose. |
| JSON | both | Patch Ledger's own format; keeps disabled patches, groups, notes and ids. |

Imported patches get their missing location from the view's segments and their missing
original bytes from the view. Patches already in the ledger are skipped. DIF, x64dbg
and JSON patches carry original bytes; such a patch is skipped when the view holds
neither those original bytes nor the patched bytes (bytes covered by patches already
in the ledger are not compared). This check can be turned off. An import is one undo
step.

## Commands

All commands are registered under `Patch Ledger`:

- `Show Ledger`
- `Scan for Untracked Patches`, `Scan Against File...`
- `Patch Bytes Here...`, `Toggle Patch Here`, `Revert Patch Here`, `Forget Patch Here`,
  `Set Group for Patch Here...`, `Set Note for Patch Here...` (address commands)
- `Toggle Group...`, `Enable All Patches`, `Disable All Patches`, `Revert All Patches...`
- `Export\IPS...`, `Export\IPS32...`, `Export\IDA DIF...`, `Export\x64dbg 1337...`, `Export\JSON...`
- `Import\IPS...`, `Import\IPS32...`, `Import\IDA DIF...`, `Import\x64dbg 1337...`, `Import\JSON...`

When several patches cover the selected address you are asked which one to use.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `patch_ledger.exportEnabledOnly` | on | IPS, IPS32, DIF and x64dbg exports contain only enabled patches (JSON always contains everything). |
| `patch_ledger.ipsUseRle` | on | Use RLE records in IPS/IPS32 exports. |
| `patch_ledger.applyOnImport` | on | Write imported patches immediately; when off they are added disabled. |
| `patch_ledger.verifyOriginalOnImport` | on | Skip imported patches whose recorded original bytes do not match. |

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
- IPS cannot address offsets above 16 MiB (use IPS32). IPS, IPS32 and DIF exports
  skip patches without a file offset, x64dbg exports skip patches without a virtual
  address, and DIF/x64dbg exports skip patches without known original bytes; the
  number of skipped patches is reported.
- Changes in file size (inserted or removed bytes) are not handled.
- Imported files are limited to 64 MiB, 500,000 records, 200,000 separate patches and
  64 MiB of patched bytes.

## Development

The logic lives in `patch_ledger/core` (standard library only, no Binary Ninja
imports); `bn_adapter.py` and `plugin.py` connect it to Binary Ninja. The tests run
without Binary Ninja, using a stand-in for its API in `tests/fake_binaryninja`. When a
Binary Ninja installation is found (or `BN_API_PATH` points at its `python` directory),
`tests/test_api_parity.py` also checks the stand-in and the plugin's calls against the
real API's Python sources.

```
python -m pip install pytest
python -m pytest tests/ -v
```

Coverage of the core package (requires `coverage`):

```
python -m coverage run -m pytest tests/
python -m coverage report
```

## License

MIT, see [LICENSE](LICENSE).
