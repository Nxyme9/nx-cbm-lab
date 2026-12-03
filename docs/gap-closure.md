# Gap-closure kit (vendor-dependent gaps)

Status: **the procedure is implemented and verified; the vendor artifacts are
not.** This page documents the one command that turns the remaining gaps into
"supply one file and read the result". It does not claim any gap closed.

The gaps themselves, their dispositions and their exact gates are in
[GAPS.md](../GAPS.md); the capture format is in
[cdb-table.md](cdb-table.md); the recon method and its honest limits are in
[universal-re.md](universal-re.md).

## Why this exists

Three gaps need artifacts this repository cannot ship:

| Gap | Missing input | What the kit produces |
|---|---|---|
| 1 — vendor SCSI CDB set | the vendor PE (`ap.exe`) or a USB capture | control-code / CDB capture from the PE's imports |
| 2 — `CBMUsbDisk.dll` internals | a decrypted DLL image | ranked block-cipher candidates to review |
| 3 — BCH ECC / balanced erase | a firmware dump + datasheet | nothing; the kit records that this stays open |

Before this kit, closing Gap 1 or 2 on a machine that already had the artifact
meant reading three documents and hand-assembling two commands. Now it is one
command and one summary file.

## Prerequisites

- A legally obtained copy of the vendor PE on the machine. The kit never
  fetches, copies or commits it.
- A built tool: `make cbm-tool`. The kit builds it automatically when the
  Makefile is present and the tool is missing.
- No root, no device, no network.

## One command

```sh
CBM_PE_PATH=/path/to/ap.exe sh scripts/close-gaps.sh
```

Options:

| Option | Meaning |
|---|---|
| `--out DIR` | output directory (default: a fresh `mktemp -d` under `/tmp/opencode`) |
| `--top N` | how many candidates `recon.txt` prints (default 20) |
| `--export NAME` | call this PE export under the import shims; without it the PE is only loaded |
| `--help` | usage, exit 0 |

Exit codes: `0` all steps succeeded, `1` a step failed, `2` usage or input
error (missing `CBM_PE_PATH`, a directory, a device node, a bad option).

## Outputs

| File | Content |
|---|---|
| `cdb-capture.txt` | header line `cbm-cdb-capture/1`, then one record per event (exact format in `docs/cdb-table.md`) |
| `cdb-capture.log` | the capture run's own stdout and stderr |
| `recon.txt` | image base, sections, functions scanned, ranked candidates |
| `recon.json` | the same report as one compact `cbm/1` JSON document |
| `recon.err` | stderr from both recon runs |
| `summary.md` | date, host, tool, absolute PE path, size, SHA-256, exit codes, event and candidate counts, and the honest reading |

`summary.md` is the file to keep as evidence. It records the PE hash so the run
can be tied to an exact artifact without storing the artifact.

## How to read the result

- **Capture with events.** Each `event=` line is what this PE did under the
  shims. A CDB appears only for control codes `0x0004D004` and `0x0004D014`,
  and only when the buffer bounds check passes. This is evidence of what this
  PE issued, not proof of the device's full vendor command set.
- **Empty capture (header line only).** A valid published outcome: the
  frontend may delegate to the encrypted DLL. Gap 1 stays open for that PE.
  The summary says so in the same words.
- **Recon candidates.** Ranked leads for manual review. A high score is not a
  proven cipher; see `docs/universal-re.md` for the scoring table.
- **What never changes.** The run does not decrypt `CBMUsbDisk.dll`, does not
  dump firmware, does not open a device node and does not copy the PE.

## Safety properties (tested)

`test_gap_closure.sh` asserts all of these against the synthetic PE:

- missing `CBM_PE_PATH` exits 2 and names the variable;
- a directory and a character device are refused before any output exists;
- an unknown option exits 2; `--help` exits 0; a non-numeric `--top` exits 2;
- the happy path writes exactly the six documented outputs;
- the capture starts with `cbm-cdb-capture/1`;
- `recon.json` is one compact JSON line for the recon mode;
- `summary.md` carries the PE SHA-256, the event count and the honest limits;
- the PE's bytes and its directory are unchanged after the run;
- no file the size of the PE is copied into the output directory.

## Verification on this tree

```sh
make cbm-tool mk_synthetic_pe
./mk_synthetic_pe /tmp/opencode/synthetic.pe
CBM_PE_PATH=/tmp/opencode/synthetic.pe sh scripts/close-gaps.sh --out /tmp/opencode/gap-kit
sh ./test_gap_closure.sh
```

The synthetic PE has no export, so the capture is header-only: that exercises
the honest empty-result path. Capture with events is covered separately by
`test_cdb_shim`, which loads the same fixture in-process and calls its IAT
slot. Both suites pass with no vendor binary present.

CI runs the kit suite as its own step in the gcc job (`make gap-closure-test`),
and `make ci` runs it locally too, so a regression fails the pipeline instead
of sitting unnoticed.

## What would close each gap

- **Gap 1:** run the kit on the vendor PE and read `cdb-capture.txt`. Every
  vendor CDB found gets mapped to a Linux equivalent. If the capture is empty,
  the CDB set lives behind the DLL and Gap 1 needs a USB capture instead
  (hardware, separate approval).
- **Gap 2:** identify the DLL's key derivation, or unpack it by another means.
  `recon.txt` ranks candidate cipher functions as leads.
- **Gap 3:** a firmware dump plus a CBM2199E / CBM2199s / CBM3380 datasheet and
  ECC counters. The kit cannot produce this and says so.
