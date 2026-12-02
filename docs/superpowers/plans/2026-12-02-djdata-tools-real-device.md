# Real-Device Validation of DJ-Data Tools

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Run the three read-only DJ-data tools (exFAT undelete carver, entropy heatmap, mesh scan) against the real DJ_DATA partition / device of a formatted drive and document the results. No device writes; all tools are read-only.

**Architecture:** The tools already exist and pass synthetic tests. This plan validates them on real hardware (a freshly formatted Chipsbank stick) and records evidence. Read-only throughout.

**Tech Stack:** cbm-tool (exfat carver via scan --carve, heatmap, mesh scan), exfat_carver, entropy_map, mesh_scan.

**Spec:** `Code/_bmad/stories/cbm-1-1-linux-native-aptool-read-write.md` + `docs/exfat-carving.md`, `docs/fuse-view.md`.

## Global Constraints

- Read-only: no device writes, no `--write-back`.
- Target device: `/dev/sde` (freshly formatted Chipsbank stick, DJ_DATA at partition 3, offset derived from MBR).
- All output goes to `/tmp/opencode/djdata-validate/` (scratch, not committed).
- Evidence recorded in `.omo/evidence/`.

## Review Focus

1. **Read-only proof** — confirm no write syscalls to the device (tools are documented read-only; verify via strace or code inspection).
2. **Carver honesty** — deleted entries reported as `lost` when metadata insufficient; no false recoveries on a fresh (empty) partition.
3. **Heatmap sanity** — entropy values in [0,1], region classification matches MBR layout.
4. **Mesh scan coverage** — scan completes without hang on a 500 GiB (claimed) device; uses bounded read ranges.

---

### Task 1: Run exFAT undelete carver on DJ_DATA

**Files:** (read-only, scratch output)

- [ ] **Step 1: Create output dir and run carver**

Run: `mkdir -p /tmp/opencode/djdata-validate/carve && /home/nxyme/Code-wt/cbm-aptool-linux/cbm-tool scan /dev/sde --carve /tmp/opencode/djdata-validate/carve 2>&1 | tail -20`
Expected: read-only scan completes; carve dir contains hit-*.cbm or is empty.

- [ ] **Step 2: Record result**

Note number of hits and whether any were carved. On a fresh partition, expect 0 hits.

### Task 2: Run entropy heatmap on the device

**Files:** (read-only, scratch output)

- [ ] **Step 1: Generate heatmap**

Run: `/home/nxyme/Code-wt/cbm-aptool-linux/cbm-tool heatmap /dev/sde --out /tmp/opencode/djdata-validate/heatmap.png 2>&1 | tail -10`
Expected: heatmap.png generated; JSON report printed.

- [ ] **Step 2: Verify PNG validity**

Run: `file /tmp/opencode/djdata-validate/heatmap.png && python3 -c "import struct; d=open('/tmp/opencode/djdata-validate/heatmap.png','rb').read(); print('PNG magic:', d[:8]==b'\\x89PNG\\r\\n\\x1a\\n')"`.
Expected: valid PNG.

### Task 3: Run mesh scan on the device

**Files:** (read-only)

- [ ] **Step 1: Run mesh scan**

Run: `/home/nxyme/Code-wt/cbm-aptool-linux/cbm-tool mesh-scan /dev/sde 2>&1 | tail -20` (or the appropriate subcommand).
Expected: scan completes without hang; report printed.

- [ ] **Step 2: Record result**

Note hit count and any errors.

### Task 4: Write evidence file

**Files:**
- Create: `/home/nxyme/Code/.omo/evidence/2026-12-02-djdata-tools-real-device.md`

- [ ] **Step 1: Write evidence with results from Tasks 1-3**

Include: device, tool, result, hit count, PNG validity, scan status.

- [ ] **Step 2: Commit evidence**

Run: `cd /home/nxyme/Code && git add .omo/evidence/2026-12-02-djdata-tools-real-device.md && git commit -m "docs(cbm): record DJ-data tools real-device validation"`.

## Exit Criteria

- All three tools run read-only on the real device without error.
- Results documented in evidence file.
- No device writes performed.