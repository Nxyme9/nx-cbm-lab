# Block-Device Support for Scan and Heatmap Modes

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make `cbm-tool scan` and `cbm-tool heatmap` accept block devices (currently they fail with "cannot determine image size"). Add BLKGETSIZE64 capacity detection for block-device targets, then validate both tools on a real formatted drive.

**Architecture:** In scan_mode and heatmap_mode, when the target is a block device (cbm_file_is_blockdev), use BLKGETSIZE64 for the image size instead of stat(). No other changes to the scan/heatmap logic.

**Tech Stack:** C (gcc -m32), cbm_file (is_blockdev), ioctl BLKGETSIZE64.

**Spec:** `Code/_bmad/stories/cbm-1-1-linux-native-aptool-read-write.md` + `docs/exfat-carving.md`.

## Global Constraints

- Read-only: no device writes.
- Block-device size via BLKGETSIZE64 (ioctl 0x80081272).
- Backward compatible: regular files still use stat().
- All commits use scoped paths.

## Review Focus

1. **Size correctness** — block device size must match BLKGETSIZE64, not stat (which returns 0 for block devices).
2. **Read-only** — scan/heatmap must not open the device O_RDWR.
3. **No regression** — regular file scan/heatmap unchanged.
4. **Bounded reads** — scan chunks must not read past device capacity.

---

### Task 1: Add block-device size detection to scan_mode

**Files:**
- Modify: `main.c` (scan_mode size determination)

- [ ] **Step 1: Find the size-determination code in scan_mode**

Run: `grep -n "cannot determine image size\|stat(\|st_size\|S_ISBLK" main.c`
Expected: identifies the location.

- [ ] **Step 2: Implement BLKGETSIZE64 fallback**

When `cbm_file_is_blockdev(path)`, open read-only, ioctl BLKGETSIZE64, use that as image size. Fall back to stat() for regular files.

- [ ] **Step 3: Build and test on a regular file (regression)**

Run: `make && ./cbm-tool scan /tmp/opencode/container.bin 2>&1 | tail -5`
Expected: scan completes (no "cannot determine image size").

- [ ] **Step 4: Test on block device**

Run: `./cbm-tool scan /dev/sde 2>&1 | tail -5`
Expected: scan completes (reads device capacity via BLKGETSIZE64).

- [ ] **Step 5: Commit**

```bash
git add main.c
git commit -m "feat(scan): support block devices via BLKGETSIZE64"
```

### Task 2: Add block-device size detection to heatmap_mode

**Files:**
- Modify: `main.c` (heatmap_mode size determination)

- [ ] **Step 1: Find size determination in heatmap_mode**

Run: `grep -n "cannot determine\|st_size\|stat(" main.c | grep -i heat`

- [ ] **Step 2: Implement BLKGETSIZE64 fallback (same pattern as Task 1)**

- [ ] **Step 3: Build and test on regular file + block device**

Run: `make && ./cbm-tool heatmap /tmp/opencode/container.bin --out /tmp/opencode/hm.png 2>&1 | tail -3 && ./cbm-tool heatmap /dev/sde --out /tmp/opencode/hm2.png 2>&1 | tail -3`
Expected: both succeed.

- [ ] **Step 4: Commit**

```bash
git add main.c
git commit -m "feat(heatmap): support block devices via BLKGETSIZE64"
```

### Task 3: Run on real device and document

**Files:**
- Scratch: `/tmp/opencode/djdata-validate/`

- [ ] **Step 1: Run scan on /dev/sde**

Run: `./cbm-tool scan /dev/sde --carve /tmp/opencode/djdata-validate/carve 2>&1 | tail -10`
Expected: scan completes, carve dir populated or empty.

- [ ] **Step 2: Run heatmap on /dev/sde**

Run: `./cbm-tool heatmap /dev/sde --out /tmp/opencode/djdata-validate/heatmap.png 2>&1 | tail -5`
Expected: heatmap.png generated.

- [ ] **Step 3: Verify PNG**

Run: `file /tmp/opencode/djdata-validate/heatmap.png`

- [ ] **Step 4: Write evidence file**

Create: `/home/nxyme/Code/.omo/evidence/2026-12-02-djdata-tools-real-device.md` with results.

- [ ] **Step 5: Commit evidence**

Run: `cd /home/nxyme/Code && git add .omo/evidence/2026-12-02-djdata-tools-real-device.md && git commit -m "docs(cbm): record DJ-data tools real-device validation"`.

## Exit Criteria

- scan and heatmap accept block devices.
- Both run successfully on /dev/sde (read-only).
- Heatmap PNG generated and valid.
- Evidence committed.