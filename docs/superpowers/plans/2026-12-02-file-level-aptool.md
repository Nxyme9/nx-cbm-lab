# True File-Level APTool on Block Devices

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make `cbm-tool <blockdev>` perform a real file-level CBM container roundtrip (read 85688 B, TEA-decrypt, inspect, re-encrypt, paced write-back, read-back verify) instead of only a 512-byte scratch smoke test, while keeping the read-only default and requiring an explicit opt-in for writes.

**Architecture:** Add a `--container` flag to device mode that switches from the 512-byte scratch roundtrip to the full 85688-byte CBM container path (reusing `container_mode` logic on the device target). Read-only by default; `--write-back` opts into paced write-back. FUSE write support is a separate, later plan (this plan covers the native binary path only).

**Tech Stack:** C (gcc -m32), cbm_container, cbm_file, paced_write, tea_crypto (native backend).

**Spec:** `Code/_bmad/stories/cbm-1-1-linux-native-aptool-read-write.md` (AC #2, #5) + story Dev Agent Record Todo 2.

## Global Constraints

- Default mode is read-only: no write unless `--write-back` or `--output` is given.
- Block-device writes use paced writes (40 MiB bursts / 45 s cooldown) via `cbm_file_write`.
- No vendor binary; native TEA backend only.
- Device writes require explicit opt-in; never write to a device without `--write-back`.
- Test on file fixtures (safe); device path is manual/opt-in.
- All commits use scoped paths.

## Review Focus

1. **Write safety** — `--write-back` on a block device must never run by default; the default path is strictly read + in-memory roundtrip.
2. **Offset correctness** — the container offset on a device must be validated (non-negative, within device capacity) before any read.
3. **Paced write completeness** — write-back must fsync and read-back verify (decrypt + compare) before reporting success.
4. **No device mutation in tests** — automated tests use only regular-file fixtures; device paths are never touched by the test suite.
5. **Backward compatibility** — existing `cbm-tool /dev/sdX` (device validation mode) behavior is unchanged when `--container` is absent.

---

### Task 1: Add `--container` flag to device mode

**Files:**
- Modify: `main.c` (device validation mode / selftest path)

**Interfaces:**
- Consumes: `container_mode()` (existing), `cbm_file_read/write` (existing).
- Produces: `--container` opt-in in device mode that delegates to `container_mode(path, --offset, ...)`.

- [ ] **Step 1: Write failing test** — add a test case to `test_cbm_file.c` (or a new `test_container_device.c`) that invokes `cbm-tool container <fixture> --offset 0` on a regular file and checks exit 0 + "crypto roundtrip OK".

Run: `make test_cbm 2>&1 | tail -3` (baseline; the new test binary is added in Task 3).
Expected: test file compiles and the new case fails until wired.

- [ ] **Step 2: Implement `--container` flag**

In device mode, when `--container` is passed, call `container_mode(argc, argv, NULL)` instead of the 512-byte scratch path. Preserve the existing device-validation (MBR/layout/controller) output first, then run the container roundtrip.

- [ ] **Step 3: Run test to verify pass**

Run: `make clean && make && ./cbm-tool container /tmp/opencode/container_fixture.bin`
Expected: exit 0, "crypto roundtrip OK".

- [ ] **Step 4: Commit**

```bash
git add main.c
git commit -m "feat(container): add --container flag to device mode for file-level roundtrip"
```

### Task 2: Offset validation and capacity check

**Files:**
- Modify: `main.c` (container_mode offset handling)

**Interfaces:**
- Consumes: `cbm_file_is_blockdev`, BLKGETSIZE64 capacity.
- Produces: `--offset` validated against device capacity before read.

- [ ] **Step 1: Write failing test** — container mode on a device-sized offset beyond capacity returns non-zero with an error message.

- [ ] **Step 2: Implement offset validation**

Before `cbm_file_read`, if target is a block device, check `offset + CBM_CONTAINER_SIZE <= capacity` (BLKGETSIZE64). Reject with a clear error otherwise.

- [ ] **Step 3: Run test to verify pass**

Run: `./cbm-tool container /dev/loop0 --offset 999999999999` (or fixture) → non-zero exit, error message.

- [ ] **Step 4: Commit**

```bash
git add main.c
git commit -m "feat(container): validate offset against device capacity"
```

### Task 3: Read-only default + write-back opt-in (already present; verify)

**Files:**
- Modify: none (verification only)

- [ ] **Step 1: Verify default is read-only**

Run: `./cbm-tool container <fixture>` (no --write-back/--output) → "No write performed (safe default)." and exit 0.

- [ ] **Step 2: Verify write-back path**

Run: `./cbm-tool container <fixture> --output /tmp/opencode/out.bin --inject <plain>` → write + read-back verify OK.

- [ ] **Step 3: Commit (if any doc changes)**

```bash
git add -A && git commit -m "docs(container): document read-only default and write-back opt-in"
```

### Task 4: Update device-validation docs

**Files:**
- Modify: `docs/device-validation.md`

- [ ] **Step 1: Add container-mode section**

Document `cbm-tool container <dev> --offset N [--write-back]` usage, read-only default, and the device-container roundtrip proof.

- [ ] **Step 2: Commit**

```bash
git add docs/device-validation.md
git commit -m "docs: document file-level container mode on block devices"
```

## Exit Criteria

- `cbm-tool <blockdev> --container` reads 85688 B, decrypts, inspects, re-encrypts, verifies roundtrip.
- Default (no --write-back) performs no device write.
- `--write-back` uses paced writes + fsync + read-back verify.
- Offset validated against capacity.
- Tests pass on file fixtures only (no device mutation in automated tests).
- Existing device-validation mode (512-byte scratch) unchanged without `--container`.