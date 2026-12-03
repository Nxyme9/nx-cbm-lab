# I/O safety contract

This document describes the current I/O safety behavior of `cbm-aptool-linux`.
It is a contract for maintainers and tests; it does not claim protection beyond
what the code implements.

## Defaults

- **Scan / heatmap / doctor (default) / tui / cdb-capture / recon / trust** are
  read-only with respect to the target device/image. They must not open the
  target for writing.
- **Container writes** happen only with explicit opt-in flags (`--write-back` or
  `--output`). Without those flags, container mode performs no target write.
- **Doctor repair** requires `--repair-mbr --yes --backup <file>` and refuses to
  proceed without a verified backup.

## File/device open behavior

- `cbm_file_read` uses `fopen(path,"rb")` for regular files and
  `open(path,O_RDONLY)` + `pread` for block devices (`cbm_file.c`).
- `cbm_file_write` uses `fopen(path,"r+b")`/`w+b` for regular files and
  `open(path,O_WRONLY)` + paced `pwrite` for block devices (`cbm_file.c`).
- `usb_mass_open` opens `O_RDWR` (`usb_mass.c`) and is used by device-write
  validation paths; read-only scan paths use their own `O_RDONLY` probes.
- Doctor backup is created with `open(backup, O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW, 0600)`
  (`cbm_doctor.c`).

## Durability and verification

- Regular-file writes `fflush` + `fsync(fileno(fp))` and check `fclose`.
- Block-device writes `fsync(fd)` before close.
- Container mode verifies writes by reading back and comparing/decrypting as
  applicable (`cmd_container.c` reports "Write + read-back verify OK").
- Paced block writes use 40 MiB bursts with cooldown (`paced_write.c`).

## Symlinks / TOCTOU / special files

- Doctor backup refuses pre-existing paths via `O_EXCL|O_NOFOLLOW`.
- Most other paths use `open/fopen/stat` without uniform `O_NOFOLLOW` or
  `O_CLOEXEC`; this is a known hardening gap to test and improve carefully.
- Carve/report output paths should be validated as local output targets; callers
  must not treat them as device paths.

## Known gaps (tracked by spec #3 S10)

- Add/verify `O_CLOEXEC` on long-lived or sensitive fds where appropriate.
- Add explicit symlink/TOCTOU tests for carve/report/output paths.
- Add tests proving read-only default, fsync+read-back, and no accidental device
  open for write in read-only modes.
