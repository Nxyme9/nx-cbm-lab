# Contributing

## Ground rules

- No `git add .`/`-A`; stage specific files.
- No `--no-verify`, no `git stash`.
- Keep commits scoped and conventional.
- Do not commit secrets, vendor PE/DLL/firmware binaries, or device dumps.
- Do not claim gap closure without reproducible evidence.

## Development

```sh
make clean && make
make test
make ci
```

`make ci` must pass with `CBM_PE_PATH` unset, no device, and no network.

## Tests

- C test binaries follow the existing `Results: N passed, M failed` convention.
- Shell/kit suites may use their own summary line when documented (e.g.
  gap-closure kit).
- New CLI behavior should have a contract test.

## Safety

Device-write paths are opt-in. Do not add code that opens a target device for
write by default. Read-only scan/doctor/heatmap paths must stay read-only.
