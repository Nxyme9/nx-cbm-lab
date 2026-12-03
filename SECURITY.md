# Security Policy

## Supported versions

This project is a research/forensics tool. Security fixes are applied to the
current `main` branch.

## Reporting a vulnerability

Please do not open a public issue for a suspected security vulnerability.
Report it privately to the repository maintainers through GitHub Security
Advisories for this repository. Include:

- affected file/mode/command
- reproduction steps
- impact assessment
- whether a device, vendor artifact, or PE is required

## Scope notes

- Do not attach vendor PE/DLL/firmware binaries or device dumps to reports.
- Do not claim gap closure without reproducible evidence.
- Device-write paths are opt-in; reports involving accidental writes should
  include the exact command, flags, and target type.
