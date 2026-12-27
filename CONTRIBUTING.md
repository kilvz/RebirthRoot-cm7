# Contributing

- Work in a branch and use pull requests with documented scope and relevant evidence.
- Keep source, native binary provenance, version metadata, and tagged releases consistent.
- Do not commit secrets, debug signing keys, unreviewed binaries, or device-specific personal data.
- Run the non-privileged tests with `python3 -m unittest discover -s tests -v`.
- The static audit does not run native payloads or validate hardware compatibility. No test should perform privileged operations on devices without consent and a recovery plan.
- Report security issues privately as described in [SECURITY.md](SECURITY.md).
