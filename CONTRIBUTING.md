# Contributing to siftsec

## Before you start

Read the engineering invariants in:

- [docs/architecture.md](docs/architecture.md) — components, data flow and the Rust/Python boundary
- [docs/threat-model.md](docs/threat-model.md) — hostile input, redaction and trust boundaries
- [docs/prioritization-rubric.md](docs/prioritization-rubric.md) — how P0–P4 is assigned

## Adding a detection rule in 5 steps

1. **Read the invariants above** before writing code.
2. **Keep rules pure:** rules in `siftsec/rules/` must not import cloud SDKs (`boto3`, `kubernetes`, `google-cloud-*`) or `subprocess`. Declare `required_attrs` so missing attributes emit `Status.ERROR` instead of false passes.
3. **Zero hardcoding:** put all thresholds, ports, extensions, and weights in `SiftsecConfig` (`siftsec/config.py`).
4. **Redact secrets at construction:** any matched credential or token must pass through `redact()` inside `BaseRule._build()`.
5. **Run the mandatory verification gate** before opening a PR:

```bash
uv sync --extra dev
uv run ruff check .
uv run ruff format --check siftsec tests
uv run mypy siftsec
uv run pytest
```

For the native extension and parity tests, build and install the wheel the same
way CI does:

```bash
uvx maturin build --release --strip --manifest-path rust/siftsec-core/Cargo.toml --out dist
uv pip install --force-reinstall dist/siftsec_core-*.whl
```

If you modified `rust/siftsec-core/`, also run:

```bash
cd rust/siftsec-core
cargo fmt --all -- --check
cargo test --release
cargo clippy --all-targets --all-features -- -D warnings
```

## Pull requests

- `main` is protected: PRs only, squash merge, linear history, required checks
  `quality-and-tests` and `rust-gate-aggregate`.
- Use a conventional commit/PR title (`feat:`, `fix:`, `docs:`, `chore:`, `ci:`).
- Sign off every commit (`git commit -s`); contributions are accepted under
  Apache-2.0 with the Developer Certificate of Origin (DCO).
- Add or update tests with behavior changes. Fixture provenance is documented in
  [tests/fixtures/ingest/README.md](tests/fixtures/ingest/README.md); redact
  local paths and secrets from new fixtures.
- Report vulnerabilities privately per [SECURITY.md](SECURITY.md), not in a
  public issue.
