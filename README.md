# eco-energy-audit-registry

An append-only, tamper-evident registry for cumulative electricity meter readings.
It validates each meter's sequence, timestamp, and monotonic energy counter, then
links every event to the previous registry event with SHA-256.

## What it provides

- Independent, one-based sequence numbers for each meter.
- Monotonic timestamp and cumulative-Wh checks that reject malformed readings
  before they enter the registry.
- A registry-wide SHA-256 chain, a verifier for imported event histories, and a
  stable hexadecimal digest for audit reports.
- A small runnable example and focused tests for sequencing, tampering, and
  deterministic output.

This is an integrity primitive, not a meter-ingestion service or a signed
attestation system. Persist and back up the event list outside the process; a
hash chain alone cannot prevent an operator from rewriting the entire history.

## Run

```powershell
cargo run
```

The demo appends two readings and verifies the chain.

## Validate

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --all-targets
```

## Architecture

`MeterReading` is the input record. `AuditRegistry::append` validates the
per-meter state and creates an `AuditEvent` whose SHA-256 digest covers a
versioned domain separator, the previous event digest, and the reading fields
encoded in a fixed binary format. `verify_events` recomputes the chain and all
per-meter invariants; `from_events` only restores histories that pass that
verification. See [the architecture notes](docs/architecture.md) and
[project overview](docs/index.html).

## Pages

`.github/workflows/pages.yml` publishes `docs/` on pushes to `main` and on
manual dispatch. It does not configure or change repository Pages settings.
