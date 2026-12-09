# Architecture: meter event integrity

## Domain behavior

The registry records cumulative energy readings in watt-hours (Wh). Each meter
has its own sequence beginning at 1. Within one meter, timestamps and cumulative
energy may remain equal or increase, but may not move backwards. IDs must be
non-empty, trimmed, and free of control characters. A rejected append leaves
the registry unchanged.

## Integrity chain

Events share one global append order, even when they belong to different
meters. The first event uses an all-zero previous digest; each later event
references the digest immediately before it. The SHA-256 input is the
versioned `eco-energy-audit-registry:event:v1` domain separator, previous
digest, length-prefixed UTF-8 meter ID, per-meter sequence, Unix timestamp in
seconds, and cumulative Wh, with numeric fields encoded little-endian.

`verify_events` validates IDs, per-meter ordering, sequence continuity, previous
digest links, and event digests. `AuditRegistry::from_events` uses the same
verification before accepting a restored history. Digest bytes are exposed as
lowercase hexadecimal for display.

## Boundaries

SHA-256 detects accidental or partial changes when a trusted digest is retained;
it does not authenticate the writer or stop a privileged actor from replacing
the complete chain. This library does not parse timestamps, store events
durably, deduplicate upstream delivery, or communicate with meters. The caller
is responsible for reliable storage and independently retaining checkpoints.
