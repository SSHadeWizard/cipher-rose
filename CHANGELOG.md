# Source edition changelog

## 0.3.0 — 2026-12-04

- Inventory known public-key, post-quantum, hybrid, cipher and hash names against a dated v2 catalog. Preserve the original v1 file for reproducing its references.
- Identify selected algorithm calls in Python and JS/TS, literal algorithms/groups in prepared configuration, and a key-exchange group when the local HTTPS runtime actually exposes it. Presence in a manifest is not proof of use.
- Put five evidence counts and a migration review shortlist at the top of local reports. Keep existing report fields, anonymous input IDs by default, and completion markers. See [report fields and examples](docs/report-schema.md).
- Refresh the synthetic sample and cover the family boundaries, unknowns, and same-handshake behavior with offline tests. No change to Windows installer availability.
