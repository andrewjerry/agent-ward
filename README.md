# agent-ward

Ed25519-signed capability policy engine, monotonic overrides, and runaway-loop guard for autonomous AI agents.

**Target format:** TypeScript / npm package (`zod` sole runtime dependency)

## Planned Capabilities

- Declarative capability policy schema with fail-closed closed-world constraint validation
- Ed25519 signing and verification over canonical JSON with zero-downtime key rotation
- Monotonic override merging that rejects any capability expansion
- Per-line shell, filesystem, network, and GitHub constraint enforcement
- SHA-256 deduplicated loop guard with serializable state and circuit-breaking

## Status

Repository scaffolded. Code extraction, test suites, and initial `v0.1.0` release are in progress.

## License

Licensed under the [Apache License 2.0](LICENSE). Copyright 2026 Andrew Jerry.
