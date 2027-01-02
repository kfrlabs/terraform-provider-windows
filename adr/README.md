# Architecture Decision Records

Accepted design decisions for terraform-provider-windows. New records go
here as `ADR-NNNN-short-title.md`, numbered sequentially.

Numbering note: ADR-0001 through ADR-0008 predate this repository and are
absent; the in-repo sequence starts at ADR-0009. References to ADR-0008 in
the former `.kdust/prompts/v2/` prompts (removed) and in ADR-0009 ("decoupled chain") are historical.

Index:

- [ADR-0009](ADR-0009-datasource-pipeline-support.md) — resource-vs-data-source naming and file conventions.
- [ADR-0010](ADR-0010-ssh-transport.md) — SSH transport (persistent PowerShell session, stdin secrets).
- [ADR-0011](ADR-0011-host-key-verification.md) — host key verification (fail-closed, known-hosts).
- [ADR-0012](ADR-0012-partial-failure-contract.md) — provider-wide partial-failure contract (persist partial state, taint by default).
- [ADR-0013](ADR-0013-winclient-shared-prelude.md) — shared winclient envelope prelude, generic error and input conventions (issue #348, batch 1: hostname pilot).
- [ADR-0014](ADR-0014-resource-identity-ephemeral-client-lifetime.md) — resource identity (pilot-only), ephemeral (rejected), SSH client lifetime (never closed) evaluation (issue #403).
- [ADR-0015](ADR-0015-active-directory-execution-model.md) — Active Directory execution model: one-shot PS 5.1, `active_directory` provider block (second-hop `-Server`/`-Credential`), shared error taxonomy (issue #531).
- [ADR-0016](ADR-0016-one-shot-delivery-retry.md) — sentinel-gated bounded retry for the one-shot transport: streaming EOF-sentinel latch, 15s post-writer delivery watchdog, max 5 attempts with full-jitter backoff under a non-execution precondition (issue #615, updates ADR-0010).
- [ADR-0017](ADR-0017-singleton-id-convention.md) — singleton resource identity: host MachineGuid preferred for future singletons; the fixed markers `"sshd"` / `"windows_update_settings"` grandfathered for backward compatibility (issue #766).
- [ADR-0018](ADR-0018-twin-attribute-naming.md) — twin attribute naming convention: for the same concept the resource name equals the data source name; pre-existing divergent pairs keep their primaries and gain Computed aliases under the twin's name until the next major version (issue #760).

These records live outside `docs/` on purpose: `docs/` is generated from
schemas + examples by `make docs` and guarded by the blocking drift gate,
so hand-maintained design docs do not belong there.
