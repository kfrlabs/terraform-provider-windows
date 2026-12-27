# AGENTS.md

This file provides guidance to AI coding agents (OpenCode) when working with code in this repository.

A Terraform provider that manages Windows resources over SSH (the target host's OpenSSH Server) by executing PowerShell on the target host. Built on the **Terraform Plugin Framework** (TPF, `terraform-plugin-framework`) — not the legacy SDKv2.

## Commands

All common tasks go through the `GNUmakefile` (the single makefile; a legacy duplicate `Makefile` was removed in #179):

| Command | Purpose |
| --- | --- |
| `make build` | `go install ./...` |
| `make test` | Short unit tests: `go test -short ./... -timeout 120s`. CI (`test.yml`) runs the same suite with `-race`, which needs cgo and a C compiler locally |
| `make testacc` | Acceptance tests: `TF_ACC=1 go test -tags acceptance ./... -v -timeout 120m` |
| `make lint` | `golangci-lint run` |
| `make fmt` | `gofmt -s -w .` + `terraform fmt -recursive examples/` |
| `make docs` | Regenerate `docs/` via `tfplugindocs` (`go generate ./...`). Requires Terraform CLI 1.13.5 (CI pin) |

Run a single test:
```bash
go test ./internal/provider/ -run TestWindowsFeatureResource -v
go test ./internal/winclient/ -run TestFeatureClient -v
```

Acceptance tests require `TF_ACC=1` plus `WINDOWS_HOST`, `WINDOWS_USERNAME`, `WINDOWS_PASSWORD` and a reachable Windows target; without them they skip. They also live behind the `acceptance` build tag (`-tags acceptance`) and share `testAccProtoV6ProviderFactories` from `internal/provider/acc_test_helper.go`; the default `make test` build never compiles them. The `testacc-windows` workflow (`.github/workflows/testacc-windows.yml`) runs them on a GitHub-hosted `windows-latest` runner that targets its own local OpenSSH Server, across an `auth: [password, publickey]` matrix so both credential paths are exercised against a real sshd. It triggers on `workflow_dispatch` and on PRs touching `internal/winclient/**` or `internal/provider/**`.

### Local acceptance target: throwaway Windows container

CI runs the acceptance suite on a GitHub-hosted `windows-latest` runner, but
locally you need your own target. `test/windows-container/` builds a disposable
SSH-reachable Windows container for exactly that: everything the tests write
lands inside it and disappears with `docker rm -f`, so no shared host gets
polluted. It needs a Windows Server host (validated on **Server 2025**) running
Docker in process isolation, and the base image tag must match the host build
(`servercore:ltsc2025`) or process isolation refuses the kernel. OpenSSH
binaries are copied from the host's `C:\Windows\System32\OpenSSH` into the
image rather than downloaded, which sidesteps version drift entirely.

Point the suite at it with `WINDOWS_HOST`, `WINDOWS_PORT=2222`,
`WINDOWS_USERNAME=tfacc`, `WINDOWS_PASSWORD` and
`WINDOWS_INSECURE_IGNORE_HOST_KEY=true`. Build, run and teardown commands are
in `test/windows-container/README.md`.

That README also records four traps, each of which costs a build-and-debug
cycle and none of which fails with an obvious message: `net user` hangs on a
password of 15+ characters or one containing the account name; sshd must run as
`NT AUTHORITY\SYSTEM` or it kills every session with
`CreateProcessAsUserW failed error:1314`, and registering it as a service fails
differently (error 1067, no log at all); host keys have to be generated at
runtime as SYSTEM, since keys generated at build time keep a
`ContainerAdministrator` ACE that sshd rejects as "permissions are too open";
and `sshd_config` must be written from scratch, because the shipped default
ends with a `Match Group administrators` block that swallows any appended
global directive. Read it before modifying the image.

Unit tests never reach a **Windows** host, but they do speak SSH: `internal/winclient/transport_test.go` drives real handshakes against the in-process server in `sshtest_test.go` (x/crypto's server side, loopback, no build tag, milliseconds). That tier is what covers auth method selection, host key acceptance/rejection, the `-EncodedCommand` + UTF-16LE-on-stdin bootstrap, and (since #81) persistent-session reuse, concurrent-call serialisation and recovery from a dropped session — none of which fakes can prove. Keep it free of Docker, network and external images so it stays part of the default `make test`.

Enabled linters (`.golangci.yml`): `copyloopvar`, `durationcheck`, `errcheck`, `forcetypeassert`, `gofmt` (simplify), `gosec`, `govet`, `ineffassign`, `makezero`, `misspell`, `nilerr`, `predeclared`, `staticcheck`, `unconvert`, `unparam`, `unused`, `usetesting`. `_test.go` files are excluded from `errcheck`/`gosec`. Vulnerability scanning (`go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...`, version pinned like other CI tools) runs as a blocking `govulncheck` job in `test.yml`, plus a weekly schedule; it fails only on CVEs reachable from provider code (#205).

## Architecture

Three layers, top to bottom:

1. **`internal/provider/`** — TPF layer. Provider config + schemas, models, CRUD/ImportState handlers, diagnostics. No SSH or PowerShell here.
2. **`internal/winclient/`** — SSH/PowerShell layer. Builds and runs PowerShell, parses results, returns Go structs and structured errors.
3. **Remote Windows host** — reached via `golang.org/x/crypto/ssh`, against the host's OpenSSH Server with PowerShell as the invoked command.

### Provider wiring (`internal/provider/provider.go`)
`Configure` reads provider config, applies `WINDOWS_*` env fallbacks (`winclient.ResolveFromEnv`), builds one shared `*winclient.Client`, and hands it to every resource/data source via `resp.ResourceData` / `resp.DataSourceData`. Each resource/data source's `Configure` delegates to the shared `configuredClient` helper (`internal/provider/configure.go`), which returns nil for unset `ProviderData` (with no diagnostic) or appends the single canonical `Unexpected provider data type` diagnostic for a wrong-type value, then wraps the client in its specific client (e.g. `winclient.NewFeatureClient(c)`). New resources/data sources must be registered in the `Resources()` / `DataSources()` slices.

### winclient layer
`client.go` is the SSH wrapper. The key primitive is `RunPowerShell(ctx, script)`. Only a fixed bootstrap rides on the command line via `powershell.exe -EncodedCommand`; the real script (UTF-16LE base64) is streamed on **stdin** and decoded by the bootstrap, so the command line stays a constant size and never hits Windows' ~8191-char limit regardless of script size. `RunPowerShellWithInput` sends secrets alongside the script on stdin so plaintext never appears in the encoded command or SSH session logs — use it for passwords and other sensitive values; the script reads them via `[Console]::In.ReadLine()` / `ReadToEnd()`. Since #81, a `Client` keeps **one persistent PowerShell session** open (`session.go`) and reuses it across calls instead of dialing and starting a fresh `powershell.exe` every time; calls are serialised, and a dead session is transparently re-established. This means `exit` inside a script now kills that shared session rather than just ending the call — scripts must return a status the caller checks instead (see ADR-0010's 2026-08-28 amendment).

`auth.go` holds the two security-critical decisions, kept out of `client.go` deliberately: `buildAuthMethods` assembles the credentials to offer (explicit private key → ssh-agent → password, the conventional OpenSSH order), and `hostKeyCallback` builds the server identity check. Host key verification is **on by default** and fails closed: with neither `HostKey` (an inline pinned public key) nor a readable `known_hosts` file, `New` returns an error rather than connecting unverified. `InsecureIgnoreHostKey` is the explicit opt-out; it cannot be combined with the other two, and the provider layer raises a warning diagnostic whenever it is set. When touching this file, keep error messages free of key material and keep "host not known" distinguishable from "host key changed" — conflating them trains operators to ignore a real MITM signal.

Conventions every winclient resource follows:
- PowerShell scripts wrap output in a **JSON envelope** via `Emit-OK` / `Emit-Err` helpers, so stdout is machine-parseable regardless of Windows locale. Always set `$ErrorActionPreference='Stop'` and silence progress/warning streams. Parse that envelope through the shared `runEnvelope` helper (`internal/winclient/envelope.go`) instead of reimplementing the context/transport/JSON/`Emit-Err` pipeline: it returns a resource-neutral `*EnvelopeError` that the client maps to its typed error kind and message hints (migration tracked in #178).
- User-supplied values are interpolated **only** through `psQuote` (single-quoted PowerShell literal) to prevent `$var` / backtick / subexpression injection. Never string-concat raw input into a script.
- A per-resource `Classify-*` PowerShell function maps localized error substrings to a `<Resource>ErrorKind`. Each resource defines a structured `<Resource>Error` (Kind/Message/Context/Cause) implementing `Error`/`Unwrap`/`Is` (matches on `Kind`), so the provider layer branches with `errors.As` / `errors.Is`.

### Per-resource file layout
For a Terraform name `windows_<r>` with PascalCase `<R>`:

| Layer | File |
| --- | --- |
| TPF resource | `internal/provider/resource_windows_<r>.go` (`NewWindows<R>Resource`, `windows<R>Resource`) |
| TPF data source | `internal/provider/datasource_windows_<r>.go` (`NewWindows<R>DataSource`) |
| winclient impl | `internal/winclient/<r>.go` (concrete client + `var _ Interface = (*Impl)(nil)` assertion) |
| winclient types | `internal/winclient/<r>_types.go` (interface, info/result structs, error kinds) |
| Unit tests | `*_test.go` (provider: fakes injected into the client field; winclient: `<r>_client_impl_test.go`) |
| Acceptance tests | `*_acc_test.go` |
| Docs | `docs/resources/<r>.md`, `docs/data-sources/<r>.md` (no `windows_` prefix) |
| Examples | `examples/resources/windows_<r>/{resource.tf,import.sh}`, `examples/data-sources/windows_<r>/data-source.tf` |

The provider layer depends on a winclient **interface** (e.g. `WindowsFeatureClient`), not the concrete type, which is what lets unit tests inject a fake client and exercise CRUD without SSH. Name new client interfaces `<Resource>Client` without the `Windows` prefix (e.g. `CertificateClient`, `DNSClientClient`); the older `Windows*` names (e.g. `WindowsFeatureClient`) are grandfathered and must not be renamed in bulk.

### Data sources
A data source shares the **same** Terraform type name as its sibling resource (Terraform disambiguates by `resource` vs `data` block). Never suffix names with `_data`/`_info`. Data sources reuse the sibling resource's winclient `Read` — no new winclient file.

## Code generation context

This provider's resources follow a shared multi-agent generation workflow; most files carry a historical "Generated by KDust" header. Agent definitions live in `.opencode/agents/` and design decisions in `adr/` (notably **ADR-0009** for resource-vs-data-source naming/file conventions, **ADR-0010** for the SSH transport and **ADR-0011** for host key verification). When adding a resource by hand, mirror an existing one end-to-end (e.g. `feature`) so it stays consistent with what the workflow emits. `docs/` is generated from schemas + `examples/` + `templates/` — run `make docs` and commit the result. The `docs` workflow drift gate is **blocking** (#199): `go generate ./...` reproduces `docs/` byte-identically, so any drift fails CI. Never hand-edit `docs/`; when you change a schema description, an example or an import script, regenerate and commit.

### Generating a resource via `/windows-resource`
The generation workflow lives in `.opencode/` (see `.opencode/README.md`). The `/windows-resource` slash command (`.opencode/commands/windows-resource.md`) is a thin dispatcher: it validates arguments, creates an isolated worktree (`../<repo>-<r>[-ds]-<ts>`) with branch `feat/windows-<r>[-ds]-<ts>`, and delegates everything to one dedicated `windows-builder` subagent (`.opencode/agents/windows-builder.md`). The builder drives five subagents — `win-spec-analyst` → `schema-architect` → `provider-coder` → `test-engineer` → `quality-gate` (fix-loop capped at 3 attempts) — plus a `reviewer` pass, then a live acceptance campaign by applying `.opencode/commands/terraform/acc-cycles.md` on the same branch, and finally pushes the branch and opens a PR against `main` via the global `git-inspector`, `git-operator` and `pr-manager` agents. Invoke: `/windows-resource RESOURCE=windows_<name> DESCRIPTION="..." [KIND=resource|datasource] [ACC=true|false] [CYCLES=5]`. Run one session per resource to build several in parallel (one builder = one resource = one worktree). Subagents only write files and a status block; never let them touch git.

### Fixing an issue via `/fix-issue`
`/fix-issue ISSUE=<n> [ACC=auto|true|false] [PR=true|false]`
(`.opencode/commands/fix-issue.md`) is the bug-fix entry point: it reads the
issue's acceptance criteria, classifies the fix into risk tiers (A
lockout/destruction/exposure or security guard, B undocumented/variable
Windows behaviour, C deterministic provider-side), runs targeted acceptance
on the lab for tiers A/B, and lets `acc/evidence-verifier` map every
criterion to the proof present in the reports. **Rule: a fix touching
PowerShell, CIM, AD or a security guard closes its issue (`Closes #<n>`)
only with traced lab proof or a versioned regression scenario
(`test/acc/<r>/evidence-<n>.yaml`, `regress-*`); otherwise the PR uses
`Refs #<n>` and lists the unproven criteria.** "Lab-verified" in a commit
message is not proof. `/fix-issues ISSUES=<n,n,…>` (or `LABEL=`/`RANGE=`,
`.opencode/commands/fix-issues.md`) chains several issues strictly one by
one through `/fix-issue`, each PR carried through green required checks
and final review to a squash merge before the next issue branches from
the synced `main` (`MERGE=manual` pauses at the PR, `RESUME=<run>`
resumes the queue).

### Acceptance campaign via `/terraform/acc-resource`
`/terraform/acc-resource RESOURCE=windows_<name>` runs a real Terraform CLI campaign for one resource (and its twin data source) from LAB 201 against LAB 203, through the `acc/*` subagents (`lab-preflight`, `scenario-designer`, `lab-runner`, `bug-analyst`) plus `provider-coder` for fixes. Lab hosts, the Docker cross-compile recipe, the run layout and the lab safety rules live in `.opencode/docs/acc-lab.md`; regression scenarios are versioned under `test/acc/<r>/`. `/terraform/acc-cycles RESOURCE=windows_<name> [CYCLES=10]` chains several such campaigns on one branch with varied scenarios per cycle, one pushed commit per cycle and a single PR at the end.

## Notes

- Authentication supports public key (`private_key`, `private_key_path`, `private_key_passphrase`), ssh-agent (`use_agent`, auto-detected from `SSH_AUTH_SOCK`) and password. At least one is required; every configured method is offered to the server.
- Resources with slow operations set a generous default timeout and expose a `timeouts {}` block (`terraform-plugin-framework-timeouts`); e.g. `windows_feature` defaults to 30m because Server roles can take 10+ minutes.
