# terraform-provider-windows

[![test](https://github.com/kfrlabs/terraform-provider-windows/actions/workflows/test.yml/badge.svg)](https://github.com/kfrlabs/terraform-provider-windows/actions/workflows/test.yml)
[![docs](https://github.com/kfrlabs/terraform-provider-windows/actions/workflows/docs.yml/badge.svg)](https://github.com/kfrlabs/terraform-provider-windows/actions/workflows/docs.yml)
[![release-check](https://github.com/kfrlabs/terraform-provider-windows/actions/workflows/release-check.yml/badge.svg)](https://github.com/kfrlabs/terraform-provider-windows/actions/workflows/release-check.yml)
[![Go](https://img.shields.io/github/go-mod/go-version/kfrlabs/terraform-provider-windows?style=flat-square)](https://go.dev/dl/)
[![Release](https://img.shields.io/github/v/release/kfrlabs/terraform-provider-windows?style=flat-square)](https://github.com/kfrlabs/terraform-provider-windows/releases)
[![License](https://img.shields.io/github/license/kfrlabs/terraform-provider-windows?style=flat-square)](LICENSE)

A Terraform provider to manage Windows resources over **SSH**: it connects to
the target host's OpenSSH Server and executes PowerShell there.

## Requirements

- [Terraform](https://www.terraform.io/downloads) >= 1.11 (WriteOnly attributes require Terraform 1.11+)
- [Go](https://go.dev/dl/) >= 1.26 (for building; tracks the `go` directive in `go.mod`)
- A Windows target running **OpenSSH Server**, reachable from the machine
  running Terraform, with PowerShell as the SSH login shell

Windows Server 2025 is the tested target (`windows-latest` CI plus a
`windows-2025` lab host); 2022 / 2019 / 2016 and client SKUs are
best-effort and untested. Operations run over a persistent PowerShell 7
(`pwsh.exe`) session with a one-shot `powershell.exe` fallback, except
`windows_dsc_resource` which requires Windows PowerShell 5.1. PowerShell must
run in `FullLanguage` mode: WDAC/AppLocker constrained language mode
(`ConstrainedLanguage`, `RestrictedLanguage`, `NoLanguage`) or a JEA
restricted endpoint is unsupported and fails closed (no fallback — the
one-shot transport requires `FullLanguage` too). Most resources
need an administrator connection. See the
[provider docs](https://registry.terraform.io/providers/kfrlabs/windows/latest/docs#compatibility-and-requirements)
for the full compatibility notes.

Enabling OpenSSH Server on the target (once, as an administrator):

```powershell
Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0'
Set-Service -Name sshd -StartupType Automatic
# The provider invokes PowerShell over the SSH session, so make it the default shell.
New-ItemProperty -Path 'HKLM:\SOFTWARE\OpenSSH' -Name DefaultShell `
  -Value 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' `
  -PropertyType String -Force
Start-Service sshd
```

## Building the provider

```bash
git clone https://github.com/kfrlabs/terraform-provider-windows.git
cd terraform-provider-windows
make build
```

The binary will be installed into `$GOPATH/bin/terraform-provider-windows`.

## Using the provider

```hcl
terraform {
  required_providers {
    windows = {
      source  = "kfrlabs/windows"
      version = "~> 0.8"
    }
  }
}

provider "windows" {
  host             = var.windows_host
  username         = var.windows_username
  private_key_path = "~/.ssh/id_ed25519"
}
```

### Authentication

Every credential you configure is offered to the server, in the conventional
OpenSSH order: explicit private key, then ssh-agent, then password. At least
one is required.

| Method | Attributes |
| --- | --- |
| Public key | `private_key` (PEM inline, sensitive), `private_key_path`, `private_key_passphrase` |
| ssh-agent | `use_agent` — used automatically when `SSH_AUTH_SOCK` is set |
| Password | `password` |

Prefer keys: a password is replayable by whoever observes it, and the target's
OpenSSH Server can be configured to refuse password authentication outright.

On Windows, ssh-agent is reached through a named pipe rather than a Unix
socket, which this provider does not currently dial — use `private_key_path`
when Terraform itself runs on Windows.

### Host key verification

The provider **verifies the server's host key by default**, and **fails closed**
if it cannot: with neither `host_key` nor a readable `known_hosts` file it
returns an error instead of connecting unverified. Pick one:

- `known_hosts_path` — an OpenSSH `known_hosts` file, defaulting to
  `~/.ssh/known_hosts`. Populate it with `ssh-keyscan <host> >> ~/.ssh/known_hosts`
  after verifying the fingerprint out of band.
- `host_key` — the expected public key inline, as printed by `ssh-keyscan`
  (`ssh-ed25519 AAAAC3Nz...`). Use this in CI and Terraform Cloud, where no
  `known_hosts` file exists.

`insecure_ignore_host_key = true` disables the check entirely. It emits a
warning on every plan and apply, and belongs only on disposable hosts on a
trusted network.

### Environment variables

Every connection attribute has an environment fallback, as do the
`active_directory` block attributes; `WINDOWS_REQUIRE_CHECKSUM` is a
`windows_legacy_package` validation toggle (last row below). Falling back to
the environment keeps secrets out of `.tf` files and out of Terraform state.
Precedence is explicit HCL > set environment variable > built-in default; a
set-but-malformed `WINDOWS_PORT`, `WINDOWS_TIMEOUT`, `WINDOWS_MAX_SESSIONS`,
`WINDOWS_USE_AGENT` or `WINDOWS_INSECURE_IGNORE_HOST_KEY` is an error rather
than a silent fallback:

| Variable | Purpose |
| --- | --- |
| `WINDOWS_HOST` | Target hostname / IP |
| `WINDOWS_PORT` | SSH port (default `22`) |
| `WINDOWS_TIMEOUT` | SSH connection establishment timeout as a Go duration (default `30s`) |
| `WINDOWS_USERNAME` | SSH username |
| `WINDOWS_PASSWORD` | SSH password (secret) |
| `WINDOWS_PRIVATE_KEY` | PEM-encoded private key (secret) |
| `WINDOWS_PRIVATE_KEY_PATH` | Path to a PEM-encoded private key |
| `WINDOWS_PRIVATE_KEY_PASSPHRASE` | Passphrase decrypting that key (secret) |
| `WINDOWS_USE_AGENT` | `true`/`false` to force ssh-agent on or off |
| `WINDOWS_KNOWN_HOSTS` | `known_hosts` file used to verify the host key |
| `WINDOWS_HOST_KEY` | Expected host public key, pinned inline |
| `WINDOWS_INSECURE_IGNORE_HOST_KEY` | `true` to disable host key verification (`false` explicitly keeps it on even when the variable is `true`) |
| `WINDOWS_MAX_SESSIONS` | Maximum concurrent sessions (default `4`, max `32`) |
| `WINDOWS_AD_SERVER` | Active Directory domain controller pinned with `-Server` on every AD cmdlet (`active_directory.server`); an explicit empty HCL value blocks the fallback |
| `WINDOWS_AD_USERNAME` | AD service-account user name for the `-Credential` second hop (`active_directory.username`); must be set together with `WINDOWS_AD_PASSWORD` |
| `WINDOWS_AD_PASSWORD` | AD service-account password (secret) for the `-Credential` second hop (`active_directory.password`); sent on stdin only, never in a script or state; must be set together with `WINDOWS_AD_USERNAME` |
| `WINDOWS_REQUIRE_CHECKSUM` | `1`/`true`/`yes` (case-insensitive) for `windows_legacy_package`: a missing `checksum` is an error even over HTTPS, and `md5`/`sha1` checksums are rejected |

Never commit credentials to source control. Use a secret manager (Azure Key
Vault, HashiCorp Vault, AWS SSM, CI/CD secret store).

## Verifying a release

Releases are cut only from commits on `main` that pass build, vet, unit
tests and golangci-lint. Besides the GPG-signed `SHA256SUMS` required by the
Terraform Registry, each release ships:

- an SPDX SBOM per archive (`<archive>.zip.sbom.json`);
- a GitHub build provenance attestation (Sigstore) for every file listed in
  `SHA256SUMS`, proving which commit and workflow produced it.

Verify a downloaded file with the [GitHub CLI](https://cli.github.com/):

```bash
gh attestation verify terraform-provider-windows_<version>_linux_amd64.zip \
  --repo kfrlabs/terraform-provider-windows
```

## Developing the provider

Common development tasks are exposed through the `GNUmakefile`:

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full contributor workflow.

| Target      | Purpose                                    |
| ----------- | ------------------------------------------ |
| `build`     | `go install` the provider                  |
| `test`      | Run short unit tests                       |
| `testacc`   | Run acceptance tests (requires `TF_ACC=1`) |
| `lint`      | Run `golangci-lint`                        |
| `fmt`       | Format Go and example Terraform files      |
| `docs`      | Regenerate provider docs via `tfplugindocs`|

`make test` needs no Windows host. It does exercise the SSH transport, against
an in-process server on loopback (`internal/winclient/transport_test.go`), so
authentication and host key verification are covered without a remote target.

## Documentation

Provider documentation is published on the [Terraform Registry](https://registry.terraform.io/providers/kfrlabs/windows/latest).

The source pages live in `docs/` and are generated via `tfplugindocs` — do not edit by hand (`make docs`).

Agent and contributor workflow context lives in `AGENTS.md`.

## License

MPL-2.0 — see `LICENSE`.
