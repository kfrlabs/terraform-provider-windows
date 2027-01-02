# Terraform acceptance lab: LAB 201 → LAB 202 / LAB 203 (+ LAB-AD-01 / 204)

Shared reference for `/terraform/acc-resource`, `/fix-issue` and the `acc/*` subagents. Read this file before any action on the lab.

## Machines

| Role | Host | Details |
|---|---|---|
| Terraform controller | LAB 201 — `172.18.122.201` (`LAB-WINDOCKER-01`) | Terraform `C:\Ecritel\Tools\terraform\terraform.exe` (on the PATH). **No Go**: never compile on 201. |
| Managed target | LAB 203 — `172.18.122.203` (Windows Server 2025, PowerShell 5.1) | Reachable from 201 via SSH (port 22). Default target of every campaign. |
| Managed target (parallel) | LAB 202 — `172.18.122.202` (`LAB-WIN-01`, Windows Server 2025, PowerShell 5.1, `WORKGROUP`) | Reachable from 201 via SSH (port 22). Usable for acceptance **in parallel** with LAB 203. Single NIC, management only (`Ethernet 2`, `172.18.122.202/24`) — never a `net`/`dns` test target. See the LAB 202 section below. |
| Active Directory domain controller | LAB-AD-01 — `172.18.122.204` (`WIN-PNDCUTT3A5V.lab.priv`) | Windows Server 2025 Standard (build 26100, PowerShell 5.1). Sole DC for domain `LAB` / forest `lab.priv`. See the LAB-AD-01 section below. |

LAB 201 is exclusively the controller, LAB 203 exclusively the default managed target. Never swap the roles. LAB 202 is an additional managed target: a campaign may target it instead of — or, through the shared controller 201, in parallel with — 203, and the evidence then records `verified_on_202` rather than `verified_on_203`. LAB-AD-01 (204) is a managed target **only** for campaigns that explicitly target Active Directory; it never replaces 203 by default.

Access from OpenChamber (`adminlocalecritel` account, key auth already in place).
Mandatory hardened pattern (see Time guardrails) — `timeout` + liveness, never a bare `ssh`/`scp`:

```bash
timeout -s KILL 600 ssh -o BatchMode=yes -o ConnectTimeout=15 -o ServerAliveInterval=15 -o ServerAliveCountMax=3 adminlocalecritel@172.18.122.201 'powershell -NoProfile -Command "..."'
timeout -s KILL 600 ssh -o BatchMode=yes -o ConnectTimeout=15 -o ServerAliveInterval=15 -o ServerAliveCountMax=3 adminlocalecritel@172.18.122.202 'powershell -NoProfile -Command "..."'
timeout -s KILL 600 ssh -o BatchMode=yes -o ConnectTimeout=15 -o ServerAliveInterval=15 -o ServerAliveCountMax=3 adminlocalecritel@172.18.122.203 'powershell -NoProfile -Command "..."'
timeout -s KILL 600 ssh -o BatchMode=yes -o ConnectTimeout=15 -o ServerAliveInterval=15 -o ServerAliveCountMax=3 adminlocalecritel@172.18.122.204 'powershell -NoProfile -Command "..."'
```

On 204 both `administrator` (see below) and `adminlocalecritel` accept the same key auth from OpenChamber.

Never ask for a password or private key in chat, never disable host key verification.

## LAB-AD-01 (`172.18.122.204`) — Active Directory

Verified live from OpenChamber on 2026-12-25 (SSH as `lab\administrator`, then as `lab\adminlocalecritel`). No password is recorded here or anywhere in the repository.

**Identity and AD roles**

- Hostname `WIN-PNDCUTT3A5V` (not yet renamed to LAB-AD-01), FQDN `WIN-PNDCUTT3A5V.lab.priv`.
- Domain `LAB` (NetBIOS), DNS root and forest `lab.priv`, distinguished name `DC=lab,DC=priv`, site `Default-First-Site-Name`, domain mode `Windows2025Domain`. Single-domain, single-forest lab.
- This single host holds every role (`nltest /dsgetdc:LAB` flags: PDC GC DS LDAP KDC TIMESERV DNS): PDCEmulator, RIDMaster and InfrastructureMaster all point to itself. There is **no second DC** — treat the host as fragile and irreplaceable for the lab domain.
- Services `NTDS`, `DNS`, `KDC`, `Netlogon` are Running/Automatic.

**Network**

- Single IPv4 interface `Ethernet 2`: `172.18.122.204/24`; DNS client server is `127.0.0.1` (itself). Like 203's management address, `172.18.122.204` must never be targeted by `dns_client`/`net_ip_address`/`net_route` scenarios.
- Listening (verified): 22 (SSH), 88 (Kerberos), 135 (RPC), 389 (LDAP), 445 (SMB), 636 (LDAPS), 3268 (GC), 3389 (RDP), 5985 (WinRM/HTTP). 5986 is closed.

**SSH (enabled 2026-12-25)**

- `OpenSSH.Server~~~~0.0.1.0` capability is Installed, service `sshd` is Running/Automatic, inbound TCP/22 is allowed (rules `sshd` and `OpenSSH-Server-In-TCP`). It was enabled via WinRM (5985) as `lab\administrator`: the capability was already present, the service was started and the firewall rule created.
- `C:\ProgramData\ssh\administrators_authorized_keys` is a copy of LAB 203's file: 9 unique public keys (203 has 10 lines; the duplicated `fsallet@ecritel.net` line appears once), ACL restricted to `SYSTEM` and `BUILTIN\Administrators` (inheritance removed). `sshd_config` points `AuthorizedKeysFile` at `__PROGRAMDATA__/ssh/administrators_authorized_keys` under the administrators match block.
- Verified from OpenChamber: `administrator@172.18.122.204` and `adminlocalecritel@172.18.122.204` both authenticate by key and run PowerShell 5.1 (`whoami` → `lab\administrator` / `lab\adminlocalecritel`).
- Verified from 201: TCP/22 reachable; `ssh.exe` with `C:\Users\adminlocalecritel\.ssh\id_lab203_rsa` as `adminlocalecritel` authenticated and executed `hostname` on 204, but the CLI session then hung on close (orphan `ssh.exe` on 201, reaped immediately — the known ghost pattern below). A full provider (Go SSH) campaign from 201 against 204 has **not** been exercised yet: confirm it in the preflight of the first AD-targeted campaign.

**Accounts**

- `administrator` — `LAB\administrator`, member of Domain Admins, Enterprise Admins, Schema Admins, Group Policy Creator Owners and `BUILTIN\Administrators`.
- `adminlocalecritel` — AD user `CN=adminlocalecritel,CN=Users,DC=lab,DC=priv`, member of `CN=Administrators,CN=Builtin,DC=lab,DC=priv`; hence the same `administrators_authorized_keys` file authorizes its SSH logons, with the same username and key path as the 201/203 campaigns.

**Provider block for AD-targeted scenarios (run on 201, targeting 204)**

Identical to the 203 block below except `host`; the public half of `id_lab203_rsa` is already in 204's `administrators_authorized_keys`:

```hcl
provider "windows" {
  host             = "172.18.122.204"
  port             = 22
  username         = "adminlocalecritel"
  private_key_path = "C:/Users/adminlocalecritel/.ssh/id_lab203_rsa"

  # AD second hop (ADR-0015, #531): pin the DC and supply a domain
  # service credential when the SSH target is a member server.
  # Targeting 204 directly, the SSH identity is already a domain
  # account, so the credential half is optional there.
  active_directory {
    server   = "172.18.122.204"
    username = "LAB\\svc-terraform"
    password = var.ad_password
  }
}
```

Verified 2026-12-26 (foundation #531): 204 has **no `pwsh.exe`** — the
`ActiveDirectory` module (1.0.1.0) is present in Windows PowerShell 5.1
only, which is why AD cmdlets run through the one-shot 5.1 transport
(ADR-0015). LAB 203 (`WIN-G6T8CUJDV62`) is **not** domain-joined
(`WORKGROUP`, `PartOfDomain=False`) but also has the 5.1
`ActiveDirectory` module 1.0.1.0, making it a usable second-hop test
host: SSH to 203 with a local key, then `-Server 172.18.122.204` plus a
domain `-Credential` reaches `lab.priv` without a join.

**AD-specific guardrails**

- Never stop or reconfigure `NTDS`, `DNS`, `KDC` or `Netlogon`; never demote, promote, rename the host, or touch forest/domain functional levels, schema, sites, or the `lab.priv` DNS zones.
- Every AD object created by a scenario (user, group, OU, computer, …) carries the `tfacc-<run_id>` prefix per the lab rules, and its creation/deletion is verified against AD itself (`Get-ADUser`/`Get-ADGroup`/…, not only Terraform state), with targeted cleanup afterwards.
- The `hostname` and `domain_membership` resources stay `risk: forbidden` on 204 too — no writes without explicit user authorization.
- If a campaign does not explicitly target AD, its target remains LAB 203.

## LAB 202 (`172.18.122.202`) — parallel managed target

- Hostname `LAB-WIN-01`, Windows Server 2025 (build 26100, PowerShell 5.1), `WORKGROUP` (not domain-joined). Managed target reached from the LAB 201 controller exactly like 203 (SSH port 22, `adminlocalecritel`, key `C:\Users\adminlocalecritel\.ssh\id_lab203_rsa` on 201; pin LAB 202's own host key, never relax verification).
- Repaired (disk space) and its OpenSSH reconfigured on 2026-12-28; verified usable for acceptance **in parallel with LAB 203** — notably the proof runs of the 615–639 batch. The versioned evidence (`test/acc/<r>/evidence-<issue>.yaml`) records those runs with `verified_on_202: true` / `verified_on_203: false`. Parallel campaigns share the controller 201, so each stays confined to its own run folders there — and no preflight/reaper may kill another session's processes (see Time guardrails).
- **Single NIC, management only** (`Ethernet 2`, `172.18.122.202/24`); there is no TEST interface. LAB 202 must therefore **never** be the target of `dns_client`, `net_ip_address` or `net_route` scenarios: reconfiguring that address would cut its only management path. This constraint is why the lab cannot prove the anti-lockout criterion of issue #616.
- Provider block: identical to the LAB 203 block below except `host = "172.18.122.202"`.

## Provider block for scenarios (run on 201, targeting 203)

```hcl
terraform {
  required_providers {
    windows = { source = "kfrlabs/windows" }
  }
}

provider "windows" {
  host             = "172.18.122.203"
  port             = 22
  username         = "adminlocalecritel"
  private_key_path = "C:/Users/adminlocalecritel/.ssh/id_lab203_rsa"
}
```

For LAB 202-targeted scenarios, use the same block with `host = "172.18.122.202"` (see the LAB 202 section above). For AD-targeted scenarios, use the 204 variant in the LAB-AD-01 section above.

Any secrets (test account passwords) go through `TF_VAR_*` in the PowerShell session environment, never in a `.tf` file, log, or `-var` argument.

## Provider build (local, Docker, cross-compilation)

Go is installed neither in OpenChamber nor on 201: compile in a `golang` container on the local Docker daemon. The bind mount paths are the **Docker host's** (`/home/kfr/docker/openchamber/workspaces/…`, seen as `/home/openchamber/workspaces/…` inside OpenChamber). The `/src` mount is the clone/worktree being built (adapt its host path per worktree); the Go caches are **shared across all clones/worktrees** and must never be recreated per clone:

```bash
docker run --rm --user "$(id -u):$(id -g)" \
  -v /home/kfr/docker/openchamber/workspaces/terraform-provider-windows:/src -w /src \
  -v /home/kfr/docker/openchamber/workspaces/.shared/gocache:/gocache \
  -v /home/kfr/docker/openchamber/workspaces/.shared/gomodcache:/gomodcache \
  -e GOOS=windows -e GOARCH=amd64 -e CGO_ENABLED=0 \
  -e GOCACHE=/gocache -e GOMODCACHE=/gomodcache \
  golang:1.26 go build -buildvcs=false -o /src/dist/acc/terraform-provider-windows.exe .
```

`--user "$(id -u):$(id -g)"` is **mandatory**: builds run as root have created root-owned files in the shared caches (and in `/src`) that the `openchamber` user cannot clean up afterwards.

Same image and mounts (without `GOOS`/`GOARCH`) for `go build ./...`, `go vet ./...`, `gofmt -l .`, and `go test -short ./...`. `dist/` is gitignored. The `.gocache/` and `.gomodcache/` entries in `.gitignore` are kept **only as a safety net** against accidental per-clone caches — no recipe may point `GOCACHE`/`GOMODCACHE` at a per-clone cache under `/src` anymore (per-clone caches once duplicated ~33.8 GB across clones).

> **Shared cache rules:** one shared cache for every clone/worktree (host: `/home/kfr/docker/openchamber/workspaces/.shared/{gocache,gomodcache}`). Never recreate a per-clone cache, and **never delete `workspaces/.shared`** during disk cleanups. Run `go clean -cache` / `go clean -modcache` against the shared cache only when necessary and during calm sessions (no other build running).

## Run layout

`<r>` = resource name without `windows_`; `<run_id>` = `date -u +%y%m%d%H%M`.

| Local (gitignored) `WORK_DIR=work/acc/<r>/<run_id>/` | LAB 201 `LAB_DIR=C:\lab\terraform-windows-test\acc\<r>\<run_id>\` |
|---|---|
| `scenarios.yaml`, `scenarios/<id>/*.tf` | `<id>\*.tf` + per-scenario isolated state |
| `run_report.yaml`, `findings.yaml`, `REPORT.md`, `logs/` | `bin\terraform-provider-windows.exe`, `terraform.rc`, `logs\` |

Upload: `scp -q -o BatchMode=yes <file> "adminlocalecritel@172.18.122.201:C:/lab/terraform-windows-test/acc/<r>/<run_id>/bin/"` (create folders first with `New-Item -ItemType Directory -Force`). `scp -r` for a scenario folder.

`LAB_DIR\terraform.rc`:

```hcl
provider_installation {
  dev_overrides {
    "kfrlabs/windows" = "C:/lab/terraform-windows-test/acc/<r>/<run_id>/bin"
  }
  direct {}
}
```

Each Terraform command runs this way, and the exit code is always captured:

```powershell
$env:TF_CLI_CONFIG_FILE = 'C:\lab\terraform-windows-test\acc\<r>\<run_id>\terraform.rc'
terraform -chdir='<LAB_DIR>\<id>' plan -input=false -no-color *> '<LAB_DIR>\logs\<id>-<n>-plan.log'; $LASTEXITCODE
```

Use `plan -detailed-exitcode` for idempotence (0 = no change, 2 = diff, 1 = error).

## Lab rules (non-negotiable)

- Never touch files at the root of `C:\lab\terraform-windows-test` (shared provider binary, `terraform.tfstate`, `terraform.tfvars`, existing `.tf`) or other campaigns' folders: everything stays under `acc\<r>\<run_id>\`.
- Every Windows object created carries the `tfacc-<run_id>` prefix (or `tfacc<run_id>` when `-` is not accepted in the name), for targeted, safe cleanup.
- Never target a MGMT interface (LAB 202's `172.18.122.202` — its **only** interface — LAB 203's `172.18.122.203`, or `172.18.122.204` on AD-targeted campaigns) with `dns_client`, `net_ip_address`, or `net_route`: `TEST` interface only, and on LAB 202 such scenarios are not run at all.
- No writes via `hostname`, `domain_membership`, `disk`, `partition`, or `volume` without explicit user authorization: these scenarios are documented `risk: forbidden` and never executed.
- Singletons (`timezone`, `ntp`, `power_plan`, `eventlog`, `firewall_profile`, …): always `restore_on_destroy = true` when the attribute exists, and verify the original state after destroy.
- No destructive modification of domain, firewall, network, routing, or critical services. On LAB-AD-01 (sole DC for `lab.priv`) this also covers AD DS, DNS zones and the FSMO roles — see the AD-specific guardrails above.
- 203's clock is offset by ~7 h (cosmetic, e.g. `install_date`). Non-TLS `http://` downloads fail from 203.
- Never declare a test passed without a live run; `terraform validate` alone proves nothing.

## Time guardrails (non-negotiable)

Known case (matrix 2612052105, `certificate` cycle 10): a finished remote script (`##DONE` received) but the `ssh` session never closed — a ghost child process on 201 keeping the pipe open, month-old orphaned `powershell.exe`, a campaign `ssh` surviving 3 days. No lab-bound command may wait forever.

- **Every `ssh`/`scp` to 201/202/203/204 goes through `timeout -s KILL`** (GNU coreutils, present in OpenChamber) with the liveness flags from the pattern above. Ceilings: probes and smoke ≤ 120 s; single command ≤ 600 s; whole scenario script ≤ 1800 s. A `timeout` kill = `infra_error` (not a provider bug), documented with the command and ceiling, then continue the run (retry ≤ 2 times identically, then escalate — never blind infinite retry).
- **Per-scenario deadline: 30 min** (see `acc/lab-runner`): on expiry, scenario marked `timeout`, destroy + cleanup still run, partial logs retrieved, next scenario.
- **Per-cycle deadline: 120 min** (see `acc/cycles-runner`): on expiry, cleanup, report, next cycle (or `blocked` stop if the lab is stuck, 2 stuck cycles in a row → end of campaign).
- **Preflight / reaper** (see `acc/lab-preflight`): LAB 201 is a **shared controller** — LAB 202 campaigns run in parallel with LAB 203 ones through it — so a preflight/reaper on 201 must **never kill processes belonging to another session**. Scope any reaping to the current run's own processes and run folders, and record what was reaped (`reaped`); processes with no owner in the current run are left alone and reported, not killed. (Historical note: under the former strictly-sequential lab, any `powershell.exe`/`terraform.exe` on 201 and any local `ssh` to 201/203/204 older than the current `RUN_ID` counted as stale by construction — 1800 s ceiling ⇒ a lab `ssh` older than 3600 s was necessarily a ghost. That blanket assumption is unsafe now that sessions share 201.)
- **Golden rule**: no shell to the lab without an explicit time bound, on the OpenChamber side (`timeout`) and on the remote side (non-interactive steps, `-input=false`, `TF_IN_AUTOMATION=1`, never wait on stdin).

## Versioned evidence (`/fix-issue`)

Campaign artifacts (`work/acc/<r>/<run_id>/`) are gitignored: a PR body is
the only trace they leave, and "lab-verified" in a commit message proves
nothing. For issue fixes, the proof is versioned instead:
`acc/evidence-verifier` writes `<WORK_DIR>/evidence.yaml`, and the
`/fix-issue` orchestrator copies it to
**`test/acc/<r>/evidence-<issue>.yaml`**, committed with the fix
(`test(acc): <r> evidence for #<issue>`). `<r>` is the resource suffix
without `windows_`, or `provider` for a shared transport/config fix. One
file per issue; a fix spanning several resources gets one file per
resource, each covering the criteria proven against that resource.

The evidence records the **tested code commit**; the commit that adds the
evidence file only adds YAML and is not itself lab-tested. Values come
from the run reports (`run_report.yaml`, preflight status), never from
memory or from claims in commit messages.

```yaml
issue: <n>
resource: windows_<r>
tier: <A|B|C>                  # /fix-issue risk tier of the fix
tested_commit: <full sha of the code the lab binary was built from>
branch: <fix branch>
run_id: <run_id>
lab:
  controller: LAB 201 (172.18.122.201)
  target: LAB 203 (172.18.122.203)   # or LAB 202 (172.18.122.202) / LAB-AD-01 (172.18.122.204)
  target_os: <e.g. Windows Server 2025, PowerShell 5.1>
  terraform_version: <x.y.z>
scenarios:                     # from run_report.yaml, verbatim ids/results
  - {id: <scenario id>, criterion: C1, status: <pass|fail|skipped>, verified_on_203: <bool>, verified_on_202: <bool>}
criteria:
  - id: C1
    text: <criterion as written in the issue>
    tier: <A|B|C>
    verdict: <proven_lab|proven_unit|proven_ci|not_proven|not_applicable>
    proof: <scenario id | test name + file | CI workflow run | what is missing>
closes_allowed: <bool>         # true only if no criterion is not_proven
leftovers: [<objects left on the target, normally []>]
```

Verdict rules are defined in `.opencode/agents/acc/evidence-verifier.md`:
tier A/B criteria are proven only by lab or CI artifacts asserting their
core; script substring pins and waived assertions prove nothing.
