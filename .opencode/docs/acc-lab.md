# Terraform acceptance lab: LAB 201 → LAB 203

Shared reference for `/terraform/acc-resource` and the `acc/*` subagents. Read this file before any action on the lab.

## Machines

| Role | Host | Details |
|---|---|---|
| Terraform controller | LAB 201 — `172.18.122.201` (`LAB-WINDOCKER-01`) | Terraform `C:\Ecritel\Tools\terraform\terraform.exe` (on the PATH). **No Go**: never compile on 201. |
| Managed target | LAB 203 — `172.18.122.203` (Windows Server 2025, PowerShell 5.1) | Reachable from 201 via SSH (port 22). |

LAB 201 is exclusively the controller, LAB 203 exclusively the target. Never swap the roles.

Access from OpenChamber (`adminlocalecritel` account, key auth already in place).
Mandatory hardened pattern (see Time guardrails) — `timeout` + liveness, never a bare `ssh`/`scp`:

```bash
timeout -s KILL 600 ssh -o BatchMode=yes -o ConnectTimeout=15 -o ServerAliveInterval=15 -o ServerAliveCountMax=3 adminlocalecritel@172.18.122.201 'powershell -NoProfile -Command "..."'
timeout -s KILL 600 ssh -o BatchMode=yes -o ConnectTimeout=15 -o ServerAliveInterval=15 -o ServerAliveCountMax=3 adminlocalecritel@172.18.122.203 'powershell -NoProfile -Command "..."'
```

Never ask for a password or private key in chat, never disable host key verification.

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

Any secrets (test account passwords) go through `TF_VAR_*` in the PowerShell session environment, never in a `.tf` file, log, or `-var` argument.

## Provider build (local, Docker, cross-compilation)

Go is installed neither in OpenChamber nor on 201: compile in a `golang` container on the local Docker daemon. The bind mount path is the **Docker host's**:

```bash
docker run --rm --user "$(id -u):$(id -g)" \
  -v /home/kfr/docker/openchamber/workspaces/terraform-provider-windows:/src -w /src \
  -e GOOS=windows -e GOARCH=amd64 -e CGO_ENABLED=0 \
  -e GOCACHE=/src/.gocache -e GOMODCACHE=/src/.gomodcache \
  golang:1.26 go build -buildvcs=false -o /src/dist/acc/terraform-provider-windows.exe .
```

Same image (without `GOOS`/`GOARCH`) for `go build ./...`, `go vet ./...`, `gofmt -l .`, and `go test -short ./...`. `dist/`, `.gocache/`, and `.gomodcache/` are gitignored.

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
- Never target the MGMT interface (`172.18.122.203`) with `dns_client`, `net_ip_address`, or `net_route`: `TEST` interface only.
- No writes via `hostname`, `domain_membership`, `disk`, `partition`, or `volume` without explicit user authorization: these scenarios are documented `risk: forbidden` and never executed.
- Singletons (`timezone`, `ntp`, `power_plan`, `eventlog`, `firewall_profile`, …): always `restore_on_destroy = true` when the attribute exists, and verify the original state after destroy.
- No destructive modification of domain, firewall, network, routing, or critical services.
- 203's clock is offset by ~7 h (cosmetic, e.g. `install_date`). Non-TLS `http://` downloads fail from 203.
- Never declare a test passed without a live run; `terraform validate` alone proves nothing.

## Time guardrails (non-negotiable)

Known case (matrix 2612052105, `certificate` cycle 10): a finished remote script (`##DONE` received) but the `ssh` session never closed — a ghost child process on 201 keeping the pipe open, month-old orphaned `powershell.exe`, a campaign `ssh` surviving 3 days. No lab-bound command may wait forever.

- **Every `ssh`/`scp` to 201/203 goes through `timeout -s KILL`** (GNU coreutils, present in OpenChamber) with the liveness flags from the pattern above. Ceilings: probes and smoke ≤ 120 s; single command ≤ 600 s; whole scenario script ≤ 1800 s. A `timeout` kill = `infra_error` (not a provider bug), documented with the command and ceiling, then continue the run (retry ≤ 2 times identically, then escalate — never blind infinite retry).
- **Per-scenario deadline: 30 min** (see `acc/lab-runner`): on expiry, scenario marked `timeout`, destroy + cleanup still run, partial logs retrieved, next scenario.
- **Per-cycle deadline: 120 min** (see `acc/cycles-runner`): on expiry, cleanup, report, next cycle (or `blocked` stop if the lab is stuck, 2 stuck cycles in a row → end of campaign).
- **Reaper in preflight** (see `acc/lab-preflight`): the lab is strictly sequential, so any `powershell.exe`/`terraform.exe` on 201 and any local `ssh` to 201/203 older than the current `RUN_ID` is stale by construction (1800 s ceiling ⇒ a lab `ssh` older than 3600 s is necessarily a ghost): kill and record them (`reaped`).
- **Golden rule**: no shell to the lab without an explicit time bound, on the OpenChamber side (`timeout`) and on the remote side (non-interactive steps, `-input=false`, `TF_IN_AUTOMATION=1`, never wait on stdin).
