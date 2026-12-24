# F02 — every apply silently deletes unmanaged values under the WindowsUpdate policy keys

## Context

Run `2612241039` (cycle 3), scenario `03-drift-gpo-noncanonical-extras`:
after a first apply, two unmanaged values were seeded on LAB 203 under
the policy keys (`tfacc-2612241039-gpoextra` under the ROOT key,
`TfaccExtraVal=99` under `AU`), then the unchanged config was
re-applied. The post-apply external assert failed:

```text
__ERR__:unmanaged ROOT extra altered by apply
__EXIT__:1
```

Managed values reconverged correctly; both unmanaged extras were
gone. The design contract (scenario 03 in `scenarios.yaml`) is that
the provider reads only its 48 managed names and its Set/Delete
scripts only write/remove those names, so unmanaged extras must
survive apply **and** destroy untouched.

## Reproduced (independent triage, attempt 1)

Three independent confirmations on LAB 203 (Windows Server 2025,
PowerShell 5.1.26100.33438), all logged under
`work/acc/update_settings/2612241039/logs/repro-F02/`:

1. **Temp-key mechanism probe** (`tempkey-probe.log`): on a scratch
   key `HKLM:\SOFTWARE\Tfacc2612241039Probe` with values and a
   `Child` subkey, a single `New-Item -Path <root> -Force` on the
   existing key wiped both root values **and deleted the Child
   subkey**; `New-Item -Path <child> -Force` wiped only the child's
   values. Windows PowerShell 5.1's registry provider deletes and
   recreates an existing key when `-Force` is given.
2. **Minimal Terraform repro** (`provider-repro.log`,
   `work/acc/update_settings/2612241039/repro/F02/`, single block
   `au_options = 2`): extras seeded (`AUOptions=3` baseline) →
   `apply` exit 0 → extras `<absent>`, `AUOptions=2` (managed
   reconverged). Extras re-seeded → `destroy` exit 0 → extras
   `<absent>` again. So **Create and Delete both wipe**; Update uses
   the same Set script (scenario 03 proved Update in the cycle run).
3. **Guarded-create fix pattern probe** (`guarded-fix-probe.log`):
   `if (-not (Test-Path -LiteralPath $p)) { New-Item -Path $p }`
   preserves values/subkey on an existing key and creates both keys
   when absent.

Baseline was restored and verified after every repro (ROOT empty,
`AU` = `AUOptions=3` only, `wuauserv` Stopped/Manual, scratch key
removed).

## Root cause

`internal/winclient/update_settings.go`, `buildUpdateSettingsSetScript`
(lines 355-361): every Set script — used by Create, Update **and**
Delete (Delete calls `SetConfig` with an all-null input,
`internal/provider/resource_windows_update_settings.go:771`) — starts
with:

```powershell
New-Item -Path $usRootPath -Force | Out-Null
New-Item -Path $usAuPath -Force | Out-Null
```

On existing keys this deletes/recreates ROOT (including its `AU`
subkey) and then AU, wiping every value the provider does not
rewrite — including unmanaged values and any other subkeys under
ROOT. Managed convergence still looks correct because the script
rewrites every managed value immediately after the wipe. This also
contradicts the Delete comment ("never deletes the parent policy
keys", `resource_windows_update_settings.go:753-756`).

Related but **by design** (not this bug): when `au_options` is null
the script removes `AUOptions`, so the fresh-host baseline value
`AUOptions=3` disappears on any apply/destroy with `au_options`
unset. That is the documented tri-state semantics (absent =
Not Configured); the bug is the deletion of values the provider
does not manage at all, plus subkeys.

## Expected outcome after the fix

1. `buildUpdateSettingsSetScript` creates the two keys only when
   absent, without `-Force` on existing keys (existence-guarded
   `New-Item`, pattern verified above). No other managed-name
   behaviour changes.
2. This scenario: extras seeded before `apply` are still present
   with their original values after `apply` (Create and Update) and
   after `destroy` (Delete); `AUOptions` reconverges to `2` after
   apply and is absent after destroy (with `au_options = 2` in
   config, destroy removes it as designed).
3. Scenario `03-drift-gpo-noncanonical-extras` and `04` (entire keys
   deleted externally — creation-when-absent path) both pass.

## Steps

Run on LAB 201 against LAB 203 with the run's provider binary
(`TF_CLI_CONFIG_FILE` → run `terraform.rc`), prefix
`tfacc-<run_id>` via `-var prefix=...` and the same prefix in the
seed/probe scripts below.

1. Copy this folder to LAB 201 under the run's `LAB_DIR`
   (e.g. `regress-F02\`).
2. Seed unmanaged extras on 203 (PowerShell):
   ```powershell
   $root = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'; $au = $root + '\AU'
   New-ItemProperty -Path $root -Name 'tfacc-<run_id>-reproextra' -Value 'unmanaged-survive' -PropertyType String -Force | Out-Null
   New-ItemProperty -Path $au -Name 'TfaccReproExtra' -Value 99 -PropertyType DWord -Force | Out-Null
   ```
3. `terraform -chdir=<folder> init -input=false -no-color` — exit 0.
4. `terraform -chdir=<folder> apply -auto-approve -input=false -no-color`
   — exit 0. Probe 203: both extras still present (`unmanaged-survive`,
   `99`) and `AUOptions=2`. **Pre-fix this probe shows both extras absent.**
5. Re-seed the two extras (step 2), then
   `terraform ... destroy -auto-approve` — exit 0. Probe 203: both
   extras still present; all managed values absent.
6. Cleanup on 203: remove exactly the two seeded names, remove all
   managed values, rewrite `AUOptions=3` (baseline: ROOT empty, AU
   only `AUOptions=3`, `wuauserv` Stopped/Manual). Delete the copied
   folder on 201. No state is versioned here.

## Notes

- No secrets: provider auth is the lab key-path block only; no
  sensitive attributes exist on this resource.
- The seeded names carry the `tfacc-<run_id>` prefix for targeted
  cleanup; the provider never creates them.
- Severity: **high** — silent deletion of values outside the
  provider's managed set on every Create/Update/Delete. Rated high
  rather than critical because the loss is confined to the two
  policy keys this singleton resource declares as its object and
  managed values are always rewritten correctly (no tfstate
  corruption for managed attributes); note the "out-of-scope
  destruction" argument for critical if reviewers consider
  unmanaged GPO values under these keys fully out of scope.
