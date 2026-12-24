# F03 — two blocks of the singleton in one config race: apply exits 1 (inconsistent result / registry key deleted)

## Context

Run `2612241039` (cycle 3), scenario `11-adversarial-concurrent-singleton-blocks`:
two `windows_update_settings` blocks (`.a` `au_options=2` +
conca URLs, `.b` `au_options=7` + concb URLs) in one config,
both with the fixed singleton ID mapping to the same two registry
keys. `terraform apply` exited 1:

```text
Error: Provider produced inconsistent result after apply
... windows_update_settings.a ... .au_options: was cty.NumberIntVal(2), but now cty.NumberIntVal(7)
... .wsus_server_url: was cty.StringVal("http://tfacc-...-conca.example:8530"), but now ...concb...
```

Emergency destroy then succeeded and the host returned to baseline.
Per the scenario contract, apply exit != 0 is a provider /
serialisation finding; a clean apply leaving a coherent winner on
the host and a loser diff (plan exit 2) is the expected pass shape
for this misuse.

## Reproduced (independent triage, attempt 1)

Minimal config (`work/acc/update_settings/2612241039/repro/F03/`,
logs in `logs/repro-F03/`), replayed on LAB 201 against 203 from a
clean baseline. Three attempts (attempt 3 followed an
incomplete-destroy state residue from attempt 2, noted below):

| Attempt | apply | host after apply | next plan | destroy |
| --- | --- | --- | --- | --- |
| 1 | exit 1 — `Error: Create windows_update_settings failed` … `Illegal operation attempted on a registry key that has been marked for deletion` (`current_value = UseWUServer`) | coherent `a` (2/conca) | exit 2 | exit 0 |
| 2 | exit 1 — `Provider produced inconsistent result after apply` (`.au_options`, `.wsus_server_url`, `.wsus_status_server_url` of `.a` now hold `.b` values) | coherent `b` (7/concb) | exit 2 | exit 1 — `Delete … failed` … `The specified registry key does not exist` |
| 3 | exit 1 — same inconsistent-result errors for `.a` | coherent `b` (7/concb) | exit 2 | exit 0 |

The host pair itself stayed coherent in these runs (last writer's
whole set), but the apply outcome — Terraform core aborting on an
inconsistent provider result, or the Set script dying on a deleted
registry key — is the failure. Baseline was restored and verified
afterwards (ROOT empty, `AUOptions=3`, `wuauserv` Stopped/Manual);
no leftovers on 203.

## Root cause

Two facts combine:

1. **No serialisation of SetConfig.** Terraform applies independent
   resource blocks concurrently. The winclient session pool allows
   up to `MaxSessions` (default 4, `internal/winclient/credentials.go`)
   concurrent PowerShell calls, so both blocks' Set scripts run
   interleaved on 203. The scenario designer assumed
   scripts were serialised on one shared session; that assumption
   no longer holds. No mutex guards `SetConfig`/`GetConfig` for this
   resource — and neither do the sibling singleton resources
   (`windows_timezone`, `windows_hostname`, `windows_ntp`,
   `windows_power_plan` have no mutex either; they document the
   singleton nature only).
2. **Create/Update return the trailing read-back, not the plan.**
   `SetConfig` runs writes plus the `Get-ItemProperty` read snippet
   in one script (`internal/winclient/update_settings.go`), and
   Create/Update build state from that read-back
   (`updateSettingsModelFromState(state, plan.Timeouts)`,
   `internal/provider/resource_windows_update_settings.go:688-695`
   and `:743-750`). If block B's writes land between block A's
   writes and A's read-back, A returns B's values for its
   non-computed attributes — exactly what Terraform's
   planned-vs-final check rejects. Worse, the interleaving also
   triggers F02's `New-Item -Force` key recreation mid-script:
   the other block's script deletes/recreates ROOT+AU while this
   one is writing, producing the "marked for deletion" /
   "key does not exist" errors above. (Fixing F02 removes that
   aggravator but not the read-back race.)

## What is inherent (not fixable by the provider)

Even perfectly serialised, two blocks of a singleton cannot both
converge: the host holds one value set (last writer wins), both
blocks share the fixed ID and read the same live state, so the
loser shows a perpetual diff on every plan. That part is expected
singleton misuse — users must declare at most one
`windows_update_settings` block per target host. Terraform's
framework offers no cross-instance uniqueness constraint to reject
the second block at plan time. The bug is that the misuse surfaces
as a Terraform-core abort / cryptic registry errors instead of a
clean apply with a coherent winner and a loser diff (or a clear
provider diagnostic).

## Expected outcome after the fix

1. **Serialise `SetConfig`** (winclient layer, around the whole
   write+read-back script so each block's read-back observes its
   own writes; Create, Update and Delete all funnel through
   `SetConfig`). Precedent in this repo: per-host `sync.Map` mutexes
   in `internal/winclient/dsc_resource.go` (`dscInvokeMutex`) and
   `iis_common.go` (`iisGlobalWriteMutex`). Serialising `GetConfig`
   with the same lock would also keep ROOT/AU snapshot pairs
   coherent against a concurrent Set; acceptable since reads are
   short. An in-process lock cannot stop a second Terraform
   process targeting the same host — see (2).
2. **Defence in depth (optional but recommended):** validate the
   read-back against the desired input in Create/Update (the
   `windows_timezone` pattern) and emit a clear provider diagnostic
   naming a concurrent writer, instead of letting Terraform core
   abort with "inconsistent result".
3. **Docs:** state in the schema description that at most one block
   may be declared per target host; duplicates race and the loser
   diffs perpetually.
4. This scenario after the fix: `apply` exit 0; host holds one
   coherent pair (either `2`/conca or `7`/concb, winner
   nondeterministic); next `plan -detailed-exitcode` exit 2 with
   the loser diffing; `destroy` exit 0, managed values absent.
   Pre-fix, `apply` exits 1 (inconsistent result, or registry key
   deleted/not-exist) in most runs — any of those shapes is the
   failure signal; do not rerun until a clean pass and call it fixed.

## Steps

Run on LAB 201 against LAB 203 with the run's provider binary
(`TF_CLI_CONFIG_FILE` → run `terraform.rc`),
`-var prefix=tfacc-<run_id>`.

1. Copy this folder to LAB 201 under the run's `LAB_DIR`
   (e.g. `regress-F03\`), init exit 0.
2. Ensure 203 baseline first (ROOT/AU present, ROOT empty,
   `AUOptions=3` only).
3. `terraform -chdir=<folder> apply -auto-approve -input=false -no-color`
   — expected exit 0 **after the fix** (exit 1 pre-fix). Probe 203:
   `AUOptions`/`WUServer` pair must be coherent (2+conca or
   7+concb, never mixed).
4. `terraform -chdir=<folder> plan -detailed-exitcode -input=false -no-color`
   — expected exit 2 (loser diffs against the winner's host values).
5. `terraform -chdir=<folder> destroy -auto-approve -input=false -no-color`
   — expected exit 0; probe 203: all managed values absent.
6. Cleanup on 203: rewrite `AUOptions=3` baseline (ROOT empty, AU
   only `AUOptions=3`). Delete the copied folder on 201. No state
   is versioned here.

## Attempt-2 update (triage of rerun attempt 1, 2026-12-24)

The serialisation fix is verified live by the literal twin scenario
11 (`apply` exit 0, coherent winner `a` = `au_options 2`/conca,
loser plan exit 2, destroy exit 0). This scenario's own rerun still
fails before reaching the host, but **not** with the F03 race: its
`var.prefix`-interpolated WSUS URLs are unknown to
`ValidateResourceConfig`, and `windowsUpdateSettingsConfigValidator`
falsely reports them as missing companions (new finding **F04**,
`test/acc/update_settings/regress-F04/`). Keep `main.tf` in its
variable form — do not work around F04 by switching to literals
(that shape is scenario 11, already passing). After the F04 fix
(skip unknown companions; error only on known-null), rerun this
scenario exactly as written above; expected outcome is unchanged.

## Notes

- No secrets: provider auth is the lab key-path block only; the
  WSUS URLs are unresolvable `*.example` markers — the provider
  never contacts them (registry-only CRUD).
- Severity: **medium** — only the unsupported duplicate-singleton
  config triggers it; supported single-block use is unaffected, no
  state corruption or data loss was observed on the host (winner
  pair coherent, destroy+baseline recovered), and emergency destroy
  succeeded in the cycle run. It is a provider bug rather than pure
  expected limitation because the symptom is a Terraform-core
  inconsistent-result abort (plus registry key-deleted errors from
  F02's recreate-under-write), both preventable by serialising
  `SetConfig`; the perpetual loser diff that remains after
  serialisation is the inherent, documented part.
