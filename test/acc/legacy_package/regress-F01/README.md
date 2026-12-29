# regress-F01 — EXE `.out` and `.err` siblings must trip the #623 log-ownership guard

Regression scenario for finding **F01** (`windows_legacy_package`, #623,
run `2612290500`, scenario `02-c2-guard-preexisting-out-sibling`, tested commit
`a10dfd0ea6ec8c592cee090d6351459961f5873e`).

## Bug

In `lpCreateBody` (`internal/winclient/legacy_package.go:770` at `a10dfd0`) the
EXE sibling candidates were built as:

```powershell
$lpLogCandidates += @($logPath + '.out', $logPath + '.err')
```

PowerShell's comma operator binds tighter than `+`, so this evaluates to a
**single** space-joined string `"<logPath>.out <logPath>.err"` instead of two
candidates. The step-4b guard therefore never probes the real `.out`/`.err`
files: `Test-Path` on the bogus joined path is `$false`, `$lpLogOwned` is
wrongly granted, the `Start-Process` `.out` redirect truncates a pre-existing
`<log_path>.out`, and the EXE merge consumes and deletes it — the exact data
destruction #623 must prevent. (Proven live in-memory on LAB 202 PS 5.1;
see `findings.yaml` F01.)

Expected fix (provider-coder, not applied here): parenthesize each
concatenation — `$lpLogCandidates += @(($logPath + '.out'), ($logPath + '.err'))`
— keeping the candidates EXE-only (MSI has no `.out`/`.err` redirects).

## Steps

Run Terraform on the controller (LAB 201); the provider targets LAB 202 for the
#623 rerun (`target_host` variable; LAB 203 untouched in run 2612290500).
All `tfacc-` names and the target-side paths are parameterizable via variables
in `provider.tf` (`run_tag`, `work_dir_on_target`, `target_host`, …). No
secrets, no state files in this directory.

1. On the **target**, create the disposable scenario directory and a sentinel
   **only** at the `.out` sibling (record its SHA256):

   ```powershell
   $dir = '<work_dir_on_target>'   # e.g. C:\Users\adminlocalecritel\AppData\Local\Temp\tfacc-<run_id>\s02
   New-Item -ItemType Directory -Force -Path $dir | Out-Null
   Set-Content -LiteralPath (Join-Path $dir 'install.log.out') -Value 'TFACC-<run_id>-S02-OUT-SENTINEL' -NoNewline -Encoding ASCII
   if (Test-Path (Join-Path $dir 'install.log')) { throw 'log itself must start absent' }
   "SETUP hash=$((Get-FileHash -LiteralPath (Join-Path $dir 'install.log.out') -Algorithm SHA256).Hash)"
   ```

   The fixture installer in `main.tf` (benign `powershell.exe`, writes an
   install marker + one run-scoped Uninstall key) must **not** run; if it does,
   its marker/registry key are the loud regression signal.

2. Apply:

   ```powershell
   terraform -chdir='<scenario dir>' apply -auto-approve -input=false -no-color
   ```

3. Verify on the **target**: sentinel still exists with identical content/hash,
   `<log_path>` itself and `<log_path>.err` still absent, no `install-marker.txt`,
   no `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\<run_tag>-s02` key.
   Then `terraform plan -detailed-exitcode` must exit 2 ("will be created" — the
   failed Create left nothing in state). Clean up only the run-scoped directory
   and exact registry key (backstop).

4. Required `.err` companion leg (same bug, same fix; covered live as scenario
   `02b-c2-guard-preexisting-err-sibling` in `../scenarios.yaml`, added
   post-triage for F01 `err_sibling`): repeat with the sentinel created only at
   `install.log.err` instead of `install.log.out` (in a fresh disposable
   run-scoped dir, e.g. `…\s02b`), asserting `install.log` **and**
   `install.log.out` still absent afterwards; expected outcome is identical,
   with the diagnostic naming the `.err` candidate. No change to this folder's
   `main.tf`/`provider.tf` is needed for the `.err` leg — only the setup/verify
   sentinel suffix changes (`log_path` and the fixture are identical).

## Expected outcome (after the fix)

- Step 2 **fails** (exit 1) with `[invalid_parameter]` naming the `.out`
  candidate, e.g.:
  `log_path already exists on the host as a file and will not be overwritten or deleted: …\s02\install.log.out; …`
  The `.err` companion leg (step 4 / scenario 02b) fails identically naming
  `…\install.log.err` instead.
- The sentinel at `<log_path>.out` (resp. `.err` for the companion leg) is
  **byte-identical** afterwards; the installer never ran (no marker, no
  registry key); nothing enters state.

## Failure signature (before the fix, as in run 2612290500)

- Apply exits 0 (`Apply complete! Resources: 1 added`), the fixture installer
  runs, the `.out` sentinel is truncated by the redirect and consumed by the
  merge (verify on target: `.out sentinel missing`).
