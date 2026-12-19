# regress-F06 — apply of a catalog-absent name must fail as not_found, not download_failed

## Context

`Get-WindowsCapability -Online -Name <absent>` on Windows Server 2025
returns an empty-`Name` `NotPresent` object (not `$null`, no error), and
raw `Add-WindowsCapability -Online -Name <absent>` silently succeeds,
returning an object with `Name=$null`, `State=""`, `Online=true`
(verified live on LAB 203, run 2612182344). The apply script
(`Invoke-CapabilityApply` in `internal/winclient/capability.go`) only
emits `not_found` when the pre-check object is `$null`, so it proceeded
to `Add-WindowsCapability`; the post-check then saw `State=NotPresent`
with an empty `source` and mapped it to `download_failed` ("Windows
Update may be unreachable from the target host; a source can be supplied
via the source attribute", plus the Go-side "(DISM could not reach a
payload source…)" suffix). For a name that exists in no catalog that
diagnostic is wrong and sends the operator retrying downloads for a
capability that can never install. Apply still failed with no state
entry and no mutation — only the Kind/message (and the wasted Add call)
were wrong.

## Steps (expected-fail apply; installs nothing)

1. Copy `provider.tf` + `main.tf` to a fresh folder on 201 (e.g.
   `LAB_DIR\regress-F06\`); point `TF_CLI_CONFIG_FILE` at the campaign
   `terraform.rc` (dev_overrides to the fixed provider build).
2. `terraform init -input=false` → **expected exit 0**.
3. `terraform plan -detailed-exitcode -input=false -no-color` →
   **expected exit 2** (`will be created`; the exact-name regex accepts
   the name, catalog absence is only detectable on the host).
4. `terraform apply -auto-approve -input=false -no-color` →
   **expected exit 1**, diagnostic contains
   `was not found in the host capability catalog` and `Kind: not_found`.
   Buggy behaviour: `Kind: download_failed`, `phase = postcheck`,
   "Windows Update may be unreachable…".
5. `terraform show` → no `windows_capability.main` in state. No destroy
   step (nothing was created). Remove the folder on 201.

## Expected

- Step 4: exit 1, `Kind: not_found` (precheck; Add never attempted).
- No state entry, 203 untouched (verify e.g.
  `App.StepsRecorder~~~~0.0.1.0` still `Installed`, and the bogus name
  still catalog-absent).

## Targeted fix

In `Invoke-CapabilityApply` (`internal/winclient/capability.go`), treat
an empty host `Name` on the pre-check object as catalog-absent:
`Emit-Err 'not_found'` before any Add attempt (same treatment on the
post-check object as defense in depth). Keep the existing
`download_failed` mapping for catalog-known (non-empty `Name`)
capabilities whose post-check stays `NotPresent` with no source — that
case really is a payload/download failure. This pairs with regress-F05
(winclient Read empty-`Name` → not found) but is independently
observable in the apply Kind.
