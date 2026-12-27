# regress-F10 — over-long `title` must be rejected at plan time, not fail at apply with Kind=unknown

## Context

F10 (run `2612270041`, scenario `22-inputs-long-free-text-512-1024`):
the 512-char leg converged, but the update to 1024-char
`description`+`title` failed at apply with
`Kind: unknown` / "A value for the attribute was not in the
acceptable range of values" (`operation=update`), and AD kept the
512-char description. Isolating the leg live on LAB-AD-01 (204):

- `description`: 1024 chars stored verbatim, 1025 rejected (raw
  `Set-ADUser` and provider apply/empty-plan/destroy all pass at 1024).
- `title`: 128 chars stored verbatim, 129 rejected (raw `Set-ADUser`);
  256/512/1024/2048 all rejected with the same generic range message.
- The provider schema for `title`
  (`internal/provider/resource_windows_ad_user.go:555`) carries no
  length validator, and the shared AD classifier
  (`internal/winclient/active_directory.go:94`) has no pattern for
  "acceptable range", so the AD rejection surfaces as an untyped
  `Kind=unknown` naming neither the attribute nor the limit.

Pre-fix provider replay (`work/acc/ad_user/2612270041/repro/F10a/`,
title 1024 at create): plan passes, apply exits 1 with the same
`Kind=unknown` range error, no object persisted. Control
(`repro/F10b/`, description 1024 + short title): apply 0, empty plan,
destroy 0.

Fix direction (provider-coder): add a plan-time length validator for
`title` (`LengthAtMost(128)`); the same live-pinned class supports
`LengthAtMost(1024)` for `description` and `user_principal_name`.
Optionally also map "acceptable range" to `invalid_input` in
`psActiveDirectoryClassify` as defence in depth. Audit any other
plain-string attribute against its AD `rangeUpper` before adding a
validator — only title/description/UPN limits are pinned by F10.

## Steps

Negative leg (`main.tf`, title 1024 chars, parameterizable `prefix`
variable, no secret — `password_not_required`):

1. `terraform init -input=false -no-color`,
   `terraform plan -input=false -no-color` → **expected after the
   fix: exit 1** with a diagnostic on `title` stating the length
   limit (128). Before the fix this plan exits 0 and the apply fails
   with `Kind: unknown` instead — that is the bug.
2. Confirm on LAB-AD-01 that no user was created:
   `Get-ADUser -Identity '<prefix>r10'` → **expected: absent**.
   Do **not** run `terraform destroy` expecting exit 0 against this
   intentionally-invalid config: destroy re-validates the config and
   must exit 1 with the same title diagnostic (or simply skip the
   destroy step, since nothing was created).

Positive control leg (`step2/main.tf`, title exactly 128 chars,
description exactly 1024 chars):

1. Copy `provider.tf` next to `step2/main.tf` (or point `-chdir` at a
   merged folder), apply → **expected: exit 0**;
   `terraform plan -detailed-exitcode` → **expected: exit 0** (empty).
2. External check on LAB-AD-01:
   `Get-ADUser -Identity '<prefix>r10' -Properties Title,Description`
   → **expected: Title length 128 (all `y`), Description length 1024
   (all `x`)**, stored verbatim.
3. `terraform destroy -auto-approve -input=false -no-color` →
   **expected: exit 0**; verify absent in AD.

No state file is versioned.
