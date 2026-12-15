# regress-F05 — external regional_format drift must be detected and reconciled

## Context

`regional_format` is the only `Optional+Computed` setting on
`windows_language_pack`: refresh must follow the live `Get-Culture` value
and surface an out-of-band change as a plan diff that apply then
reconciles. Campaign `2612141521` proved it does neither (scenarios 34, 36,
39 — finding F05):

- Every provider PowerShell pipeline starts with `psEnvelopePrelude`
  (`internal/winclient/envelope_prelude.go:44-45`), which pins the thread
  culture to `InvariantCulture` so enum/error rendering stays English.
- `Get-LanguagePackLive` (`internal/winclient/language_pack.go:142`)
  reads the regional format via `Get-Culture`, which reports the **thread**
  culture — always `''` inside a provider session — instead of the user's
  configured locale.
- The `if st.RegionalFormat != ""` guards in
  `refreshLanguagePackComputed` and `languagePackModelFromState`
  (`internal/provider/resource_windows_language_pack_crud.go:131-136,179-181`)
  then keep the stale plan value forever: drift is invisible in plan, and
  because Terraform core sees no diff it never calls Update, so the
  reconcile apply is a silent no-op (`0 added 0 changed 0 destroyed`
  while the host stays drifted).
- `Get-WinSystemLocale` reads system configuration, not thread culture,
  which is why the twin drift path (`system_ui_language`, scenario 37)
  works — the bug is specific to the `Get-Culture` read.

## Steps

1. Copy `provider.tf` + `main.tf` to a fresh folder on 201 (e.g.
   `LAB_DIR\regress-F05\`); point `TF_CLI_CONFIG_FILE` at the campaign
   `terraform.rc` (dev_overrides to the fixed provider build).
2. `terraform init -input=false` → **expected exit 0**.
3. `terraform apply -auto-approve -input=false -no-color` → **expected
   exit 0** (`Creation complete [id=en-US]`; buggy behaviour identical
   here — the bug is in the read path, not the adopt).
4. Out-of-band on 203, in a **fresh** session (the provider's persistent
   session always reports the pinned culture):
   `Set-Culture -CultureInfo 'en-US'`; confirm with
   `(Get-Culture).Name` → `en-US` in another fresh session.
5. `terraform plan -detailed-exitcode -input=false -no-color` →
   **expected exit 2, diff contains `regional_format`**
   (buggy behaviour: exit 0 `No changes`).
6. `terraform apply -auto-approve -input=false -no-color` → **expected
   exit 0 with `1 changed`** (host back to `fr-FR`; buggy behaviour:
   `0 added 0 changed 0 destroyed`, host stays `en-US`).
7. `terraform plan -detailed-exitcode -input=false -no-color` →
   **expected exit 0** (`No changes`).
8. Verify on 203 (fresh session): `(Get-Culture).Name` → `fr-FR`;
   `Get-WindowsCapability -Online -Name
   'Language.Basic~~~en-US~0.0.1.0'` → `Installed`.
9. No destroy step: the provider refuses `en-US` removal by design
   (error-path, proven in scenario 38). Remove the state files and the
   201 folder instead; culture is already `fr-FR` (203 original).

## Expected

- Step 5: `detailed_exit 2` with a `regional_format` (`fr-FR` → `en-US`)
  diff — external drift is detected.
- Step 6: host reconciled to `fr-FR` (`1 changed`), not a silent no-op.
- Step 7: `No changes`.
- 203 ends as found: system locale `fr-FR`, culture `fr-FR`, `en-US`
  still `Installed`.

## Targeted fix

In `Get-LanguagePackLive` (`internal/winclient/language_pack.go`),
stop reading the regional format via thread-culture-dependent
`Get-Culture`. Read the configured user locale independently of the
pinned thread, e.g. `(Get-ItemProperty
'HKCU:\Control Panel\International' -Name LocaleName).LocaleName`
(the same store `Set-Culture` writes, so the read matches the write
path), keeping the try/catch empty-on-failure contract. Keep the
`!= ""` guards in `crud.go` — they are correct null-handling once the
live value is truthful. Adjacent exposure: `Read-OSInfo`
(`internal/winclient/os_info.go:70`) reads `(Get-Culture).Name` under
the same prelude; fix or document together.

## Note: scenario 39 null-config trap (F06, attempt 2)

Scenario `39-drift-import-then-external` imports `en-US` with a
language-only config (`regional_format` left null) and then expects
the same out-of-band `Set-Culture` drift to plan exit 2. That
expectation is wrong by Terraform core semantics, not provider
behaviour: `regional_format` is `Optional+Computed`, so with a null
config the refreshed live value is absorbed into the plan and no diff
appears — even with a truthful refresh (this regression proves the
refresh is truthful when the config pins the value). Do NOT "fix" this
by forcing a diff on an unconfigured `Optional+Computed` attribute;
that would be a perpetual-diff provider bug. The corrected variant of
39 is exactly this scenario: pin `regional_format = "fr-FR"` in the
config (as drift scenario 36 does), or keep the language-only config
and assert state-follows-live (expect plan exit 0 plus `show -json`
after apply/refresh). No separate `regress-F06` directory: this
directory already covers the drift-detection contract.
