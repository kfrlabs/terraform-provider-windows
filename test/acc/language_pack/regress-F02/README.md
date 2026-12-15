# regress-F02 — capability_name must use the real 3-tilde FoD spelling

## Context

The provider synthesized FoD names as
`Language.Basic~~~~<tag>~0.0.1.0` (4 tildes) in
`languagePackCapabilityName` (`internal/winclient/language_pack.go`) and
in every PowerShell body/filter, while Windows uses 3 tildes
(`Language.Basic~~~de-DE~0.0.1.0`, verified live on 203). Consequences
found in campaign 2612141352:

- `Get-LanguagePackLive`'s `-like 'Language.*~~~~<tag>*'` filter matches
  0 real objects, so FoD-based `installed` detection never fires (the
  passing `en-US` import only worked through the DISM-package fallback).
- Tainted state recorded `capability_name =
  "Language.Basic~~~~de-DE~0.0.1.0"`, a name that exists nowhere.
- Once F01 is fixed, FoD `Create` would fail at `Add-WindowsCapability`
  (unknown name) and `Delete` of a real FoD pack would take the
  `not_installed` no-op path (orphaned capability); the prune filter for
  `remove_unused_languages` silently matches nothing.

## Steps (import-only, no payload, no destroy)

1. Copy `provider.tf` + `main.tf` to a fresh folder on 201 (e.g.
   `LAB_DIR\regress-F02\`); point `TF_CLI_CONFIG_FILE` at the campaign
   `terraform.rc` (dev_overrides to the fixed provider build).
2. `terraform init -input=false` → **expected exit 0**.
3. `terraform import -input=false -no-color
   windows_language_pack.regress en-US` → **expected exit 0**
   (`Import successful`; `en-US` is pre-installed on 203).
4. `terraform show -json` → `capability_name` is exactly
   `Language.Basic~~~en-US~0.0.1.0` (3 tildes; buggy behaviour: 4
   tildes), `installed` is `true`.
5. `terraform plan -detailed-exitcode -input=false -no-color` →
   **expected exit 0** (`No changes` against the language-only config).
6. No destroy step (provider refuses `en-US` removal by design). Remove
   the state files and the 201 folder instead.

## Expected

- Step 3: `Import successful`.
- Step 4: 3-tilde `capability_name`, `installed = true`.
- Step 5: `No changes`.
- 203 untouched (import is read-only; verify `en-US` still `Installed`).

## Targeted fix

Replace `~~~~` with `~~~` in `languagePackCapabilityName`, all
PowerShell bodies/filters, and schema descriptions (then `make docs`);
also fix the same 4-tilde spelling in campaign `scenarios.yaml`
`verify_ps`/`cleanup_ps` before the next cycle. Full FoD install/remove
coverage stays with campaign scenarios 01/06 once F01+F02 are fixed.
