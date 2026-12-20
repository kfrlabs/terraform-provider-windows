# regress-F01 — null Optional attributes must stay null in state

## Context

`languagePackModelFromState`
(`internal/provider/resource_windows_language_pack_crud.go`) echoed
resolved defaults (`type = "LanguagePack"`, `install_via_capability =
true`) into state even when the plan had null for both. Both attributes
are `Optional` without `Computed`, so Terraform core rejects the surplus
with:

```text
Error: Provider produced inconsistent result after apply
... .type: was null, but now cty.StringVal("LanguagePack").
... .install_via_capability: was null, but now cty.True.
```

Every create/adopt in campaign 2612141352 (scenarios 01-07, including the
no-op `en-US` adopt) failed this way and left a tainted state.

## Steps

1. Copy `provider.tf` + `main.tf` to a fresh folder on 201 (e.g.
   `LAB_DIR\regress-F01\`); point `TF_CLI_CONFIG_FILE` at the campaign
   `terraform.rc` (dev_overrides to the fixed provider build).
2. `terraform init -input=false` → **expected exit 0**.
3. `terraform apply -auto-approve -input=false -no-color` → **expected
   exit 0** (`Apply complete`; buggy behaviour: exit 1, `inconsistent
   result after apply`, tainted state).
4. `terraform show -json` → `type` and `install_via_capability` are
   `null`; `installed` is `true`, `id`/`language` are `en-US`.
5. `terraform plan -detailed-exitcode -input=false -no-color` →
   **expected exit 0** (`No changes`; no perpetual diff).
6. No destroy step: the provider refuses `en-US` removal by design
   (error-path, proven separately). Remove the state files and the 201
   folder instead.

## Expected

- Step 3: `Apply complete`, no `inconsistent result after apply`.
- Step 4: nulls preserved for unset Optionals; computed attributes filled.
- Step 5: `No changes`.
- 203 untouched: `en-US` still `Installed`, system locale and culture
  unchanged (verify with `Get-WindowsCapability -Online -Name
  'Language.Basic~~~en-US~0.0.1.0'`).

## Targeted fix

In `languagePackModelFromState`, stop writing `model.Type` /
`model.InstallViaCapability` when the plan is null/unknown (keep
`model := plan` as-is); input defaults stay in
`languagePackInputFromPlan`. Same function covers `Update`.
