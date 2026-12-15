# regress-F04 — input_method invalid value must violate a real validator cap

## Context

Campaign `2612141455` scenario `13-inputs-input-method-combos` step4 asserted
that a 512-char `input_method` (`zh-CN-Pinyin-AAA...A`, 499-char trailing
segment) fails plan with exit 1. It does not: `languagePackInputRegex`
(`internal/provider/resource_windows_language_pack.go:81`)

```text
^([A-Za-z]{2,3})(-[A-Za-z0-9]{2,8})(-[A-Za-z0-9]+)*$
```

caps only the first two segments at 2-8 characters; trailing segments
(`(-[A-Za-z0-9]+)*`) are unbounded **by construction**, and no unit test pins
a length cap. The 512-char value matches, so plan exit 2
(`Plan: 1 to add, 0 to change, 0 to destroy`) is the correct provider
behaviour. Triage verdict: **scenario_error (F04)** — wrong expectation in
the scenario, no provider change (see `WORK_DIR/findings.yaml`, F04).

## Steps

1. Copy `provider.tf` + `main.tf` to a fresh folder on 201 (e.g.
   `LAB_DIR\regress-F04\`); point `TF_CLI_CONFIG_FILE` at the campaign
   `terraform.rc` (dev_overrides to the provider build under test).
2. `terraform init -input=false` → **expected exit 0**.
3. `terraform plan -input=false -no-color -detailed-exitcode` → **expected
   exit 1** with `input_method must be an input method tag` (the 2nd segment
   `TOOLONGSEGMENT`, 15 chars, violates the `{2,8}` cap). Buggy behaviour
   would be exit 2 (`Plan: 1 to add`).
4. Control (optional, plan-only, no apply — apply would append to the 203
   user language list): replace `input_method` with `de-DE-MS-IME` (keep
   `add_input_method = true`) → **expected detailed exit 2**
   (`Plan: 1 to add`). This proves the validator still accepts real tags.
5. No apply, no destroy, no state: everything is plan-only. Delete the 201
   folder afterwards.

## Expected

- Step 3: exit 1, `input_method must be an input method tag`.
- Step 4 (control): detailed exit 2, `Plan: 1 to add`, nothing applied.
- 203 untouched: system locale, culture and user language list unchanged
  (verify with `[string](Get-Culture).Name` and `Get-WinUserLanguageList`).

## Targeted fix

None in provider code — the fix is the scenario value itself (this
regression pins the corrected value). A future validator tightening (e.g. a
total-length cap on `input_method`) would be a deliberate spec change, not a
bug fix, and must not be smuggled in with this regression.
