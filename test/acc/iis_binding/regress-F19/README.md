# Regression F19 — require_sni=true with host_header omitted must fail at plan

## Context

Finding F19 (run `2611290531`, scenario `03-inputs-cert-matrix`,
step `step-invalid-sni-nohost`): `require_sni = true` on https with
`host_header` **omitted** passes the plan (`exit 0`, `2 to add`), while the
same config with an explicit `host_header = ""` is rejected with
`require_sni needs a host header`. The schema default for `host_header` is
`""`, so the omitted spelling is equivalent to empty — and the documented
contract (schema description: "Required when `require_sni` is true";
cycle-2 `20-negative-matrix` step3, designed as `exit 1`) requires rejection
in both spellings. Minimal reproduction in
`work/acc/iis_binding/2611290531/repro/F19`.

## Cause (no code changed here — pointer for `provider-coder`)

`iisBindingConfigValidator`
(`internal/provider/resource_windows_iis_binding.go`, lines ~408-414) returns
early when `hostHeader.IsNull()` — the Config value of an omitted
Optional+Computed+Default attribute at `ValidateConfig` time — so the SNI
rule never sees it. The explicit-empty spelling reaches the
`TrimSpace == ""` branch and errors. Containment, not a fix: the client-side
`ValidateIISBindingInput`
(`internal/winclient/iis_binding_types.go:488-495`) rejects the
normalized-empty host, so an apply would still fail closed — but the plan
promises `2 to add` and only the apply errors (plan/apply inconsistency).

Suggested fix: treat a null `host_header` as empty for the SNI rule (the
default is `""`) while keeping the unknown deferral — error when
`require_sni = true` and (`hostHeader.IsNull()` or (known and
`TrimSpace == ""`)), instead of returning early on null. Cover both the
omitted and the explicit-empty spellings in tests.

## Reproduction steps (LAB 201 -> LAB 203)

Terraform runs on 201 with `TF_CLI_CONFIG_FILE` pointing at the run's
`terraform.rc` (dev_override to the run's provider binary), per
`acc/lab-runner`. The prefix is configurable via
`-var site_prefix=...` (default `tfacc`). Port 18553 is dedicated to this
scenario (cycle 8 used 18501-18550). Plan-only: nothing is created on 203,
no destroy needed.

1. `terraform init -input=false -no-color` — expected: exit 0.
2. `terraform plan -input=false -no-color` — expected after fix: exit 1
   with `require_sni needs a host header`. Before fix: exit 0
   (`2 to add` — the bug).
3. Verify on 203: no `tfacc-regress-f19` site exists (nothing was created).

## Expected

- The omitted-`host_header` spelling is rejected at plan exactly like the
  explicit-empty spelling: no plan/apply inconsistency, no host contact.
