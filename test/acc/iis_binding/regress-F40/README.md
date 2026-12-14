# F40 — optional/computed transitions with repo-canonical `timeouts = {}`

## Context

Run `2612132025`, scenario `06-inputs-optional-transitions`: the scenario
used `timeouts {}` BLOCKS on the resource and the twin data source. The
provider schema defines `timeouts` as a `timeouts.Attributes` ARGUMENT
(`internal/provider/resource_windows_iis_binding.go:247-252`), so Terraform
rejects the config before any host write:

```text
Error: Unsupported block type
  on main.tf line 18, in resource "windows_iis_binding" "web":
  18:   timeouts {
Blocks of type "timeouts" are not expected here.
```

Scenario authoring error, not a provider bug. Every in-repo example
(`examples/resources/windows_iis_binding/resource.tf`,
`examples/resources/windows_service/resource.tf`, ...) uses the `=` form.

## Live proof the provider behaviour is good

A repo-canonical probe of the identical objects (site
`tfacc-2612132025-tprobe`, `=` syntax, `work/acc/iis_binding/2612132025/`
`runners/probe-06-main.tf`): init / apply / plan / destroy all exit 0
(`logs/06-inputs-optional-transitions/06-probe-*.log`). Uppercase `HTTPS`
canonicalised lower-case, lowercase `webhosting` accepted warning-only
without a certificate, omitted `require_sni` defaults `false`, filtered
datasource lookup agrees, 203 cleaned.

## Steps

1. `terraform init` (provider `kfrlabs/windows`, see `provider.tf`).
2. `terraform apply -auto-approve -input=false` — expected: exit 0,
   site + `https` binding created.
3. `terraform plan -detailed-exitcode -input=false` — expected: exit 0
   (empty plan; datasource lookup agrees with the resource).
4. `terraform destroy -auto-approve -input=false` — expected: exit 0,
   nothing left on 203
   (`Get-WebBinding -Name 'tfacc-<suffix>'` empty, site gone).

## Pass criteria

Steps 2–4 exit 0/0/0 with no orphan and no partial state.

## References

- Broken scenario: `work/acc/iis_binding/2612132025/scenarios/06-inputs-optional-transitions/main.tf:18`
  (block form) vs probe `work/acc/iis_binding/2612132025/runners/probe-06-main.tf`
  (argument form, green).
- Schema: `internal/provider/resource_windows_iis_binding.go:242-252`.
- No secrets, no state committed; names `tfacc-` prefixed
  (`site_suffix` variable, default `f40`; port 19062).
