# F35 — datasource protocol-filter mismatch must report "not the requested"

## Context

Run `2612131912`, scenario `07-datasource-consistency`: with a `protocol`
filter set on `data.windows_iis_binding`, a filter that does not match the
observed binding fails with `does not exist on the target host` instead of
the intended `uses protocol "https", not the requested "http"` diagnostic
(`internal/provider/datasource_windows_iis_binding.go:232-238`, currently
unreachable dead code when a filter is set — see repro README). Safe failure
today (exit 1, no wrong data), but the message sends operators hunting for a
missing object instead of a wrong filter.

## Steps

1. `terraform init` (provider `kfrlabs/windows`, see `provider.tf`).
2. `terraform apply -target=windows_iis_site.host -target=windows_iis_binding.https -auto-approve`
   — expected: exit 0, 2 added (the mismatched `data.lookup` block is not
   read while targeted out).
3. `terraform plan -detailed-exitcode` — expected after fix: exit 1 with an
   error matching `not the requested` (and naming both protocols). Before
   the fix it exits 1 with `does not exist on the target host`.
4. Cleanup with a **targeted** destroy (plain `terraform destroy`
   cannot exit 0 by design: the mismatched `data.lookup` block refreshes
   on destroy and aborts it with the expected `not the requested` error):
   `terraform destroy -target=windows_iis_binding.https -target=windows_iis_site.host -auto-approve`
   — expected: exit 0, nothing left on 203
   (`Get-WebBinding -Name 'tfacc-<suffix>'` empty).

## Pass criteria

Step 3 fails with `not the requested` (never `does not exist`); targeted
cleanup exits 0 with no orphan and no partial state. A plain
`terraform destroy` with the mismatched data block still in config exits
1 with `not the requested` — expected Terraform behaviour (data source
refresh on destroy), not a provider bug.

## References

- Bug: `internal/provider/datasource_windows_iis_binding.go:179-182`
  (candidates narrowed to the filter) vs `:232-238` (unreachable mismatch
  branch); `Read` nil-on-absent at `internal/winclient/iis_binding.go:1231-1232`.
- Run evidence: `work/acc/iis_binding/2612131912/logs/07-datasource-consistency/04-plan-mismatch.log`.
- Minimal repro (replayed live, bug confirmed): `work/acc/iis_binding/2612131912/repro/F35/`.
- No secrets, no state committed; names `tfacc-` prefixed
  (`site_suffix` variable, default `f35`).
