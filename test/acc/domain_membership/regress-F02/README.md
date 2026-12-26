# Regression F02 — dns_host_name/fqdn is not fully qualified when joined

## Bug

Run `2612251827`, scenarios 01 and 04: after a successful join and reboot,
`data.windows_domain_membership.current.dns_host_name` (and its `fqdn`
alias) returned the short host name `WIN-G6T8CUJDV62`, while
`ds_domain = "lab.priv"`. The schema/documents say `dns_host_name` is the
"Fully qualified host name (Win32_ComputerSystem.DNSHostName)" — but on
LAB 203 that WMI property is the unqualified host name even when joined
(the runner's independent `Get-CimInstance Win32_ComputerSystem` probe
showed the same short value), so the verbatim passthrough in
`internal/winclient/domain_membership.go` line 118 cannot meet the
documented contract.

## Fix / verification

Fixed in the winclient projection (`qualifyDNSHostName`,
`internal/winclient/domain_membership.go` lines 252-277, applied in
`toDomainMembershipState` lines 298/340): when joined and the reported
name has no dot, it is suffixed with `.<domain>`; workgroup and
already-qualified values are unchanged. Verified live in run 2612251827
attempt 2 (regress-F02 PASS): `ds_dns_host_name == ds_fqdn ==
WIN-G6T8CUJDV62.lab.priv` in the outputs immediately after the join apply
and again after the post-reboot re-apply.

## Steps (LAB 201 -> LAB 203, standard provider block, dev override binary)

Prerequisites (authorized guarded scope only, as in run 2612251827):
host in WORKGROUP baseline, MGMT DNS pointing at the lab DC out-of-band,
`TF_VAR_domain_join_password` set in the runner session (never a literal).

1. `terraform init -input=false -no-color` — expected exit 0.
2. `terraform apply -auto-approve -input=false -no-color` — expected exit 0
   (join applied, `restart=false`, data source read after the join).
   Read outputs after this saving apply only. Any pre-reboot
   `secure_channel_ok` / `pending_reboot` values are informational
   recorded-only (F03): do not assert either direction pre-reboot.
3. Reboot the host out-of-band (`Restart-Computer -Force`; SSH disconnect
   expected), then poll SSH as `adminlocalecritel` until it answers.
4. `terraform apply -auto-approve -input=false -no-color` again (no-op
   re-read of the data source on the reboot-landed host; this saving
   apply also persists any informational refresh flip, F04) — expected
   exit 0. F01 is fixed as well (run 2612251827 attempt 2), so no
   `id -> null` drift is expected on this refresh.
5. `terraform output -json` — expected AFTER FIX:
   `ds_dns_host_name` and `ds_fqdn` both equal
   `<ds_computer_name>.<ds_domain>` (e.g. `WIN-G6T8CUJDV62.lab.priv`),
   compared case-insensitively on the host part. Before fix: both equal
   the short computer name. Check this at step 2 (pre-reboot, post-apply)
   and again here (post-reboot, post-apply).
6. `terraform destroy -auto-approve -input=false -no-color` — expected
   exit 0 (unjoins to WORKGROUP). Reboot out-of-band, wait for SSH, verify
   on 203: `PartOfDomain=false, Domain=WORKGROUP`; restore the MGMT DNS
   baseline pair and remove the stale AD computer account on the DC.
   Optional workgroup check before destroying: with the host unjoined a
   data-source-only read must keep returning the unqualified name.
