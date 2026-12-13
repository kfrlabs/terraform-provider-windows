# F41 — bare-IPv6 binding must persist the canonical bracketed `binding_information`

## Context

Run `2612132025`, scenario `04-inputs-ip-addresses` + solo replay
`work/acc/iis_binding/2612132025/repro/F39/`: a bare `::1` binding creates
fine (6 s solo, empty follow-up plan, native cmdlet 115 ms), but state
keeps the host-native UNBRACKETED spelling:

- resource id: `tfacc-2612132025-f39|http|::1:19061:tfacc-...example.com`
  (`repro-F39-apply-201.log`: `Creation complete after 6s [...]`)
- 203: `Get-WebBinding` renders `::1:19061:tfacc-...example.com`

The schema promises the canonical form
(`internal/provider/resource_windows_iis_binding.go:244`:
"Canonical binding information (`IP:port:hostheader`, e.g.
`*:443:example.com`; IPv6 addresses are bracketed)"), and
`BuildIISBindingInformation` (`internal/winclient/iis_binding_types.go:296`)
renders `[::1]:19061:...` — but the create/read-back path returns the host
spelling verbatim: `Get-BindingData` projects
`[string]$b.bindingInformation` (`internal/winclient/iis_binding.go:187-190`)
and `parseIISBindingState` passes it through
(`internal/winclient/iis_binding.go:818`), so the resource id
(`IISBindingID`, `resource_windows_iis_binding.go:907`) and the
`binding_information` attribute store the unbracketed form.

Harmless live: refresh is stable (plan exit 0), `ParseIISBindingInformation`
accepts both spellings and `Test-BindingIdentity` tuple-matches, so no diff,
no failed operation, no orphan. Cosmetic doc/behaviour mismatch only.

## Steps

1. `terraform init` (provider `kfrlabs/windows`, see `provider.tf`).
2. `terraform apply -auto-approve -input=false` — expected POST-FIX:
   exit 0. PRE-FIX: the apply records the binding, then the lifecycle
   postcondition aborts with `must be the canonical bracketed form, got:
   ::1:19063:...` (the binding itself is created — this is the F41
   signature, not a stall).
3. `terraform plan -detailed-exitcode -input=false` — expected post-fix:
   exit 0 (empty plan).
4. `terraform destroy -auto-approve -input=false` — expected: exit 0
   (works pre- and post-fix), nothing left on 203
   (`Get-WebBinding -Name 'tfacc-<suffix>'` empty, site gone).

## Pass criteria

Post-fix: steps 2–4 exit 0/0/0, `binding_information` and `id` carry the
`[::1]:19063:...` bracketed form, no orphan. Pre-fix, step 2 fails ONLY on
the postcondition spelling check (proving F41); apply liveness itself
(6 s-class converge) guards recurrence of the F39 stall flake.

## References

- Bug: `internal/winclient/iis_binding.go:189` (host spelling) passed
  through at `:818`; provider stores it at
  `internal/provider/resource_windows_iis_binding.go:907,914`.
- Read shares the helper (`iis_binding.go:1236`), so one Go-side fix
  (canonicalise via Parse+Build in `parseIISBindingState`) covers
  Create/Read/Update uniformly.
- Evidence: `work/acc/iis_binding/2612132025/repro/F39/` (apply log, plan
  exit 0, 203 `::1:19061:...` output, destroy log).
- No secrets, no state committed; names `tfacc-` prefixed
  (`site_suffix` variable, default `f41`; port 19063).
