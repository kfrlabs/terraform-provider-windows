# Regression F06 — backtick host header is undeletable

## Context

Finding F06 (run `2611281559`, scenario `30-adv-injection-hostile`) :
a `host_header` containing a PowerShell backtick
(`tfacc-2611281559-back`tick.example.com`, port 18255) is created, read
and planned WITHOUT any problem — `psQuote` neutralisation holds on the
write/read path — but `terraform destroy` fails deterministically with:

```text
Error: Error deleting Windows IIS binding [unknown]

Cannot find binding '*:18255:tfacc-2611281559-back`tick.example.com'.
```

Two identical destroys fail the same way (steps 6-7 of scenario 30),
while the other 6/7 hostile bindings (unicode, `;exit`, apostrophe,
`$env`, double-quote, 193-char long) are destroyed cleanly. The orphan
could only be removed out-of-band via `Remove-Website`. Minimal
reproduction in `work/acc/iis_binding/2611281559/repro/F06`.

## Cause (no code changed here — pointer for `provider-coder`)

The provider-side lookup is CORRECT: `$target` resolution via
`Get-BindingParts` + `Test-BindingIdentity` (parsed-tuple literal
`-eq` comparison, `internal/winclient/iis_binding.go` lines ~128-136
and ~802-804) matches the backtick binding — proven by `Refresh`
succeeding in both destroy attempts and the destroy plan listing the
binding. The failure is one line below, at the removal itself
(`internal/winclient/iis_binding.go` line ~812):

```powershell
Remove-WebBinding -Name <site> -Protocol $Protocol -IPAddress $WantedIP -Port $Port -HostHeader $WantedHost
```

The WebAdministration cmdlet's OWN binding match cannot handle a
backtick in the host header: the lab-runner proved the native
`Remove-WebBinding -BindingInformation <exact host-enumerated string>`
form fails identically, so this is not a provider quoting bug on the
transport (`psQuote` single-quote literals carry the backtick
verbatim — create/read/plan prove it). `psEscapeWildcard`
(`internal/winclient/iis_common.go` lines ~182-190) only escapes
`* ? [ ]` for `-Name` wildcard parameters and cannot help an internal
cmdlet match on `-HostHeader`.

Suggested fix (pick one, approaches not previously attempted):
(a) Delete fallback — when `Remove-WebBinding` reports not-found yet
`$target` was just resolved, remove the `<binding>` element by editing
`applicationHost.config` XML instead of failing (keeps the
hostile-round-trip guarantee scenario 30 proves for the other values);
or (b) fail closed at plan time by rejecting backtick in the
`host_header` validator on both layers
(`iisBindingHostHeaderValidator` in
`internal/provider/resource_windows_iis_binding.go` ~line 318 and
`ValidateIISBindingHostHeader` in
`internal/winclient/iis_binding_types.go` ~lines 240-251) — simpler,
but narrows accepted input.

## Reproduction steps (LAB 201 -> LAB 203)

Terraform runs on 201 with `TF_CLI_CONFIG_FILE` pointing at the run's
`terraform.rc` (dev_override to the run's provider binary), per
`acc/lab-runner`. The prefix is configurable via
`-var site_prefix=...` (default `tfacc`). Port 18271 is dedicated to
this scenario (cycle 3 used 18251-18270).

1. `terraform init -input=false -no-color` — expected: exit 0.
2. `terraform apply -auto-approve -input=false -no-color` — expected
   (before AND after fix): exit 0, 1 site + 1 binding added with the
   backtick header stored verbatim.
3. `terraform plan -detailed-exitcode -input=false -no-color` —
   expected: detailed-exit 0, "No changes".
4. `terraform destroy -auto-approve -input=false -no-color` — expected
   after fix: exit 0, binding gone with the site intact until its own
   destroy. Before fix: exit 1, "Cannot find binding" (deterministic;
   the identical retry fails the same way).
5. Verify on 203: `Get-WebBinding -Name '<prefix>-regress-f06'` empty
   (before fix, only `Remove-Website -Name '<prefix>-regress-f06'`
   removes the orphan).

## Expected

- Apply/plan/destroy converge with no orphan and no out-of-band
  cleanup; the backtick header round-trips verbatim (fix path (a)) or
  is rejected fail-closed at plan time with an explicit backtick hint
  (fix path (b)).

## Cycle-3 verification (run 2611281559, ATTEMPT=3, COMMIT=cycle)

Fix path (a) implemented in the cycle-3 provider binary (34362880
bytes, 2026-11-28): Delete falls back to direct `applicationHost.config`
XML removal when `Remove-WebBinding` reports not-found for a resolved
`$target` (`internal/winclient/iis_binding.go` ~782/827-835).

Evidence (valid rerun, `Join-Path` `TF_CLI_CONFIG_FILE`, dev_override to
the run bin dir verified in init logs):

- Scenario 30 stale cleanup (`30-r3-05`): old-binary orphan backtick
  binding removed (`Destruction complete`).
- Scenario 30 (`30-r3-12/13/14/15`): apply 8 added FIRST TRY, plan empty;
  first destroy hit a transient `applicationHost.config` file lock on the
  new fallback path under parallel deletes (exit 1, no longer the old
  `Cannot find binding`); immediate retry converged (2 destroyed,
  0 residuals) — see finding F08 (lock-tolerance follow-up, low).
- This scenario (`F06-r3-12/13/14`): apply 2 added (port 18271) ->
  plan `No changes` -> destroy FIRST TRY 2 destroyed, no orphan, no
  out-of-band cleanup.

F06 status: `fixed`. Port 18271 stays dedicated to this scenario.
