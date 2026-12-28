# regress-688-c2-alias — OOB alias edit on the managed rule must diff (exit 2) and be repaired

## Scenario metadata (lab-runner readable; repo convention keeps it in README)

```yaml
id: regress-688-c2-alias
source_scenario: 04-c2-alias-drift-repair
issue: 688
criterion: C2
category: drift # out-of-band edit on the managed unique rule, then diff + repair
targets: [resource]
risk: guarded # managed rule scoped to TEST between applies only; baseline Any-alias rules cover MGMT at all times; immediate plan+repair follows
timeout_minutes: 30
description: >
  Apply with firewall_enabled=true declared (the documented condition for the
  scoped-read diff to materialise; undeclared Optional+Computed would plan
  from refreshed state), empty plan, then scope the managed unique rule to
  the TEST interface alias only via direct PowerShell (read-back asserted;
  baseline Any-alias rules asserted still covering in the same step). The
  next plan - a fresh SSH connection through the baseline - must exit 2
  containing firewall_enabled. The repair apply must widen the alias back
  to Any in place; host verify proves alias=Any and the full strict shape,
  then plan is empty again. Destroy at the end. No tfacc-* object is created
  (singleton sshd; the drift target is the managed unique rule itself).
steps:
  - {action: external, on: lab203, ps: probe_baseline, expect: {exit: 0}}
  - {action: apply, file_set: ., expect: {exit: 0}}
  - {action: plan, file_set: ., expect: {detailed_exit: 0}}
  - {action: external, on: lab203, ps: oob_scope_managed_rule_to_test_alias_only, expect: {exit: 0}}
  - {action: plan, file_set: ., expect: {detailed_exit: 2, contains: "firewall_enabled"}, note: "KEY C2 assertion - scoped managed rule must read firewall_enabled false and diff against declared true"}
  - {action: apply, file_set: ., expect: {exit: 0}, note: "repair apply - must widen interface alias back to Any in place"}
  - {action: external, on: lab203, ps: assert_alias_repaired_to_any_on_203, expect: {exit: 0}}
  - {action: plan, file_set: ., expect: {detailed_exit: 0}}
  - {action: destroy, file_set: ., expect: {exit: 0}}
  - {action: external, on: lab203, ps: assert_post_destroy, expect: {exit: 0}}
verify_ps: unique rule absent after destroy, both baseline rules Enabled TCP/22 Any-alias, sshd Running
cleanup_ps: no seeded rules (drift repaired by apply, unique rule removed by destroy); assert baseline intact - if the managed rule is somehow still present (destroy failure) leave it for triage, do not hand-remove a rule whose scope state is evidence
```

## Context

Issue #688 ("fix(windows_ssh_server): legacy sweep and unique-rule drift must
include interface-alias and security filters"), criterion **C2**: "Out-of-band
alias/security edit on the managed rule produces a diff and is repaired or
reported." Tier A. This is the interface-alias leg; the security-filter leg
is `regress-688-c2-security`.

Proven live PASS on LAB 203 in run `2612281405` (tested commit `5617812`,
scenario `04-c2-alias-drift-repair`, `verified_on_203: true`, no leftovers).
Regressed behaviour: a unique-rule Read that does not enumerate the interface
filter reads `firewall_enabled = true` on a TEST-scoped rule, so the drift
plan exits 0 and the edit is invisible. Fixed behaviour: presence requires
the strict unscoped shape (alias `Any` included), so the scoped rule reads
`false`, diffs against the declared `true` (exit 2), and the repair apply
widens the alias back to `Any` in place, converging to an empty plan.

## LAB SAFETY (non-negotiable)

- **Baseline covering preserved at all times.** The built-in rules
  `OpenSSH-Server-In-TCP` and `sshd` (both Enabled, Allow inbound TCP/22, Any
  interface alias, Any security principals) cover the MGMT management path
  (LAB 201 → 172.18.122.203:22) throughout. Only the managed unique rule
  (`Terraform.windows_ssh_server.sshd`) is ever scoped, and only between
  applies; the drift step asserts in the same fresh SSH session that both
  baseline rules are still Enabled TCP/22 Any-alias, and the very next
  `plan` is a fresh SSH connection through them (liveness proof) before the
  repair apply runs. The drift window is one step.
- Connection-safe pins in `main.tf`: `port = 22`,
  `password_authentication`/`pubkey_authentication = true`,
  `permit_empty_passwords = false`, `strict_modes = true`,
  `service_startup = "Automatic"`, `service_state = "running"`,
  `firewall_enabled = true` declared explicitly (without the declaration the
  Optional+Computed attribute would plan from refreshed state and no diff
  would materialise — that is the documented condition, not a bug).
- The drift edit sets the interface filter only, via the getter-pipe form
  with `-ErrorAction Stop`, and is read-back asserted `TEST` immediately;
  if the edit silently did not land the step exits 1 (scenario_error). No
  seeded rules exist in this scenario, so cleanup removes nothing; the
  unique rule is owned exclusively by `terraform destroy`.
- Forbidden (documented, never executed): disabling/deleting/scoping either
  baseline rule, moving sshd off port 22, disabling an in-use auth method,
  pinning `listen_addresses` to loopback/one interface.
- No secret in this directory: `provider.tf` carries only the lab host,
  username and public key path; no state is versioned.

## Steps

1. On 203, `probe_baseline` (external, exit 0): both baseline rules Enabled,
   TCP/22, Any alias; sshd Running; `sshd -t` clean; `sshd -T` port 22.
2. `terraform apply` → exit 0 (creates the unique rule in strict unscoped
   shape); `terraform plan -detailed-exitcode` → 0.
3. On 203, drift (external, exit 0):
   `Get-NetFirewallRule -Name 'Terraform.windows_ssh_server.sshd' |
   Get-NetFirewallInterfaceFilter |
   Set-NetFirewallInterfaceFilter -InterfaceAlias TEST`, read-back asserted
   `TEST`; baseline rules asserted still Enabled TCP/22 Any-alias and sshd
   Running in the same step.
4. `terraform plan -detailed-exitcode` → **2 containing `firewall_enabled`**
   (`~ firewall_enabled = false -> true`). This is the C2 core assertion:
   regressed code exits 0 here.
5. `terraform apply` (repair) → exit 0, then on 203
   `assert_alias_repaired_to_any_on_203`: unique rule Enabled, Profile Any,
   port filter TCP/22/Any, interface alias back to `Any`, auth/encryption
   `NotRequired`, all principals Any, addresses Any/Any; baseline intact.
6. `terraform plan -detailed-exitcode` → 0 (repair converges to the exact
   read shape; no perpetual diff), then `terraform destroy` → exit 0 and
   on 203 `assert_post_destroy`: unique rule gone, baseline intact, sshd
   Running.

## verify_ps

Unique rule absent (destroy ran), both baseline rules Enabled TCP/22
Any-alias, sshd Running.

## cleanup_ps

No seeded rules to remove (the drift was repaired by apply and the unique
rule removed by destroy): asserts baseline intact and sshd Running only.
If the managed rule is somehow still present (destroy failure), leave it
for triage — do not hand-remove a rule whose scope state is evidence.
