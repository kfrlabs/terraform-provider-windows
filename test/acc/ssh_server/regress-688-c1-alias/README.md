# regress-688-c1-alias — Foreign alias-scoped same-DisplayName rule must survive the sweep

## Scenario metadata (lab-runner readable; repo convention keeps it in README)

```yaml
id: regress-688-c1-alias
source_scenario: 02-c1-foreign-alias-survives-sweep
issue: 688
criterion: C1
category: adversarial # foreign scoped duplicate vs armed legacy sweep
targets: [resource]
risk: guarded # seeds a TEST-alias-scoped duplicate Allow rule; baseline Any-alias rules untouched and covering
timeout_minutes: 30
description: >
  Seed out-of-band on LAB 203, before the first apply: (a) a foreign rule with
  the managed DisplayName, host-generated braced-GUID Name (no -Name), TCP/22,
  scoped to interface alias TEST only; (b) a true pre-#581 legacy fingerprint
  control on TCP/22 (Any alias, unscoped security). The first firewall apply
  (migrate_legacy_firewall_rule omitted = sweep armed, fresh resource) must
  exit 0 sweeping ONLY the control (Removed legacy warning) and leaving the
  TEST-scoped foreign rule in place with its scope intact. Plan must then be
  empty and destroy must also leave the foreign rule. Run-id substitution:
  the tfacc-2612281405-688 record-token below is retained from the proven run;
  on reuse substitute one tfacc-<RUN>-688 token consistently in every
  PowerShell block below (no HCL value carries it - see Hard safety).
steps:
  - {action: external, on: lab203, ps: probe_baseline, expect: {exit: 0}}
  - {action: external, on: lab203, ps: seed_foreign_alias_test_and_control_next, expect: {exit: 0}}
  - {action: external, on: lab203, ps: seed_true_legacy_control_tcp22, expect: {exit: 0}}
  - {action: apply, file_set: ., expect: {exit: 0, contains: "Removed legacy"}, note: "first firewall apply, sweep armed - warning for the swept control only"}
  - {action: external, on: lab203, ps: assert_c1_alias_survived_control_swept, expect: {exit: 0}}
  - {action: plan, file_set: ., expect: {detailed_exit: 0}}
  - {action: destroy, file_set: ., expect: {exit: 0}}
  - {action: external, on: lab203, ps: assert_foreign_survives_destroy_too, expect: {exit: 0}}
verify_ps: foreign TEST-alias rule present with scope intact, control swept, unique rule gone after destroy, baseline covering rules intact, sshd Running (runs before cleanup_ps removes the foreign rule)
cleanup_ps: remove only the recorded seed GUID rule(s) (control already swept), guarded by exact DisplayName and refusal to touch the unique/baseline rule names; assert baseline intact
```

## Context

Issue #688 ("fix(windows_ssh_server): legacy sweep and unique-rule drift must
include interface-alias and security filters"), criterion **C1**: "Foreign
alias- or user-scoped same-DisplayName rule survives the sweep (script/unit
test + lab trace)." Tier A. This is the alias leg; the security leg is
`regress-688-c1-security`.

Proven live PASS on LAB 203 in run `2612281405` (tested commit `5617812`,
scenario `02-c1-foreign-alias-survives-sweep`, `verified_on_203: true`, no
leftovers). Regressed behaviour: a sweep fingerprint that does not enumerate
the interface filter matches the foreign TEST-scoped rule on every other
field and deletes somebody else's rule out-of-band. Fixed behaviour: any
non-`Any` interface alias makes the rule foreign to the sweep; only the true
legacy control is swept — which also proves the sweep actually ran, so the
foreign rule's survival cannot pass vacuously.

## LAB SAFETY (non-negotiable)

- **Baseline covering preserved at all times.** The built-in rules
  `OpenSSH-Server-In-TCP` and `sshd` (both Enabled, Allow inbound TCP/22, Any
  interface alias, Any security principals) cover the MGMT management path
  (LAB 201 → 172.18.122.203:22) throughout and are never disabled, deleted,
  scoped or edited. A baseline probe (both rules Enabled/TCP-22/Any-alias,
  sshd Running, `sshd -t` clean, `sshd -T` port 22) runs before seeding and
  the baseline is re-asserted after every mutation.
- **Seeds cannot cut management.** The foreign rule is TEST-alias scoped
  (the 169.254.62.200 interface, never MGMT) and not a covering rule; the
  control is an extra unscoped Allow. Neither is ever the management path.
  Seed steps read back and assert the planted shape and exit 1 loudly if a
  seed silently did not land.
- Connection-safe pins in `main.tf`: `port = 22`,
  `password_authentication`/`pubkey_authentication = true`,
  `permit_empty_passwords = false`, `strict_modes = true`,
  `service_startup = "Automatic"`, `service_state = "running"`,
  `firewall_enabled = true` declared (the condition for strict-shape
  presence/diff) with `migrate_legacy_firewall_rule` omitted (sweep armed).
- Seed GUID Names are recorded only in
  `%TEMP%\tfacc-2612281405-688-02alias-name.txt` and
  `tfacc-2612281405-688-02ctl-name.txt` on 203 (never in repo, no state
  versioned). `cleanup_ps` removes only those recorded GUIDs, guarded by
  exact DisplayName `Terraform windows_ssh_server sshd` and an explicit
  refusal to touch the unique managed rule
  (`Terraform.windows_ssh_server.sshd`) or either baseline rule. The unique
  rule is owned exclusively by `terraform destroy`.
- Forbidden (documented, never executed): disabling/deleting/scoping either
  baseline rule, moving sshd off port 22, disabling an in-use auth method,
  pinning `listen_addresses` to loopback/one interface.
- No secret in this directory: `provider.tf` carries only the lab host,
  username and public key path; no state is versioned.

## Steps

1. On 203, `probe_baseline` (external, exit 0): both baseline rules Enabled,
   TCP/22, Any alias; sshd Running; `sshd -t` clean; `sshd -T` port 22.
2. On 203, seed the foreign rule (external, exit 0): `New-NetFirewallRule`
   without `-Name` (managed DisplayName, TCP/22, Allow), record its braced
   GUID Name, then via the getter-pipe form
   `rule | Get-NetFirewallInterfaceFilter | Set-NetFirewallInterfaceFilter
   -InterfaceAlias TEST`, and read-back assert alias `TEST`, port 22,
   DisplayName. Baseline re-asserted in the same step.
3. On 203, seed the control (external, exit 0): same DisplayName/GUID form,
   TCP/22, read-back asserted true fingerprint (Profile Any, alias Any,
   auth/encryption `NotRequired`, LocalUser/RemoteUser/RemoteMachine Any).
4. `terraform apply` → exit 0 containing `Removed legacy` (the swept
   control; a `Removed legacy pre-#581 firewall rule` warning).
5. On 203, `assert_c1_alias_survived_control_swept` (external, exit 0):
   foreign rule present, alias still `TEST`, DisplayName/port intact;
   control gone; unique rule present with alias Any; baseline intact.
6. `terraform plan -detailed-exitcode` → 0 (foreign presence must not diff:
   presence is judged on the unique rule only).
7. `terraform destroy` → exit 0, then on 203
   `assert_foreign_survives_destroy_too`: foreign rule still present with
   TEST scope, unique rule gone, baseline intact, sshd Running (this fresh
   SSH session is itself the liveness proof).

## verify_ps

Runs before cleanup: foreign TEST-alias rule present with scope intact,
true-legacy control swept, unique rule absent after destroy, both baseline
rules Enabled TCP/22 Any-alias, sshd Running.

## cleanup_ps

Removes only recorded GUID rule(s) still present (expected: the foreign
rule; the control was already swept), each guarded by exact DisplayName and
never the unique/baseline names, deletes the record txt files, then asserts
baseline intact and sshd Running.
