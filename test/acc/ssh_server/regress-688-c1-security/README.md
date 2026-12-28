# regress-688-c1-security — Foreign user-scoped same-DisplayName rule must survive the sweep

## Scenario metadata (lab-runner readable; repo convention keeps it in README)

```yaml
id: regress-688-c1-security
source_scenario: 03-c1-foreign-security-survives-sweep
issue: 688
criterion: C1
category: adversarial # foreign scoped duplicate vs armed legacy sweep
targets: [resource]
risk: guarded # seeds a user-scoped (BUILTIN Administrators) duplicate Allow rule; baseline Any-principal rules untouched and covering
timeout_minutes: 30
description: >
  Seed out-of-band on LAB 203, before the first apply: (a) a foreign rule with
  the managed DisplayName, host-generated braced-GUID Name (no -Name), TCP/22
  and a user-scoped security filter - LocalUser exactly 'D:(A;;CC;;;BA)'
  (BUILTIN Administrators, CC mask), auth/encryption left NotRequired; (b) a
  true pre-#581 legacy fingerprint control on TCP/22. The first firewall apply
  (migrate_legacy_firewall_rule omitted = sweep armed, fresh resource) must
  exit 0 sweeping ONLY the control (Removed legacy warning) and leaving the
  user-scoped foreign rule with its scope intact. Plan empty; destroy also
  leaves it. Run-id substitution: the tfacc-2612281405-688 record-token below
  is retained from the proven run; on reuse substitute one tfacc-<RUN>-688
  token consistently in every PowerShell block below (no HCL value carries
  it - see Hard safety).
steps:
  - {action: external, on: lab203, ps: probe_baseline, expect: {exit: 0}}
  - {action: external, on: lab203, ps: seed_foreign_security_scoped_rule, expect: {exit: 0}}
  - {action: external, on: lab203, ps: seed_true_legacy_control_tcp22, expect: {exit: 0}}
  - {action: apply, file_set: ., expect: {exit: 0, contains: "Removed legacy"}, note: "first firewall apply, sweep armed - warning for the swept control only"}
  - {action: external, on: lab203, ps: assert_c1_security_survived_control_swept, expect: {exit: 0}}
  - {action: plan, file_set: ., expect: {detailed_exit: 0}}
  - {action: destroy, file_set: ., expect: {exit: 0}}
  - {action: external, on: lab203, ps: assert_foreign_survives_destroy_too, expect: {exit: 0}}
verify_ps: foreign user-scoped rule present with scope intact, control swept, unique rule gone after destroy, baseline covering rules intact, sshd Running (runs before cleanup_ps removes the foreign rule)
cleanup_ps: remove only the recorded seed GUID rule(s) (control already swept), guarded by exact DisplayName and refusal to touch the unique/baseline rule names; assert baseline intact
```

## Context

Issue #688 ("fix(windows_ssh_server): legacy sweep and unique-rule drift must
include interface-alias and security filters"), criterion **C1**: "Foreign
alias- or user-scoped same-DisplayName rule survives the sweep (script/unit
test + lab trace)." Tier A. This is the security-filter leg; the alias leg is
`regress-688-c1-alias`, and the managed-rule counterpart is
`regress-688-c2-security`.

Proven live PASS on LAB 203 in run `2612281405` (tested commit `5617812`,
scenario `03-c1-foreign-security-survives-sweep`, `verified_on_203: true`, no
leftovers). Regressed behaviour: a sweep fingerprint that does not enumerate
the security filter matches the foreign user-scoped rule on every other field
and deletes it out-of-band. Fixed behaviour: any non-`Any`
LocalUser/RemoteUser/RemoteMachine principal makes the rule foreign to the
sweep; only the true legacy control is swept — which also proves the sweep
actually ran, so survival cannot pass vacuously.

Seed-history note (load-bearing): the earlier GA-mask SDDL candidates
(`O:BAG:BAD:P(A;;GA;;;BA)` etc.) are proven invalid on LAB 203 and must never
be retried (run `2612281405` finding F02, scenario_error in the draft seed,
not a provider bug). The proven seed is the single deterministic CC form
below, set with `-ErrorAction Stop` and no try/catch swallow so a Set failure
aborts the step instead of silently leaving an unscoped rule.

## LAB SAFETY (non-negotiable)

- **Baseline covering preserved at all times.** The built-in rules
  `OpenSSH-Server-In-TCP` and `sshd` (both Enabled, Allow inbound TCP/22, Any
  interface alias, Any security principals) cover the MGMT management path
  (LAB 201 → 172.18.122.203:22) throughout and are never disabled, deleted,
  scoped or edited. A baseline probe (both rules Enabled/TCP-22/Any-alias,
  sshd Running, `sshd -t` clean, `sshd -T` port 22) runs before seeding and
  the baseline (including Any principals) is re-asserted after every mutation.
- **CC SDDL seed (exact form).** The foreign rule's only deviation is its
  principal scope:

  ```powershell
  Get-NetFirewallRule -Name $nm -ErrorAction Stop |
    Get-NetFirewallSecurityFilter -ErrorAction Stop |
    Set-NetFirewallSecurityFilter -LocalUser 'D:(A;;CC;;;BA)' -ErrorAction Stop
  ```

  Read-back is asserted exactly: `LocalUser = D:(A;;CC;;;BA)` (BUILTIN
  Administrators), `RemoteUser`/`RemoteMachine = Any`, Authentication and
  Encryption still `NotRequired`. Administrators includes the operator
  account, and regardless both baseline Any-principal rules cover management
  throughout. If the seed does not land exactly, the step exits 1 loudly
  (scenario_error, never a false pass).
- Connection-safe pins in `main.tf`: `port = 22`,
  `password_authentication`/`pubkey_authentication = true`,
  `permit_empty_passwords = false`, `strict_modes = true`,
  `service_startup = "Automatic"`, `service_state = "running"`,
  `firewall_enabled = true` declared (the condition for strict-shape
  presence/diff) with `migrate_legacy_firewall_rule` omitted (sweep armed).
- Seed GUID Names are recorded only in
  `%TEMP%\tfacc-2612281405-688-03sec-name.txt` and
  `tfacc-2612281405-688-03ctl-name.txt` on 203 (never in repo, no state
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
   GUID Name, apply the exact CC seed above (getter-pipe form), and read-back
   assert LocalUser `D:(A;;CC;;;BA)`, RemoteUser/RemoteMachine `Any`,
   auth/encryption `NotRequired`, port 22. Baseline Any principals
   re-asserted in the same step.
3. On 203, seed the control (external, exit 0): same DisplayName/GUID form,
   TCP/22, read-back asserted true fingerprint (Profile Any, alias Any,
   auth/encryption `NotRequired`, all principals Any).
4. `terraform apply` → exit 0 containing `Removed legacy` (the swept
   control; a `Removed legacy pre-#581 firewall rule` warning).
5. On 203, `assert_c1_security_survived_control_swept` (external, exit 0):
   foreign rule present with a non-Any principal scope intact; control gone;
   unique rule present with Any/Any/Any principals; baseline intact.
6. `terraform plan -detailed-exitcode` → 0 (foreign presence must not diff:
   presence is judged on the unique rule only).
7. `terraform destroy` → exit 0, then on 203
   `assert_foreign_survives_destroy_too`: foreign rule still present scoped,
   unique rule gone, baseline intact, sshd Running (this fresh SSH session
   is itself the liveness proof).

## verify_ps

Runs before cleanup: foreign user-scoped rule present with scope intact,
true-legacy control swept, unique rule absent after destroy, both baseline
rules Enabled TCP/22, sshd Running.

## cleanup_ps

Removes only recorded GUID rule(s) still present (expected: the foreign
rule; the control was already swept), each guarded by exact DisplayName and
never the unique/baseline names, deletes the record txt files, then asserts
baseline intact and sshd Running.
