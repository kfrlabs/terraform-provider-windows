# regress-688-c3-oldport — Legacy rule stranded on the old port is never swept (fingerprint binds to effective port)

## Scenario metadata (lab-runner readable; repo convention keeps it in README)

```yaml
id: regress-688-c3-oldport
source_scenario: 07-c3-oldport-legacy-never-swept
issue: 688
criterion: C3 (old-port leg)
category: lifecycle # documented port-bound sweep fingerprint behaviour
targets: [resource]
risk: guarded # inert extra Allow rule on unused TCP/2222, removed by documented manual cleanup; sshd stays on 22
timeout_minutes: 30
description: >
  Seed out-of-band on LAB 203, before the armed first apply: (a) a
  legacy-fingerprint rule left on the previous sshd port TCP/2222 (braced-GUID
  Name, managed DisplayName, only the port differs from the fingerprint);
  (b) a current-port TCP/22 fingerprint control. The armed apply must sweep
  ONLY the control (Removed legacy warning) - the sweep fingerprint binds to
  the effective port at sweep time, so the 2222 rule is never swept
  (documented behaviour; manual removal). Plan empty, destroy leaves the
  2222 rule, verify asserts it before cleanup removes it by recorded Name.
  Run-id substitution: the tfacc-2612281405-688 record-token below is
  retained from the proven run; on reuse substitute one tfacc-<RUN>-688
  token consistently in every PowerShell block below (no HCL value carries
  it - see Hard safety).
steps:
  - {action: external, on: lab203, ps: probe_baseline, expect: {exit: 0}}
  - {action: external, on: lab203, ps: seed_oldport_2222_legacy_rule, expect: {exit: 0}}
  - {action: external, on: lab203, ps: seed_currentport_control_tcp22, expect: {exit: 0}}
  - {action: apply, file_set: ., expect: {exit: 0, contains: "Removed legacy"}, note: "armed first apply - only the TCP/22 control may be swept, warning expected"}
  - {action: external, on: lab203, ps: assert_oldport_survived_control_swept, expect: {exit: 0}}
  - {action: plan, file_set: ., expect: {detailed_exit: 0}}
  - {action: destroy, file_set: ., expect: {exit: 0}}
  - {action: external, on: lab203, ps: assert_oldport_survives_destroy, expect: {exit: 0}}
verify_ps: runs BEFORE cleanup - 2222 rule present on port 2222, control swept, unique rule gone after destroy, baseline covering rules intact, sshd Running
cleanup_ps: documented manual removal of the recorded 2222 rule (and the already-swept control record), guarded by exact DisplayName and refusal to touch the unique/baseline names; assert baseline intact and sshd -t clean
```

## Context

Issue #688 ("fix(windows_ssh_server): legacy sweep and unique-rule drift must
include interface-alias and security filters"), criterion **C3**: "Sweep
re-arm and old-port legacy behaviour documented and tested." Tier B. This is
the old-port leg; the re-arm leg is `regress-688-c3-sticky`.

Proven live PASS on LAB 203 in run `2612281405` (tested commit `5617812`,
scenario `07-c3-oldport-legacy-never-swept`, `verified_on_203: true`, no
leftovers). Documented decision under test: the legacy sweep fingerprint
binds to the effective port at sweep time (`$eff.Port` on apply), so a
legacy rule stranded on a previous sshd port never matches and is never
swept — it stays until manually removed. The TCP/22 control proves the
sweep ran, so the 2222 rule's survival cannot pass vacuously. Regressed
behaviour: a port-agnostic fingerprint would delete the 2222 rule
(unexpected out-of-scope deletion) and the survival asserts would fail.

## LAB SAFETY (non-negotiable)

- **Baseline covering preserved at all times.** The built-in rules
  `OpenSSH-Server-In-TCP` and `sshd` (both Enabled, Allow inbound TCP/22, Any
  interface alias, Any security principals) cover the MGMT management path
  (LAB 201 → 172.18.122.203:22) throughout and are never disabled, deleted,
  scoped or edited. A baseline probe runs before seeding and the baseline is
  re-asserted after every mutation.
- **sshd never moves.** `main.tf` pins `port = 22`; the 2222 rule is an inert
  extra Allow with no listener behind it (nothing binds TCP/2222, sshd stays
  on 22 throughout — asserted via `sshd -T` port 22 after the apply). The
  TCP/2222 seed can therefore never carry or cut any real traffic.
- Connection-safe pins in `main.tf`: `port = 22`,
  `password_authentication`/`pubkey_authentication = true`,
  `permit_empty_passwords = false`, `strict_modes = true`,
  `service_startup = "Automatic"`, `service_state = "running"`,
  `firewall_enabled = true` declared (the condition for strict-shape
  presence/diff) with `migrate_legacy_firewall_rule` omitted (sweep armed).
- Seed steps (`New-NetFirewallRule` without `-Name`, managed DisplayName)
  read-back assert the planted shape (2222 seed: fingerprint-shaped except
  port 2222; control: true fingerprint on TCP/22) and exit 1 loudly if a
  seed did not land. GUID Names are recorded only in
  `%TEMP%\tfacc-2612281405-688-07old-name.txt` /
  `tfacc-2612281405-688-07ctl-name.txt` on 203 (never in repo, no state
  versioned). `cleanup_ps` performs the documented manual removal of the
  recorded 2222 rule, guarded by exact DisplayName
  `Terraform windows_ssh_server sshd` and an explicit refusal to touch the
  unique managed rule (`Terraform.windows_ssh_server.sshd`) or either
  baseline rule. The unique rule is owned exclusively by `terraform destroy`.
- Forbidden (documented, never executed): disabling/deleting/scoping either
  baseline rule, moving sshd off port 22, disabling an in-use auth method,
  pinning `listen_addresses` to loopback/one interface.
- No secret in this directory: `provider.tf` carries only the lab host,
  username and public key path; no state is versioned.

## Steps

1. On 203, `probe_baseline` (external, exit 0): both baseline rules Enabled,
   TCP/22, Any alias; sshd Running; `sshd -t` clean; `sshd -T` port 22.
2. On 203, seed the old-port rule (external, exit 0): `New-NetFirewallRule`
   `-LocalPort 2222` without `-Name`, record its braced GUID Name, read-back
   assert port 2222, Profile Any, alias Any, `NotRequired` auth/encryption,
   all principals Any ("fingerprint-shaped except port").
3. On 203, seed the control (external, exit 0): same form on TCP/22,
   read-back asserted true fingerprint.
4. `terraform apply` → exit 0 containing `Removed legacy` (the swept
   TCP/22 control only).
5. On 203, `assert_oldport_survived_control_swept` (external, exit 0):
   2222 rule present (port/alias intact), control gone, unique TCP/22 rule
   present, `sshd -T` still port 22, baseline intact.
6. `terraform plan -detailed-exitcode` → 0.
7. `terraform destroy` → exit 0, then on 203
   `assert_oldport_survives_destroy`: 2222 rule still present, unique rule
   gone, baseline intact, sshd Running.

## verify_ps

Runs before cleanup (the 2222 rule must still be there to be verified):
2222 rule present on port 2222, current-port control swept, unique rule
absent after destroy, both baseline rules Enabled TCP/22 Any-alias, sshd
Running.

## cleanup_ps

The documented manual-removal path for a never-swept old-port rule: removes
the recorded 2222 rule (the control record is already swept) by recorded
GUID Name, guarded by exact DisplayName and never the unique/baseline
names, deletes the record txt files, then asserts baseline intact, sshd
Running and `sshd -t` clean.
