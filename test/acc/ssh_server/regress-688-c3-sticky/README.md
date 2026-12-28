# regress-688-c3-sticky — Opt-out is sticky: retiring migrate=false must not re-arm the sweep; recreate does

## Scenario metadata (lab-runner readable; repo convention keeps it in README)

```yaml
id: regress-688-c3-sticky
source_scenario: 06-c3-sticky-optout-no-rearm
issue: 688
criterion: C3 (sweep re-arm leg)
category: lifecycle # opt-out / sticky marker / destroy+recreate re-arm semantics
targets: [resource]
risk: guarded # seeds two true-fingerprint legacy duplicates; opt-out/sticky/recreate sequence; baseline untouched
timeout_minutes: 30
description: >
  Seed legacy L1 (TCP/22 fingerprint, braced-GUID Name), apply step1 with
  migrate_legacy_firewall_rule=false - L1 must survive (opt-out) and the
  sticky one-time marker must be recorded. Seed legacy L2, then plan step2
  (attribute omitted) must exit 2 containing migrate_legacy_firewall_rule -
  the false->null transition itself diffs, so the next apply is a real
  Update running the firewall block. With the sticky marker the sweep gate
  must stay OFF for this instance: L1+L2 survive the update, the empty plan,
  and the destroy. Only destroying and recreating the resource (fresh
  instance, no marker) re-arms the sweep - that recreate apply must sweep
  both L1 and L2 with Removed legacy warnings, proving earlier survival was
  marker-gating, not a dead sweep. Final destroy. Run-id substitution: the
  tfacc-2612281405-688 record-token below is retained from the proven run;
  on reuse substitute one tfacc-<RUN>-688 token consistently in every
  PowerShell block below (no HCL value carries it - see Hard safety).
steps:
  - {action: external, on: lab203, ps: probe_baseline, expect: {exit: 0}}
  - {action: external, on: lab203, ps: seed_legacy_L1_before_optout_apply, expect: {exit: 0}}
  - {action: apply, file_set: step1, expect: {exit: 0}, note: "opt-out apply migrate=false - sweep must not run, sticky marker recorded"}
  - {action: external, on: lab203, ps: assert_L1_survived_optout, expect: {exit: 0}}
  - {action: external, on: lab203, ps: seed_legacy_L2_before_retiring_optout, expect: {exit: 0}}
  - {action: plan, file_set: step2, expect: {detailed_exit: 2, contains: "migrate_legacy_firewall_rule"}, note: "false->null transition must itself diff, guaranteeing a real Update next"}
  - {action: apply, file_set: step2, expect: {exit: 0}, note: "sticky-marker update - sweep gate must stay OFF for this instance"}
  - {action: external, on: lab203, ps: assert_L1_L2_survived_sticky_update, expect: {exit: 0}}
  - {action: plan, file_set: step2, expect: {detailed_exit: 0}}
  - {action: destroy, file_set: step2, expect: {exit: 0}, note: "destroy gate must also honour the sticky marker"}
  - {action: external, on: lab203, ps: assert_L1_L2_survived_destroy, expect: {exit: 0}}
  - {action: apply, file_set: step2, expect: {exit: 0, contains: "Removed legacy"}, note: "KEY re-arm assertion - recreate is a fresh instance (no marker), both L1 and L2 must be swept"}
  - {action: external, on: lab203, ps: assert_recreate_rearmed_and_swept_both, expect: {exit: 0}}
  - {action: plan, file_set: step2, expect: {detailed_exit: 0}}
  - {action: destroy, file_set: step2, expect: {exit: 0}}
verify_ps: L1+L2 swept by the recreate, unique rule absent after final destroy, baseline covering rules intact, sshd Running
cleanup_ps: remove only recorded leftover GUID rule(s) if any remain (expected none - recreate swept both), guarded by exact DisplayName and refusal to touch the unique/baseline names; assert baseline intact
```

## Context

Issue #688 ("fix(windows_ssh_server): legacy sweep and unique-rule drift must
include interface-alias and security filters"), criterion **C3**: "Sweep
re-arm and old-port legacy behaviour documented and tested." Tier B. This is
the re-arm leg; the old-port leg is `regress-688-c3-oldport`.

Proven live PASS on LAB 203 in run `2612281405` (tested commit `5617812`,
scenario `06-c3-sticky-optout-no-rearm`, `verified_on_203: true`, no
leftovers). Documented semantics under test: `migrate_legacy_firewall_rule`
is Optional-only; null migrates (sweep on first firewall apply, marker
recorded), explicit `false` opts out **and records the sticky marker** so
retiring `false` later does not re-arm the sweep for that resource instance;
destroy honours the same marker; only destroy + recreate (fresh instance,
no marker) re-arms. Regressed behaviour: retiring the opt-out re-arms the
sweep and the update (or destroy) deletes pre-existing legacy rules the
operator explicitly opted out of sweeping — or, conversely, a dead sweep
that never runs would let L1/L2 "survive" vacuously; the final recreate leg
(counter-proof) excludes that.

## LAB SAFETY (non-negotiable)

- **Baseline covering preserved at all times.** The built-in rules
  `OpenSSH-Server-In-TCP` and `sshd` (both Enabled, Allow inbound TCP/22, Any
  interface alias, Any security principals) cover the MGMT management path
  (LAB 201 → 172.18.122.203:22) throughout and are never disabled, deleted,
  scoped or edited. A baseline probe runs before seeding and the baseline is
  re-asserted after every mutation. The seeded L1/L2 rules are extra
  duplicates on TCP/22 with the managed DisplayName; they are never the
  management path and are each swept only by the documented re-arm leg.
- Connection-safe pins in both steps: `port = 22`,
  `password_authentication`/`pubkey_authentication = true`,
  `permit_empty_passwords = false`, `strict_modes = true`,
  `service_startup = "Automatic"`, `service_state = "running"`,
  `firewall_enabled = true`. step1 adds
  `migrate_legacy_firewall_rule = false`; step2 omits it (null = migrate).
- Seed steps (`New-NetFirewallRule` without `-Name`, managed DisplayName,
  TCP/22) read-back assert the true fingerprint (Profile Any, alias Any,
  auth/encryption `NotRequired`, all principals Any, braced-GUID Name) and
  exit 1 loudly if a seed did not land. GUID Names are recorded only in
  `%TEMP%\tfacc-2612281405-688-06l1-name.txt` /
  `tfacc-2612281405-688-06l2-name.txt` on 203 (never in repo, no state
  versioned). `cleanup_ps` removes only those recorded GUIDs, guarded by
  exact DisplayName `Terraform windows_ssh_server sshd` and an explicit
  refusal to touch the unique managed rule
  (`Terraform.windows_ssh_server.sshd`) or either baseline rule. The unique
  rule is owned exclusively by `terraform destroy`. Expected cleanup
  removals: none (the recreate sweep removes L1/L2).
- Forbidden (documented, never executed): disabling/deleting/scoping either
  baseline rule, moving sshd off port 22, disabling an in-use auth method,
  pinning `listen_addresses` to loopback/one interface.
- No secret in this directory: `provider.tf` (both steps) carries only the
  lab host, username and public key path; no state is versioned.

## Steps

1. On 203, `probe_baseline` (external, exit 0), then seed L1 (external,
   exit 0; GUID recorded as `-06l1-name.txt`).
2. `terraform apply` step1 (`migrate_legacy_firewall_rule = false`) → exit 0;
   on 203 `assert_L1_survived_optout`: L1 still present, unique rule present
   Any-alias, baseline intact. (The sticky marker recording is proven by
   legs 4–6, not asserted directly.)
3. On 203, seed L2 (external, exit 0;`-06l2-name.txt`).
4. `terraform plan -detailed-exitcode` step2 → **2 containing
   `migrate_legacy_firewall_rule`** — the `false` → null transition itself
   diffs, guaranteeing the next apply is a real Update whose firewall block
   runs (without this, a no-op apply could "pass" with a dead sweep).
5. `terraform apply` step2 → exit 0; on 203
   `assert_L1_L2_survived_sticky_update`: **both L1 and L2 survive** (no
   re-arm for this instance), unique rule strict Any-alias/Any principals,
   baseline intact. `terraform plan -detailed-exitcode` step2 → 0.
6. `terraform destroy` step2 → exit 0; on 203
   `assert_L1_L2_survived_destroy`: L1+L2 still present, unique rule gone,
   baseline intact, sshd Running (destroy gate is marker-blocked too).
7. **Re-arm leg:** `terraform apply` step2 (recreate, fresh instance) →
   exit 0 containing `Removed legacy`; on 203
   `assert_recreate_rearmed_and_swept_both`: L1 and L2 both gone, unique
   rule present Any-alias, baseline intact. This proves legs 2–6 survival
   was marker-gating, not a dead sweep.
8. `terraform plan -detailed-exitcode` step2 → 0, final
   `terraform destroy` step2 → exit 0.

## verify_ps

Runs after the final destroy: L1 and L2 absent (swept by the recreate),
unique rule absent, both baseline rules Enabled TCP/22 Any-alias, sshd
Running.

## cleanup_ps

Removes only recorded GUID rule(s) still present if any remain (expected
none — the recreate swept both L1 and L2), each guarded by exact
DisplayName and never the unique/baseline names, deletes the record txt
files, then asserts baseline intact and sshd Running.
