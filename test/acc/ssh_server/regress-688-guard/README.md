# regress-688-guard — Lifecycle/idempotence guard with twin data source (depends_on deferral)

## Scenario metadata (lab-runner readable; repo convention keeps it in README)

```yaml
id: regress-688-guard
source_scenario: 01-guard-lifecycle-idempotence
issue: 688
criterion: null (guard - no #688 criterion; proves harness/provider lifecycle health before the sweep/drift proofs)
category: lifecycle # create/update/update-back/repeat-apply/destroy on the connection-safe preamble
targets: [resource, datasource]
risk: guarded # strict_modes flips restart sshd via the detached path; port 22 + both auth methods pinned throughout
timeout_minutes: 30
description: >
  Create (step1, strict_modes=true, firewall_enabled=true declared) -> empty
  plan -> in-place update (step2, strict_modes=false) -> empty plan -> flip
  back (step1) -> empty plan -> repeat apply (no-op) -> empty plan -> destroy.
  Post-create external assert proves the unique rule
  Terraform.windows_ssh_server.sshd in the full strict unscoped shape on LAB
  203 (TCP/22, Any alias, NotRequired/Any principals, Any/Any addresses) and
  sshd -T StrictModes yes / port 22. The twin data source in both steps must
  read port 22 and firewall_enabled=true: its depends_on deferral (see
  Context) is what makes the first empty-plan assertion attainable.
steps:
  - {action: external, on: lab203, ps: probe_baseline, expect: {exit: 0}}
  - {action: apply, file_set: step1, expect: {exit: 0}}
  - {action: plan, file_set: step1, expect: {detailed_exit: 0}}
  - {action: external, on: lab203, ps: assert_unique_strict_after_create, expect: {exit: 0}}
  - {action: apply, file_set: step2, expect: {exit: 0}, note: "in-place update strict_modes true->false, detached restart must land"}
  - {action: plan, file_set: step2, expect: {detailed_exit: 0}}
  - {action: apply, file_set: step1, expect: {exit: 0}, note: "in-place update strict_modes false->true"}
  - {action: plan, file_set: step1, expect: {detailed_exit: 0}}
  - {action: apply, file_set: step1, expect: {exit: 0}, note: "repeat apply on converged config must be a no-op success"}
  - {action: plan, file_set: step1, expect: {detailed_exit: 0}}
  - {action: destroy, file_set: step1, expect: {exit: 0}}
  - {action: external, on: lab203, ps: assert_post_destroy_baseline_and_liveness, expect: {exit: 0}}
verify_ps: post-destroy baseline restored (unique rule absent, baseline Allow TCP/22 rules intact, sshd Running, StrictModes yes, port 22)
cleanup_ps: no seeded rules in this scenario (destroy owns the unique rule); assert baseline intact and sshd Running
```

## Context

Guard for the issue-#688 campaign (run `2612281405`) — no #688 criterion of
its own. It proves the harness and the provider lifecycle are healthy on LAB
203 (create, in-place `strict_modes` update both ways via the detached
restart, idempotent repeat apply, destroy restoring the singleton baseline)
before the sweep/drift proof scenarios (`regress-688-c1-*`, `regress-688-c2-*`,
`regress-688-c3-*`) rely on the same preamble. Proven live PASS on LAB 203 in
run `2612281405` (tested commit `5617812`, scenario
`01-guard-lifecycle-idempotence`, `verified_on_203: true`, no leftovers).

Twin data-source lesson (run `2612281405` finding F01, scenario_error, not a
provider defect): without `depends_on = [windows_ssh_server.this]` inside the
`data "windows_ssh_server" "this"` block, Terraform reads the data source
during the first plan/apply *before* the resource creates the unique rule,
so `ds_firewall_enabled` records `false` and the next plan diffs
`false -> true` on the output alone (resource already converged, plan
exit 2). Both steps therefore carry the `depends_on`, deferring the read
until after creation so the output records `true` and the first empty-plan
assertion is attainable. Do not "fix" this by inferring presence from the
baseline rules — unique-rule-by-Name presence is the contract exercised by
the C1/C2 legs.

## LAB SAFETY (non-negotiable)

- **Baseline covering preserved at all times.** The built-in rules
  `OpenSSH-Server-In-TCP` and `sshd` (both Enabled, Allow inbound TCP/22, Any
  interface alias, Any security principals) cover the MGMT management path
  (LAB 201 → 172.18.122.203:22) throughout and are never disabled, deleted,
  scoped or edited. A baseline probe (both rules Enabled/TCP-22/Any-alias,
  sshd Running, `sshd -t` clean, `sshd -T` port 22) runs before any mutation
  and the baseline is re-asserted after every mutation, including after
  destroy.
- Connection-safe pins in both steps: `port = 22`,
  `password_authentication`/`pubkey_authentication = true`,
  `permit_empty_passwords = false`, `service_startup = "Automatic"`,
  `service_state = "running"`, `firewall_enabled = true` declared explicitly
  (the #688 condition for the strict-shape diff/repair to materialise). The
  only lever that moves is `strict_modes` (step1 `true`, step2 `false`) —
  a transport-safe flip whose restart rides the provider detached path and
  is proven landed by the following empty plans on fresh SSH connections.
- `depends_on = [windows_ssh_server.this]` on the twin data source in both
  steps (see Context): required for the first `ds_firewall_enabled = true`
  recording and the attainable first empty plan. The data source is
  read-only and creates nothing.
- No seeded/foreign rules in this scenario: the unique rule is created and
  removed solely by apply/destroy, so `cleanup_ps` removes nothing. No
  `tfacc-*` Windows object is created (singleton `sshd`).
- Forbidden (documented, never executed): disabling/deleting/scoping either
  baseline rule, moving sshd off port 22, disabling an in-use auth method,
  pinning `listen_addresses` to loopback/one interface.
- No secret in this directory: `provider.tf` (both steps) carries only the
  lab host, username and public key path; no state is versioned.

## Steps

1. On 203, `probe_baseline` (external, exit 0): both baseline rules Enabled,
   TCP/22, Any alias; sshd Running; `sshd -t` clean; `sshd -T` port 22.
2. `terraform apply` step1 → exit 0 (unique rule created; data source read
   deferred by `depends_on`, outputs `ds_firewall_enabled = true`,
   `ds_port = 22`); `terraform plan -detailed-exitcode` step1 → 0.
3. On 203, `assert_unique_strict_after_create` (external, exit 0): unique
   rule present Enabled, Profile Any, inbound Allow, port filter
   TCP/22/Any, alias Any, auth/encryption `NotRequired`, all principals Any,
   addresses Any/Any; `sshd -T` StrictModes yes, port 22.
4. `terraform apply` step2 (`strict_modes` true → false, in-place) → exit 0,
   `terraform plan -detailed-exitcode` step2 → 0.
5. `terraform apply` step1 (flip back) → exit 0, plan → 0; repeat
   `terraform apply` step1 on the converged config → exit 0 no-op
   (`0 added, 0 changed, 0 destroyed`), plan → 0.
6. `terraform destroy` step1 → exit 0; on 203
   `assert_post_destroy_baseline_and_liveness`: unique rule gone, baseline
   rules intact, sshd Running, `sshd -T` port 22 with pubkey+password yes
   (the fresh SSH session running this assert is itself the liveness proof).

## verify_ps

Post-destroy baseline restored: unique rule absent, both baseline rules
Enabled TCP/22 Any-alias, sshd Running, `sshd -t` clean, StrictModes yes
(destroy restores the default), port 22.

## cleanup_ps

No seeded rules in this guard scenario (destroy owns the unique rule):
asserts baseline intact and sshd Running only.
