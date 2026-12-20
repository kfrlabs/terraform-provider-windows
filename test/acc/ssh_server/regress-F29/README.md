# regress-F29 — Omitting previously-set lists must plan empty (null-preserve)

## Scenario metadata (lab-runner readable; repo convention keeps it in README)

```yaml
id: regress-F29
category: inputs # plan semantics: Optional+Computed set->omit transition
targets: [resource]
risk: guarded # connection-safe pins; list values inside sshd defaults + Go client set
timeout_minutes: 30
description: >
  Step1 sets the five gap-4 lists (kex_algorithms, ciphers, macs,
  host_key_algorithms, subsystems=[sftp]) on the connection-safe
  preamble: apply exit 0, follow-up plan empty. Step2 is the identical
  preamble with every list omitted (null = preserve): the plan MUST be
  detailed-exitcode 0 with no changes. Regressed behavior (@5585aaa):
  step2 plan exits 2 showing every omitted Optional+Computed attribute
  as -> (known after apply). Destroy restores the baseline config.
steps:
  - {action: apply, file_set: step1, expect: {exit: 0}}
  - {action: plan, file_set: step1, expect: {detailed_exit: 0}}
  - {action: plan, file_set: step2, expect: {detailed_exit: 0}, note: "KEY assertion (F29)"}
  - {action: apply, file_set: step2, expect: {exit: 0}, note: "null-preserve apply must be a no-op (no restart on hash-equal config)"}
  - {action: plan, file_set: step2, expect: {detailed_exit: 0}}
  - {action: destroy, file_set: step2, expect: {exit: 0}}
verify_ps: post-destroy baseline restored (no gap-4 directive lines in globals, unmanaged Match tail intact, sshd Running/Automatic, sshd -t 0); host-key fingerprints unchanged vs pre-run capture (this scenario never rotates keys)
cleanup_ps: none in-scenario; destroy owns baseline restoration
```

## Context

Finding F29 (campaign RUN `2612200151`, scenario
`05-gap4-null-empty-transitions`, commit `5585aaa`): step1 (lists set)
applied and planned empty; step2 (same preamble, lists omitted) planned
`TF_EXIT=2` with `[list] -> (known after apply)` for
ciphers/host_key_algorithms/kex_algorithms/macs/subsystems and the same
for never-set scalars (address_family, log_level, protocol,
max_auth_tries, login_grace_time, client_alive_*) and computed
config_hash/host_key_fingerprints. Documented contract violated:
"Null plan preserves file presence" (docs/resources/ssh_server.md).

Root cause (triage): no `UseStateForUnknown` plan modifier on any
Optional+Computed attribute of `windows_ssh_server`
(internal/provider/resource_windows_ssh_server.go schema; only the
computed-only `id` carries one). On a config-changing transition that
removes a previously-set attribute, the framework keeps the planned
value unknown for every null-config Optional+Computed attribute.
Apply-level preservation already works (null/unknown -> nil winclient
input -> file untouched); the defect is plan-level.

Final fix contract (findings.yaml F29, Attempts 1-3 as shipped):

- Attempt 1: per-type `UseStateForUnknown()` on every Optional+Computed
  attribute, including nested `host_keys.bits`/`host_keys.path`. The
  computed-only trio (`config_hash` / `host_key_fingerprints` /
  `authorized_keys_paths`, F12) and nested `host_keys.fingerprint` /
  `host_keys.public_key` stay modifier-free.
- Attempt 2 live lesson: Attempt 1 alone is insufficient. With a prior
  `subsystems` value, Terraform core's ProposedNew trips on the
  NestedType (omitted config + prior Required fields) and the framework
  then marks every computed attribute with null config unknown —
  including the trio — producing a perpetual exit-2 plan. The fix is
  ONE resource-level `ModifyPlan` (not trio attribute modifiers) that
  rescues the trio from prior state if and only if every non-trio,
  non-`timeouts`, non-`id` field plans Equal to state (an unknown
  planned value counts as changed, so no rescue). Create (null state)
  and destroy (null plan) are no-ops. F12-safe: on any real change the
  trio stays unknown and apply returns fresh values freely.
- Attempt 3 (reviewer-driven): `ModifyPlan` is `host_keys`-aware. It
  compares `host_keys` elements on `(type, bits, path)` only, so a
  declared-`host_keys` repeat (bits/path omitted, nested
  fingerprint/public_key unknown) still restores those computed nested
  fields and the trio from state. On a cross-type retype/reorder at the
  same index it resets the copied `bits`/`path` back to unknown — only
  when the config value is null/unknown (omitted), never a known config
  value — so per-type defaults apply instead of a copied value from a
  different key type.

This scenario is the live guard: it fails at the step2 plan on the
regressed code and must pass detailed-exitcode 0 after the fix. The
step2 expectation stands unchanged; only the fix description above was
revised to the final contract.

Seed provenance:
`work/acc/ssh_server/2612200151/repro/F29` (minimal two-step config
copied from the campaign fixtures). This is the versioned form.

## Hard safety

- Connection-safe pins in both steps: port 22, password+pubkey auth on,
  permit_empty_passwords=false, strict_modes=true, service
  Automatic/running, firewall managed. The only lever is omission of
  the five lists.
- All step1 list values are inside sshd built-in defaults AND the Go
  SSH client's supported set (host_key_algorithms includes
  rsa-sha2-512 + ssh-ed25519), so neither apply can sever transport.
- No host_keys/token in either step: no key generation or rotation;
  fingerprints must be unchanged end-to-end (asserted in verify).
- No secrets in `.tf` files (lab key path only, see provider.tf).
  This singleton resource creates no nameable objects, so there is no
  object-name prefix to parameterize; state is per-scenario isolated
  by the runner's fresh LAB_DIR workspace.

## Steps

1. Capture host-key fingerprints on 203 (read-only) for the final
   unchanged assertion.
2. `apply` step1 — exit 0 (restart-triggering; provider F23-verified).
3. `plan -detailed-exitcode` step1 — 0 (empty at the set config).
4. Swap config to step2.
5. `plan -detailed-exitcode` step2 — **must be 0**. Exit 2 with
   `(known after apply)` diffs = F29 regression, fail the run.
   (Optional before-step5 diagnostic: external verify that all five
   step1 lines are still present exactly once in sshd_config globals
   and `sshd -t` exits 0 — preservation at file level.)
6. `apply` step2 — exit 0 no-op (`No changes`; hash-equal, so no
   restart expected), then `plan -detailed-exitcode` step2 — 0.
7. `destroy` step2 — exit 0, then verify_ps: baseline config restored
   (legacy defaults, no KexAlgorithms/Ciphers/MACs/HostKeyAlgorithms/
   Subsystem/HostKey lines in globals), unmanaged Match tail intact,
   sshd Running/Automatic, `sshd -t` 0, fingerprints == capture.

## Expected outcome

- Regressed code (@5585aaa): step 5 exits 2 — scenario FAIL (F29).
- Fixed code: steps 2-7 all exit 0 / detailed-exitcode 0; step2 is a
  pure no-op plan and apply, proving null-preserve at plan level.

Live-proven scope (RUN `2612200151` Attempt-3 rerun, 6/6 legs pass):
this scenario's step2 plan 0 / no-op apply (restart delta 0) / second
plan 0; scenario 05 full (set->omit, `[]`-strip, restore); declared
`host_keys` (bits/path omitted) zero-regeneration with
`subsystems`-omit plan 0 twice; `host_keys` reorder with no
phantom-bits error; scenario 03 control (plain-list omission still
plan 0); scenario 04 with F34-corrected verify. Declared-`host_keys`
and reorder shapes remain WORK_DIR campaign evidence only — they are
deliberately not steps of this versioned scenario.

Not live-proven (unit-pinned only): `match_blocks` live omission, a
lone `rsa`->`ecdsa` retype apply, and a token-removal (`host_key_
regenerate_on_change` set->omit) live leg. Do not read this scenario's
pass as covering those shapes live.
