# Regression F04-cycle2 — negative timeout plans cleanly instead of failing validation

## Bug

Run `2612252011` (cycle 2), scenario 07 `step_timeout_negative`:
`timeouts = { create = "-5m" }` plans with detailed-exitcode 2
("Plan: 1 to add") and no diagnostic. Go `time.ParseDuration` accepts
negative durations, and the framework-timeouts attribute validator
(`timeouts.Attributes(ctx, dmTimeoutsOpts)`,
`internal/provider/resource_windows_domain_membership.go` line 307)
only rejects unparsable values (banana/empty correctly exit 1 — see
findings F06 there on the scenario regex). Nothing adds the positivity
check that the provider already applies to its own provider-level
`timeout` attribute (`timeoutDurationValidator`,
`internal/provider/timeout_validator.go`, issue #350). Every resource
in this provider exposes `timeouts` the same way, so the gap is
provider-wide; this regression is versioned under domain_membership
where it was observed live.

Runtime effect if applied (code inspection; the scenario is plan-only
and must stay plan-only): Create parses "-5m" successfully (resource
lines 408-413) and wraps the operation in
`context.WithTimeout(ctx, -5m)` — an already-expired context — so the
join would die immediately with a timeout/cancelled diagnostic instead
of a clear plan-time "must be positive" error. Fail-closed (no remote
mutation before the dial), hence low severity. See
`work/acc/domain_membership/2612252011/findings.yaml` F04 (cycle-2-local
id) and `repro/F04/` there.

## Steps (LAB 201, standard provider block, dev override binary; plan only)

1. `terraform init -input=false -no-color` — expected exit 0.
2. `terraform plan -input=false -no-color -detailed-exitcode` — expected
   AFTER FIX: exit 1 with a diagnostic stating the timeout must be a
   positive duration (name the `timeouts.create` attribute; do not echo
   anything beyond the configured value the user typed).
   BEFORE FIX: exit 2, `create = "-5m"` planned, "Plan: 1 to add"
   (the bug signature).
3. Do NOT apply this configuration in any case. `terraform destroy`
   on the still-empty state with this same invalid config will also
   fail validation (framework validates config on destroy — cycle-2
   findings F05); destroy with any other valid/absent config, or just
   discard the folder state.

Variants the fix should also cover (same mechanism; verify by plan
only): `read`/`update`/`delete = "-5m"` on the resource and
`read = "-5m"` on the `windows_domain_membership` data source
(`dstimeouts.Attributes(ctx)`,
`internal/provider/datasource_windows_domain_membership.go` line 136).
Zero duration (`"0s"`) is non-positive and should fail the same way.

Unit-level expectation for the fix: a validator (or runtime guard in
each operation that parses the timeout) rejects `d <= 0` with a clear
message, mirroring `timeoutDurationValidator` semantics, while valid
positives ("1s", "24h", omitted) keep planning cleanly — scenario 07
legs `step_timeout_1s`/`step_timeout_24h` in run 2612252011 observed
exactly that acceptance side.
