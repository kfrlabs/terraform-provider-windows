# ADR-0018 — Twin resource/data-source attribute naming

- Status: Accepted
- Date: 2027-01-02
- Issue: #760 (2027-01-02 coherence audit)
- Relates to: ADR-0009 (twin type names and file conventions)

## Context

The 2027-01-02 coherence audit found twin resources and data sources
exposing the same concept under divergent attribute names. Consumers had
to learn two vocabularies for one concept depending on whether they used
the resource or its data source twin, which makes configurations harder
to transfer between the two and increases the risk of confusion when
reading plans.

## Decision

**Convention (for all future twins): for the same concept, the resource
attribute name equals the data source attribute name.**

For pre-existing divergent pairs, the primary names are kept unchanged
(no breaking change in this release) and each twin gains a Computed
alias attribute under the other twin's name, always carrying exactly the
same value as the primary attribute on that side. Harmonising the
primary names themselves (removing the old names or demoting them to
aliases) is deferred to the next major version.

Grandfathered divergent pairs (alias mapping resource name -> data
source name):

| Resource attribute | Data source attribute | Alias added |
|---|---|---|
| `windows_iis_binding.certificate_thumbprint` | `windows_iis_binding.certificate_hash` | `certificate_hash` (Computed) on the resource; `certificate_thumbprint` (Computed) on the data source |
| `windows_local_group_member.group` | `windows_local_group_member.group_name` | `group_name` (Computed) on the resource; `group` (Computed) on the data source |
| `windows_local_group_member.member` | `windows_local_group_member.member_name` | `member` (Computed) on the data source. The resource already had `member_name`, but see the value note below |
| `windows_domain_membership.computer_distinguished_name` | `windows_domain_membership.distinguished_name` | `distinguished_name` (Computed) on the resource; `computer_distinguished_name` (Computed) on the data source |
| `windows_power_plan.plan_name` / `plan_guid` | `windows_power_plan.plan_name` / `plan_guid` | None needed: the top-level names already match on both twins |

Value semantics that the aliases preserve exactly (documented here so
the mapping is not misread as value-identical across twins in every
case):

- `windows_local_group_member`: the resource `member` is the
  as-supplied identity, and the resource `member_name` is the canonical
  Windows-reported name. The data source `member_name` is a Required
  lookup key echoed back as written, and the new data source `member`
  alias copies that echoed value exactly. So `member` matches across
  twins when a configuration is transferred verbatim, while
  `member_name` keeps its pre-existing per-side meaning (canonical on
  the resource, echoed lookup key on the data source).
- `windows_iis_binding`: the resource alias copies the projected
  `certificate_thumbprint` state value verbatim (null when no
  certificate is bound, configured spelling while it matches, observed
  canonical thumbprint on drift, explicit `""` detach spelling
  preserved). The data source alias copies `certificate_hash` verbatim
  (empty string when no certificate is bound).
- `windows_domain_membership`: the resource alias copies
  `computer_distinguished_name` verbatim (null until first observed);
  the data source alias copies `distinguished_name` verbatim (empty
  string when not domain-joined).

### Intentionally divergent, with rationale

- `windows_power_plan` nested `plans` element keys (`guid`, `name`,
  `is_active`) on the data source have no resource counterpart: the
  resource manages only the active plan and has no plan inventory list.
  The keys are element-scoped (they sit inside each inventory element,
  where `guid`/`name` read naturally), while the top-level active-plan
  attributes already use the identical `plan_guid`/`plan_name` names on
  both twins. Adding top-level `guid`/`name` attributes to the resource
  would duplicate `plan_guid`/`plan_name` on the same resource under
  generic names, one of which (`name`) invites confusion with a
  settable plan name — plan names are localised and never accepted as
  input. The divergence is therefore kept and documented in both
  schemas.
- `create_parents` (`windows_file`, `windows_powershell_profile`
  resources) vs `create_parent_directories` (`windows_directory`
  resource): these are sibling resources managing different objects,
  not a twin resource/data-source pair, and both attributes are
  Optional+Computed inputs with a `true` default, not Computed outputs.
  A Computed-only alias would be unsettable in configuration and could
  not transfer a configuration block between resources; a second
  Optional input alias would need both-set/neither-set conflict and
  defaulting semantics plus state-migration handling for a defaulted
  boolean — a behaviour change disproportionate to a naming cleanup.
  Both names are kept, with this rationale recorded, until the primary
  harmonisation at the next major version. (The `windows_file` data
  source prose that named this attribute `create_parent_directories`
  was corrected to `create_parents` as part of #760.)

## Consequences

- Existing configurations, state and imports are untouched: no
  attribute was removed, renamed, retyped or given new validation.
  The new attributes are Computed-only (never configurable, never
  Sensitive/WriteOnly inputs), populated on every Create/Read/Update/
  Import path from the primary attribute's value, so plans gain no new
  diffs beyond the usual known-after-apply for a new computed value.
- Documentation for each affected twin now names the alias and its
  primary, and the schemas of `windows_power_plan` (both twins) state
  the twin-naming situation explicitly.
- At the next major version, the grandfathered primary names above are
  the candidates for harmonisation; the aliases added here are the
  names that survive under the convention.
