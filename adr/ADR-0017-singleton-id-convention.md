# ADR-0017 — Singleton resource identity: MachineGuid preferred, fixed markers grandfathered

- Status: Accepted
- Date: 2027-01-02
- Amended: 2027-01-02 (#774, `windows_domain_membership` twin identity)
- Issue: #766 (coherence-audit finding, 2027-01-02)

## Context

Host-singleton resources — objects of which a Windows host has exactly one,
so the resource manages the host's single configuration in place — did not
share an ID convention. Some anchored the Terraform state ID on the host
`MachineGuid` (`HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`), others
on a fixed marker string, so equivalent singletons had different import
formats with no documented rationale. Verified inventory of the singleton
resources in `internal/provider/` (state ID as written by Read/Create, and
the CLI import argument each `ImportState` accepts):

| Resource | State ID | Import ID |
| --- | --- | --- |
| `windows_hostname` | host `MachineGuid` (`machine_id`) | the `MachineGuid` (8-4-4-4-12 hex, validated) |
| `windows_ntp` | host `MachineGuid` | any non-empty value, ignored (e.g. `current`); the live configuration is adopted and the state ID becomes the `MachineGuid` |
| `windows_pagefile` | host `MachineGuid` | any non-empty value, ignored (e.g. `current`) |
| `windows_power_plan` | host `MachineGuid` | any non-empty value, ignored (e.g. `current`) |
| `windows_timezone` | host `MachineGuid` | any non-empty value, ignored (e.g. `current`) |
| `windows_ssh_server` | fixed marker `"sshd"` | exactly `"sshd"` |
| `windows_update_settings` | fixed marker `"windows_update_settings"` | exactly `"windows_update_settings"` |

The twin data sources mirror these state IDs (`MachineGuid` for the first
five, `"sshd"` / `"windows_update_settings"` for the last two). Borderline
case found by the same inventory, outside the #766 scope and unchanged
here: `windows_domain_membership` is per-host, but its identity *is* the
managed value — the lower-cased domain DNS name, and changing `domain`
forces replacement — while its twin data source reports the `MachineGuid`.
Harmonising that pair is a separate decision (taken by the #774
amendment below: keep both, documented); non-singleton resources keep
their natural keys (name, SID, composite IDs) untouched.

## Decision

1. **Future singleton resources MUST anchor the state ID on the host
   `MachineGuid`.** It is stable across changes to the managed setting
   itself (rename, zone change, plan change, …), it is specific to one
   host — a different `MachineGuid` means a different machine, so state
   copied to another host is detected instead of silently adopting that
   host's object — and every existing singleton's winclient already reads
   it. Import should accept the `MachineGuid` (`windows_hostname` is the
   pattern: format-validated). Accepting an arbitrary non-empty placeholder
   (`current`) is a legacy convenience of `windows_ntp`, `windows_pagefile`,
   `windows_power_plan` and `windows_timezone`, grandfathered: tightening
   it to a strict GUID would break existing `terraform import … current`
   commands and import blocks for no functional gain.
2. **Fixed markers are a documented exception, grandfathered for the two
   existing resources.** `windows_ssh_server` (`"sshd"`) and
   `windows_update_settings` (`"windows_update_settings"`) keep their
   markers: changing a state ID breaks existing state and import blocks
   that reference the marker, so migration is not done opportunistically.
   A future migration requires a major-version change with dual-format
   import acceptance and a documented state migration. Any *new* fixed
   marker requires an explicit rationale in the resource's schema docs
   plus an amendment to this ADR.
3. The `id` attribute description of every singleton resource (and its
   twin data source) states its convention and rationale; this ADR is the
   canonical record of the rule for future resources.

## Consequences

- Documentation only for #766: no state ID, import format or behaviour
  changes, so existing state and import blocks keep working unchanged.
- New singleton resources follow rule 1 by default; reviewers check new
  resource specs against this ADR.
- The `windows_domain_membership` resource/data-source ID divergence
  is resolved by the #774 amendment below: both IDs are kept and
  documented, with no state, import or behaviour change.

## Amendment 2027-01-02 — `windows_domain_membership` twin identity (#774)

Decision: **keep both IDs, documented (Option A of #774).** The
resource manages membership in one specific domain, so the managed
value is the identity: the state ID is the lower-cased domain DNS
name, changing `domain` forces replacement (`RequiresReplace`), and
import takes the domain DNS name (`terraform import
windows_domain_membership.this corp.example.com`, lower-cased and
validated against the live host). The twin data source observes
*this machine's* membership state, so its identity is the host: the
state ID is the `MachineGuid`, the preferred singleton identity
(rule 1 above), also exposed as `machine_id` (the two are equal on
the data source). Both `id` descriptions now state the value, the
rationale and this cross-reference.

Backward-compatibility assessment: **no change at all.** Existing
resource state IDs and import blocks reference the domain DNS name
and keep working; existing data source consumers read `id` as the
`MachineGuid` (the versioned acceptance scenario
`test/acc/domain_membership/regress-541-credential-rotation/ds-smoke`
outputs `data.windows_domain_membership.current.id` as
`machine_id`) and keep working. Documentation-only outcome, so no
dual-format import or state migration is needed.

Alternatives considered and rejected:

- **Option B — data source ID becomes the domain/part-of-domain
  value.** Cheaper than C because data source IDs are recomputed on
  read, but rejected: the data source must also report
  workgroup-joined hosts, whose `domain` is empty, leaving no stable
  ID; a domain-derived ID would also flip when the same machine
  joins or leaves a domain, and it would silently change the value
  consumers already read as `machine_id`.
- **Option C — resource ID becomes the `MachineGuid`.** Breaking:
  existing state IDs are domain DNS names and the import ID is the
  domain DNS name, so this would break state and import blocks. Per
  rule 2 it is only acceptable at a major version with dual-format
  import acceptance and a documented state migration — and the
  managed-value-is-the-identity rationale above argues against it
  even then.

Relationship to #760: ADR-0018 covers divergent attribute *names*
between twins (`computer_distinguished_name` vs
`distinguished_name`, now aliased); this amendment covers only the
`id` *value* divergence. No attribute is renamed or removed by it.

Generalisation for future twins: an observing singleton data source
anchors on the `MachineGuid` (rule 1); a resource whose managed
value is itself the ForceNew identity may anchor on that value,
with the rationale recorded in an amendment to this ADR —
`windows_domain_membership` is the recorded instance.
