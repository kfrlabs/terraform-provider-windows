# ADR-0017 — Singleton resource identity: MachineGuid preferred, fixed markers grandfathered

- Status: Accepted
- Date: 2027-01-02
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
Harmonising that pair is a separate decision; non-singleton resources keep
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
  remains recorded here as a known, separate follow-up.
