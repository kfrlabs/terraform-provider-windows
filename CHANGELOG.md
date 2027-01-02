# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Added

- Twin attribute aliases (#760, ADR-0018): resources and data sources
  that named the same concept differently now also expose the twin's
  name as a Computed alias carrying exactly the primary attribute's
  value — `certificate_hash` on `windows_iis_binding` (resource) and
  `certificate_thumbprint` on its data source; `group_name` on
  `windows_local_group_member` (resource) and `group`/`member` on its
  data source; `distinguished_name` on `windows_domain_membership`
  (resource) and `computer_distinguished_name` on its data source.
  `windows_power_plan` already uses `plan_name`/`plan_guid` on both
  twins, so no alias was needed there (documented in ADR-0018), and
  `create_parents` vs `create_parent_directories` is kept with a
  recorded rationale. ADR-0018 also writes the convention for future
  twins: for the same concept, the resource attribute name equals the
  data source attribute name, with primaries harmonised at the next
  major version. No existing attribute was removed or renamed.

### Fixed

- Diagnostic titles (#764): a single title convention is documented
  in `internal/provider/diag_titles.go` and enforced by
  `TestDiagTitles764_ConventionEnforced`; the migrated families build
  titles through the shared `operationFailedTitle` /
  `operationFailedTitleWithReason` / `addProviderNotConfiguredDiag`
  helpers, used by both resources and data sources — operation
  failures are titled
  `<Operation> windows_<resource> failed` (optional `: <reason>`
  suffix), every title starts with an uppercase letter, and a missing
  provider client is always `Provider not configured`. The divergent
  formats from the coherence audit are migrated: `Read windows_X data
  source failed` and `Read windows_X %q failed` read titles, the
  noun-first `File`/`Registry key`/`Registry value`/`ACL`/`SMB share`
  helper titles, the lowercase `windows_X …` operation titles
  (powershell_module, powershell_profile, winget_package,
  legacy_package, scheduled_task, dsc_resource), `no lookup key
  configured`, `https needs a certificate`, and the
  `windows_<r> client is not configured` variants of capability,
  powershell_module and powershell_profile (resource and data
  source). `TestDiagTitles764_ConventionEnforced` scans the provider
  package and fails on any new non-conforming title. Title wording
  only — no behaviour, attribute or state change.
- Documentation pages (#767): every resource and data source page now
  carries a non-empty Registry `subcategory` instead of `""`, so the
  Terraform Registry can group the 95 pages by theme. The mapping lives
  in the fallback tfplugindocs templates (`templates/resources.md.tmpl`,
  `templates/data-sources.md.tmpl`) over a fixed six-category taxonomy
  (Active Directory, IIS, Storage, Networking, Security, System); a
  resource and its twin data source share the same subcategory. Docs
  were regenerated with `make docs` (subcategory lines only, no content
  change) and `TestDocsSubcategories` guards against empty, off-taxonomy
  or twin-mismatched subcategories.

- `windows_file` / `windows_powershell_profile` (#761):
  `content_wo_version` now rejects an empty string
  (`LengthAtLeast(1)`). It remains a free-form string token — unlike
  the validated `Int64` counters used by the other `*_wo_version`
  attributes in this provider — so existing tokens such as `"1"` or
  `"v1"` keep working unchanged; alignment on an `Int64` counter is
  planned for the next major version (or via a new attribute) and is
  documented on both resources. No configuration is silently broken
  by this change beyond rejecting the previously-accepted empty
  token.
- `windows_scheduled_task` data source (#763): the nested `actions`,
  `triggers` and `settings` attributes now carry the same descriptions
  as the twin resource, so the generated data source documentation no
  longer shows blank description rows. A schema test guards against
  attributes without descriptions for this data source. Descriptions
  only — no behaviour, attribute name, type or validation change.
- `windows_iis_binding` data source (#762): the nine attribute
  descriptions were in unaccented French, the only non-English
  descriptions in the provider; they are now in English (matching the
  `windows_iis_binding` resource wording) and `docs/data-sources/iis_binding.md`
  was regenerated with `make docs`. Documentation only, no behaviour change.
- Singleton ID conventions (#766): the `id` descriptions of
  `windows_hostname`, `windows_ntp`, `windows_pagefile`,
  `windows_power_plan` and `windows_timezone` now state that the host
  `MachineGuid` is the preferred singleton identity and why (stable
  across managed-setting changes, specific to one host), and those of
  `windows_ssh_server` (`"sshd"`) and `windows_update_settings`
  (`"windows_update_settings"`) state that their fixed markers are kept
  for backward compatibility as documented grandfathered exceptions.
  ADR-0017 records the model future singleton resources must follow.
  The twin data source descriptions mirror this. Descriptions and docs
  only — no ID, import or behaviour change, so existing state and
  import blocks keep working unchanged.
- `windows_domain_membership` twin IDs (#774): the resource/data
  source `id` divergence is decided and documented — the resource
  keeps the lower-cased domain DNS name as its ID (it manages
  membership in one specific domain; `domain` forces replacement
  and import takes the domain DNS name), while the data source
  keeps the host `MachineGuid` (it observes this machine's
  membership state, including workgroup hosts with no domain).
  Both `id` descriptions now state the value, the rationale and the
  twin/ADR cross-reference; ADR-0017 records the decision, the
  rejected harmonisations and the backward-compatibility assessment
  (no ID, import or behaviour change). Distinct from the #760
  attribute-name divergence (ADR-0018); no attribute renamed.

## [0.8.0] - 2027-01-02

### Added

- Active Directory foundation (#531, ADR-0015): an optional
  `active_directory` provider block (`server`, `username`,
  `password`) with `WINDOWS_AD_SERVER` / `WINDOWS_AD_USERNAME` /
  `WINDOWS_AD_PASSWORD` environment fallbacks (explicit block
  values win, including explicit empty values), plus the shared
  winclient AD prelude every future `windows_ad_*` resource builds
  on: one-shot Windows PowerShell 5.1 execution, RSAT
  `ActiveDirectory` module check (`module_missing` typed error),
  stdin-streamed service credential (`-Credential`) and pinned
  `-Server` splatted onto every cmdlet, and a shared error
  taxonomy (`not_found`, `already_exists`, `permission_denied`,
  `server_unreachable`, `authentication_failed`, `invalid_input`,
  `module_missing`, `unknown`). This foundation is the shared
  prelude for the `windows_ad_*` resources; `windows_ad_user` is
  the first of them to ship on it. The
  second hop is required when the SSH target is a member server:
  a public-key SSH session carries no network credentials, so
  without this block AD cmdlets only work when the SSH target is
  itself a domain controller.

### Resources

#### Added

- `windows_ad_organizational_unit` resource: manages an Active
  Directory organizational unit via the RSAT ActiveDirectory module
  in Windows PowerShell 5.1 (ADR-0015) — `name`, parent `path`
  (domain root when omitted), description, display name, managed-by
  DN, address attributes, and `protected_from_accidental_deletion`
  (default true). Nothing forces replacement: a name change renames
  in place, a path change moves in place (briefly lifting then
  restoring accidental-deletion protection on a protected OU), and
  emptying a plain-string attribute clears it. Destroying a
  protected or non-empty OU fails with a typed, actionable error —
  the provider never deletes recursively. The Terraform ID is the
  objectGUID, stable across rename/move; import by objectGUID or DN.

- `windows_ad_user` resource: manages an Active Directory user object
  via the RSAT ActiveDirectory module in Windows PowerShell 5.1
  (ADR-0015) — identity (`name`, `sam_account_name`, UPN, `path`),
  account flags, organization/contact/address/profile attributes,
  account expiry and logon workstations, with a WriteOnly `password_wo`
  rotated by `password_wo_version`. The Terraform ID is the objectGUID,
  stable across rename/move; import by objectGUID, DN or
  sAMAccountName.
- `windows_ad_group` resource (#533): manages an Active Directory group
  object via the RSAT ActiveDirectory module in Windows PowerShell 5.1
  (ADR-0015) — `name`, `scope`, `category`, `sam_account_name`, `path`,
  `description`, `display_name`, `home_page` and `managed_by` (DN/GUID/
  SID/sAMAccountName, resolved in the update diff). Nothing forces
  replacement: rename/move/set apply in place and a refused scope
  conversion is a typed error (replacement would change the SID). The
  Terraform ID is the objectGUID, stable across rename/move; import by
  objectGUID, DN, sAMAccountName or SID. Group membership is not managed
  (future #535).

- `windows_ad_group_membership` resource: manages the complete list of
  direct members of one Active Directory group authoritatively via the
  RSAT ActiveDirectory module in Windows PowerShell 5.1 (ADR-0015) —
  `group` (DN/objectGUID/SID/sAMAccountName, ForceNew) and the
  authoritative `members` set (empty set empties the group). The group
  object itself is never touched; destroying the resource (or replacing
  it onto another group) empties the managed group's members. Creating
  it for a group that already has members fails with a `group_not_empty`
  error carrying a `terraform import` hint. The Terraform ID is the
  group objectGUID; import by objectGUID, DN, sAMAccountName or SID.

### Data Sources

#### Added

- `windows_ad_organizational_unit` data source: reads an existing
  Active Directory organizational unit by `distinguished_name` or
  `object_guid` (exactly one required) without managing the object,
  exposing the same attributes as the resource; the Terraform ID is
  the objectGUID.

- `windows_ad_user` data source: reads an existing Active Directory
  user by `sam_account_name`, `distinguished_name` or `object_guid`
  (exactly one required) without managing the object, exposing the
  same non-secret attributes as the resource; the Terraform ID is
  the objectGUID.
- `windows_ad_group` data source (#533): reads an existing Active
  Directory group by `sam_account_name`, `distinguished_name` or
  `object_guid` (exactly one required) without managing the object,
  exposing the same attributes as the resource; the Terraform ID is
  the objectGUID. Group membership is not exposed (future #535).
- `windows_ad_group_membership` data source: reads the current direct
  members of an existing Active Directory group by `group`
  (distinguished name, objectGUID, SID or sAMAccountName) without
  managing them; `members` are the observed direct members in
  canonical DN form (empty for a group with no direct members), the
  Terraform ID is the group objectGUID, and a missing group is a
  `not_found` error. Reading changes nothing in AD.

### Fixed

- `windows_domain_membership` (#646): `ou_path` is now declarative
  instead of create-only: it is read back on every refresh as the
  parent DN of the computer account, and changing it moves the
  computer account in place (`Move-ADObject`, no unjoin/rejoin, no
  reboot) using the join credential (including `password_wo`) or the
  provider `active_directory` settings. `server` no longer forces
  replacement (it is an execution means only: the `Add-Computer
  -Server` value at join and a fallback `-Server` pin for the move);
  only `domain` still forces replacement. DN respellings that denote
  the same DN (value case, spacing, escaped vs unescaped specials)
  plan empty, and invalid DNs are rejected at plan time. **State
  migration:** on the first refresh after upgrading, `ou_path` is
  replaced by the observed parent DN; if the previously declared
  value disagrees, the next plan proposes an in-place move (not a
  replacement), so review that plan before applying. Reading/moving
  the account needs the RSAT `ActiveDirectory` module on the host:
  when it (or DC access/the read credential) is unavailable, refresh
  fails with a typed diagnostic (`ad_module_missing`, `ad_unavailable`,
  `computer_account_not_found`; `move_access_denied` on move) instead
  of silently keeping the declared value. Hosts that are not
  domain-joined are unaffected. The resource gains the computed
  `computer_distinguished_name`, and the twin data source gains
  `distinguished_name`/`ou_path` (empty on workgroup hosts).
- `windows_local_user` / `windows_local_group_member` (#645): deleting or
  disabling a user, or removing a member from the Administrators group
  (`S-1-5-32-544`), is now refused fail-closed with `last_administrator`
  when the account is the sole remaining enabled local administrator —
  only Administrators members resolving via `Get-LocalUser -SID` to an
  enabled local account count (the built-in Administrator counts when
  enabled; domain, AzureAD/MicrosoftAccount and nested-group principals
  are never counted, and membership that cannot be enumerated refuses
  fail-closed). Both resources gain `unsafe_allow_last_admin_removal`
  (default `false`) to bypass the guard explicitly; it does not bypass
  the existing built-in-account destroy refusal on `windows_local_user`.
- `windows_winget_package` (#644): an exit-0 `winget list` whose output
  parses to no row, or to a row whose version is still empty (or
  ellipsis-truncated) after the `winget export` fallback, now fails closed
  with an `unknown` error carrying a bounded snippet (first five non-empty
  lines, 500 characters) of the list output instead of returning a phantom
  state with an empty `installed_version`. The failure surfaces on every
  path that re-reads state (refresh, create/update read-back and the
  uninstall verify-absence re-read, which retains the resource in state),
  while `NO_APPLICATIONS_FOUND` remains the only not-installed signal and
  the availability probe still degrades to an empty `available_version`.
  No configuration change is required.
- `windows_volume` (#643): importing a protected volume (boot/system —
  including the volume on drive `C:` — EFI, MSR, recovery, active-pagefile
  or crash-dump placement, or a volume whose hosting partition/disk cannot
  be determined, fail closed) is now refused with `protected_storage` and
  leaves no state entry, for every lookup coordinate (drive letter,
  `unique_id`, `file_system_label`). Plain refresh (Read) of a protected volume imported before
  this refusal stays readable by design, so such a pre-existing entry can
  still be destroyed gracefully (Delete is state-only) instead of bricking
  every plan until manual state surgery; mutating it remains refused —
  format and label fail with `protected_storage` host-side. **Breaking
  change for data-source consumers:** the twin `windows_volume` data source
  shares the resource's Lookup, so reading a protected volume through it
  (for example `data "windows_volume"` with `drive_letter = "C"`, which
  earlier releases allowed) now fails with `protected_storage`;
  configurations reading system-volume info that way must remove that
  lookup — there is no supported way to read protected-storage volume info
  through `windows_volume` anymore. Mirroring the existing label path, a
  volume whose hosting partition/disk placement cannot be determined also
  fails closed with `protected_storage` rather than being adopted or read
  on a guess, which can refuse legitimate volumes on hosts where that
  resolution transiently fails (for example some Storage Spaces or
  clustered placements); `windows_disk` and `windows_partition` data
  sources already refuse protected storage the same way.
- `windows_ntp` (#642): `reliable` stays optional+computed, but
  when it is not configured the host `AnnounceFlags` value is now
  left untouched on apply instead of being rewritten to the mapped
  10 (or 5) derived from the observed bool — a custom DWORD such
  as 13 (e.g. set by Group Policy or an administrator) now survives
  unrelated updates. Configuring `reliable` still writes 5 (`true`)
  or 10 (`false`) when an apply actually runs — if the plan is
  empty (e.g. `reliable = false` already matches the derived
  state for a custom value such as 13), the custom value stays
  until another attribute changes or `reliable` is toggled. The
  new computed-only `announce_flags` attribute reports the raw
  observed DWORD, and a custom value outside 5/10 surfaces a
  warning diagnostic at `announce_flags` on every refresh while
  the value is custom (while `reliable` reports false, since it
  is derived as `AnnounceFlags == 5`).
- `windows_partition` (#641): `gpt_type`/`mbr_type` state now
  records the type observed on the host (canonical GUID / `0x..`
  byte) on refresh, update and import — and on create when the
  type is unset in configuration — instead of preserving only the
  configured spelling. Importing a partition, or omitting the
  type, now lands the observed type in state with no diff. When
  a type is configured and the host type was changed out of
  band to a non-protected type, the refresh surfaces the drift
  and the next plan proposes a ForceNew replacement: review
  that plan carefully before applying, as replacement destroys
  and recreates the partition. An out-of-band change to a
  protected type (EFI system, MSR or recovery GUID, or MBR
  `0x27`) instead fails the refresh itself with a
  `protected_storage` read error — Read refuses protected
  partitions host-side before projecting their type, so no
  replacement is planned for that drift until the type is
  changed back out of band. The twin `windows_partition` data
  source likewise now returns the documented canonical spellings
  (it previously returned the raw host spelling, e.g.
  `mbr_type = "7"` instead of `"0x07"`), so consumers comparing
  data-source outputs against raw host spellings should update
  their comparisons.
  Configured aliases (`basic_data`, `IFS`, ...) are unchanged
  and converge with no diff.
- `windows_scheduled_task` (#640): `path` segments now reject the
  Windows-reserved characters `\ / : * ? " < > |` at plan time, and
  the twin data source gains the same `path` and `name` validators
  as the resource. Previously a segment such as `\Custom*\` passed
  validation and reached the ScheduledTasks cmdlets, which treat
  `*` and `?` in `-TaskPath`/`-TaskName` as wildcard patterns rather
  than literal characters, so a lookup could match an unrelated
  folder or task. The same reserved-character check now guards
  `terraform import` IDs (which bypass schema validators) and, as
  defence in depth, the winclient Read/Create/Update/Delete/
  ImportByID entry points, before any PowerShell script runs.
  One tightening for the data source: an explicit `path = ""` now
  fails plan validation instead of coercing to `"\"`, while omitting
  `path` or using `"\"` is unchanged. Other valid inputs are
  unchanged — the root path `\`, nested folders,
  and names/segments with spaces, dots or Unicode still validate,
  and a real Task Scheduler folder or task name cannot contain
  these characters, so no existing host object is affected.
- `windows_service`, `windows_scheduled_task` (#639): a configured
  `name` whose casing differs only by case from the prior state
  spelling (and, for `windows_scheduled_task`, a `path` differing
  only by case) no longer forces replacement. `id` keeps the
  canonical host casing, while `name` and `path` preserve the
  configured/state spelling when they match the host values
  case-insensitively, and a case-only spelling change folds back
  to the state spelling at plan time when nothing else changes
  (mirrors `windows_capability` / `windows_feature`, #549).
  Existing state converges on the next apply without recreation.
- `windows_dsc_resource` (#638): heuristic-only secret-name hits in
  `current_state_json` are now placeholder-redacted
  (`<redacted:sha256:<hex>>` of the canonical JSON value) instead of
  deleted, so a changed host value still surfaces as drift (for example
  a non-secret `TokenEndpoint`) without leaking the value. True secrets
  are unchanged: write-only `properties_wo*` values and
  PSCredential-typed properties remain fully removed with no
  placeholder, as do other top-level secret-sounding types (#689).
- `windows_registry_value` (#637): import and the data source now
  apply the same registry path and hive validation as resource
  configuration. `terraform import` rejects IDs whose hive is not
  uppercase (a lowercase hive is no longer silently upper-cased),
  whose path includes the hive prefix or an empty, whitespace-only,
  `.` or `..` segment, or whose value name contains a NUL byte,
  with the same diagnostics configuration produces; valid IDs —
  including the trailing-backslash Default-value form — import as
  before. The data source `path` attribute is likewise validated
  with the shared path validator at plan time (leading/trailing
  backslash, hive prefix and traversal segments included) instead
  of a length-only check.
- `windows_registry_value` (#636): `value_string` for `REG_DWORD`/`REG_QWORD`
  must now use the canonical decimal form (no leading `+`, no leading
  zeros unless the value is exactly `"0"`), and the plan-time diagnostic
  names the canonical spelling to use. Previously spellings such as
  `"001"`, `"+1"` or `"00042"` passed validation but were canonicalised
  on write and read-back, so every plan showed a perpetual diff against
  state. Configurations using a non-canonical spelling now fail
  validation at plan time — rewrite the value in the canonical form the
  diagnostic names. Out-of-range values (including signed spellings such
  as `"+4294967296"` for `REG_DWORD`) still produce the range diagnostic.
  `value_string_wo` is exempt (it is never persisted to state, so
  canonicalisation cannot diff), and `REG_SZ`/`REG_EXPAND_SZ` handling is
  unchanged.
- `windows_file` (#635): a local `source` file is now read in a bounded way
  at plan time instead of being hashed unbounded into memory. The source
  must be a regular file of at most 10485760 bytes (10 MiB): it is Stat'ed
  before it is opened, so a directory, FIFO or device is rejected with a
  "not a regular file" diagnostic without blocking, an oversized file fails
  at plan time with `"<path>" is larger than the 10485760 byte limit of
  windows_file` instead of only failing downstream at apply, and the read
  itself is capped at the limit so a file that grows after the Stat is
  still rejected. The same shared-helper bound applies to the
  `windows_powershell_profile` `source` attribute. No configuration change
  is required for sources within the limit.
- `windows_registry_value` / `windows_legacy_package` / `windows_file` /
  `windows_powershell_profile` (#634): secret-bearing surfaces that had no
  write-only option, or were not masked, now keep secrets out of state.
  `windows_registry_value` gains per-family write-only companions
  (`value_string_wo`, `value_strings_wo`, `value_binary_wo`) plus the
  `value_wo_version` rotation token: exactly one plain/`_wo` attribute per
  type family is validated (including DWORD/QWORD parsing of the `_wo`
  form), a `_wo` attribute requires the version and vice versa, and in
  `_wo` mode Read keeps every plain value attribute — including the
  computed `value_string_expanded` — null in state. Bumping
  `value_wo_version` rotates the value in place via Update; changing only
  the `_wo` value without bumping the version is a documented no-op.
  `terraform import` no longer persists the observed (possibly secret)
  value: state carries the state-only sentinel `value_wo_version = 0` and
  the first apply (plain value, or `_wo` with a version >= 1) reconciles
  the value in place. The `windows_registry_value` data source value
  descriptions likewise warn that `Sensitive` only masks display and the
  returned value still persists in state. `windows_legacy_package` gains
  `environment_wo` plus `environment_wo_version`, merged **over** the
  plain `environment` map at installer exec time (write-only wins per
  key) via the stdin
  payload only, so the secret never enters state; setting both maps is
  allowed (merge-over), while a `_wo` attribute without its version (or
  vice versa) is rejected. Environment variable names in either map must
  be non-empty and contain no `=`: config validation rejects such keys up
  front, and the installer script additionally restores the process
  environment snapshot and fails with `invalid_parameter` if a name
  still throws on the host, so no partially-set variables leak into the
  shared PowerShell session. Unlike the plain map (recorded in place for
  the next run), bumping `environment_wo_version` forces replacement so
  the installer actually reruns with the rotated variables — changing
  only the `_wo` values without a bump is a no-op, and setting the
  version for the first time (including the first apply after import,
  which seeds no version) or removing it also plans a replacement. The
  installer process receives `environment_wo` values in its environment
  and may expose them (for example in the installer log, kept on failure
  or with `keep_log`), which the schema descriptions now state. On
  `windows_file` and `windows_powershell_profile`, `content` and
  `content_base64` are now `Sensitive` (masked in plan/apply output);
  their descriptions state that `Sensitive` is display-only and the
  plain value still persists in state, steering secrets to the existing
  write-only attributes (`content_wo` / `content_base64_wo` on
  `windows_file`, `content_wo` on `windows_powershell_profile`);
  importing either resource now also warns that the imported content was
  stored in plain state until the first apply with write-only
  configuration clears it. A malformed `REG_MULTI_SZ` payload no longer
  echoes the raw (possibly secret) value into the parse error. No new
  winclient error kind; the new config-validation diagnostics are
  documented in the schema descriptions.
- `windows_iis_binding` (#690): the certificate tri-state is now
  threaded into the Update script as `$ThumbMode`
  (`keep` / `detach` / `bind`) alongside `$Thumb`, instead of
  collapsing a nil thumbprint and an explicit empty thumbprint into
  the same empty `$Thumb`. Behaviour change: an Update dispatched
  with no thumbprint (nil, keep mode) now leaves any certificate
  bound on the host in place — it skips the HTTP.sys SslBinding
  detach-clear and reports the observed bound thumbprint/store —
  where previously it could silently detach the certificate by
  accident. Keep is pure-skip only while the SNI bit is unchanged:
  an SNI flip changes the HTTP.sys sslcert key (`ipport` <->
  `hostnameport`), so keep then re-binds the observed old
  certificate under the new key and fails loud at read-back if an
  https binding that had a certificate verifies certless, instead
  of succeeding without one. On the hostile-header https read-back
  path a scan-defaulted empty thumbprint is never reported as
  observed: the bound pair is verified through a
  `netsh http show sslcert` scrape or the update fails loud. When
  the scan getters threw (non-hostile-family errors; the hostile
  Value-range family still aborts at the #632 guard below), so the
  old pair is unproven, an https keep resolves the old pair under the old
  endpoint before any mutation (scraping both old keys); ambiguous,
  incomplete or conflicting evidence fails loud with no change
  made. At the Terraform layer a known hostile header's in-place
  `require_sni`/certificate changes go through replacement (delete
  plus create); a hostile keep-mode SNI flip that reaches an
  in-place update anyway (for example with an unknown plan header)
  and whose old pair cannot be verified fails loud before any
  change, rather than deciding from defaulted scan values. An
  explicit empty thumbprint still detaches where that is legal
  (the certless hostile-SNI https shape), and detaching the last
  certificate from a plain https binding is still refused before
  dispatch (#661). No configuration or state migration is
  required: at the Terraform layer an omitted
  `certificate_thumbprint` with a thumbprint in prior state still
  reconciles as an explicit detach (and is refused on plain https),
  so existing configurations are unaffected. Known limit: `http`
  bindings do not observe HTTP.sys-only certificates, so an
  out-of-band certificate present only in HTTP.sys on an `http`
  binding may not surface as drift in plan.
  An https update whose scan getters threw the hostile-header
  Value-range family still fails loud at the earlier #632 guard
  (never deriving SslFlags from fabricated values), and keep-mode
  SNI-flip migration preserves unmanaged SslFlags bits above bit 0
  exactly like bind/detach updates.
- `windows_firewall_rule` (#633): a rule created (or updated) on the host is
  no longer orphaned when the follow-up read-back fails. When the
  `New-`/`Set-NetFirewallRule` script succeeds but the read fails or reports
  the rule absent, Create/Update now return a synthetic state projected from
  the desired input together with a wrapped read-back error (the original
  error kind preserved and reachable via the cause chain), so the provider's
  ADR-0012 partial-failure branch persists it — tainted on create, partial
  state on update — instead of dropping it from state. The projection fills
  unset fields with the host defaults the read pipeline normalises to
  (`[Any]` lists, `Any` protocol/program/service/interface type, `Block`
  edge traversal, `enabled = true`); the next refresh Read reconciles the
  observed values. A read-back reporting the rule absent is now an explicit
  `not_found` read-back error, never a `(nil, nil)` success, and the provider
  handlers guard a `(nil, nil)` client result with an error diagnostic
  instead of panicking. Failures before the mutating script succeeds
  (validation, read-only policy store, management-path guard,
  `already_exists`, script errors) still return no state and persist nothing.
  No new error kind and no attribute schema change; the resource
  documentation now spells out this partial-failure behaviour (projected
  synthetic state on post-script read-back failure, no state on
  pre-script/mutation-script failures).
- `windows_iis_binding` (#632): an in-place https update (certificate
  rotation or `require_sni` toggle) no longer rewrites `SslFlags` from
  `require_sni` alone. The re-added binding derives its flags from the
  observed value — only bit 0 (`require_sni`) is replaced, unmanaged
  bits above it (e.g. the central-certificate-store bit) are preserved,
  so `sslFlags=3` stays `3` and toggling `require_sni` off yields `2`,
  not `0`; a nil (unknown-at-plan) `require_sni` on https leaves the
  flags bit-for-bit unchanged. Preservation is https-only: an in-place
  http update writes exactly the managed bit (nil maps to `0`) rather
  than preserving out-of-band http bits. If the `sslFlags` or
  certificate getters of an https binding fail with the hostile
  Value-range family, the update now fails loud before mutating
  anything instead of deriving the re-add flags from a fabricated `0`.
  When the `sslFlags` getter instead throws a non-hostile error, the
  observed flags are recovered from `applicationHost.config` before
  any mutation (failing loud if that read cannot prove them), while
  the pre-recovery thrown marker still triggers the keep-mode
  old-pair resolution so thumbprint/store provenance is proved
  rather than defaulted.
  A hostile host header still forces delete+create replacement, which
  recreates the binding with exactly the managed bit and therefore
  resets unmanaged bits (disclosed in the plan warning). Create still
  writes exactly `0`/`1`. The resource deliberately exposes no
  computed `ssl_flags` attribute: the full observed `sslFlags` value
  remains available read-only via the `windows_iis_binding` data
  source (`ssl_flags`). Finally, under the central-certificate-store
  bit the host reports no per-binding hash, so refresh now preserves
  the configured `certificate_thumbprint` in state instead of clearing
  it (no perpetual diff), and the certificate bind in Create/Update
  is followed by a post-bind `SslFlags` re-assertion whose read-back
  must equal the effective flags or the operation fails loud
  (rolling back on Create) rather than succeeding with manufactured
  bits.
- `windows_local_group_member` (#631): the group SID is no longer
  interpolated raw into the WQL `-Filter "SID='…'"` strings of the
  tier-2 (CIM) and tier-3 (`net localgroup`) member-enumeration
  fallbacks. The SID is WQL-escaped host-side (backslash, then single
  quote) and, defence in depth, List/Get/Add/Remove now syntax-validate
  their SID arguments Go-side with the shared member-SID validator,
  rejecting a malformed or quote-bearing SID derived from state or an
  import ID as `invalid_input` before any dial. Valid SIDs (including
  well-known, capability, hex-authority and lowercase forms) are
  unaffected.
- Provider `active_directory` block (#630): the shared AD error
  classifier no longer treats a bare `1326` digit sequence as a logon
  failure. `\b1326\b` (mirroring the domain-membership classifier)
  matches only a standalone Win32 1326 token, so messages embedding
  the digits in an identity (`CN=svc-13260`), a longer number
  (`21326`) or a host name (`dc1326`) now fall through to their correct
  kind (e.g. `not_found`) instead of claiming `authentication_failed`;
  `error 1355` / `error 1753` gained the same trailing word boundary.
  Genuine logon-failure wording, a standalone `1326` and `0x8007052e`
  still classify as `authentication_failed`.
- `windows_file_acl` (#629): duplicate `access_rule` detection no
  longer keys on the raw identity spelling. Well-known trustee
  spellings (`BUILTIN\Administrators`, `Administrators`,
  `S-1-5-32-544`, `SYSTEM`, `Everyone`, ...) canonicalise to one SID
  key Go-side at plan time, and the Set script additionally resolves
  every identity to its SID host-side and rejects same-SID duplicates
  (same type/inheritance/propagation) before mutating the DACL — so
  two spellings of one trustee can no longer silently union their
  rights via `AddAccessRule`. Rules for the same trustee that differ
  in type, inheritance or propagation remain legitimate distinct ACEs.
- `windows_hostname` (#628): the casing contract is now explicit —
  name comparison stays case-insensitive (EC-2) and the exact casing
  of the host name is not managed, because Windows canonicalizes
  NetBIOS names and the provider cannot distinguish that from an
  out-of-band case-only rename. A case-only rename is accepted drift
  (state keeps the prior spelling, `pending_name` carries the
  live spelling while `current_name` keeps the active one until a
  reboot, no corrective rename is planned), but
  refresh now emits a warning when the live pending spelling differs
  from state only by case and is not Windows' canonical uppercase
  form, so the divergence is observable. The normal F01 path
  (lowercase config, uppercase host read-back) remains warning-free
  with an empty plan.
- Provider `active_directory` block (#627): the AD service password is
  now rejected at plan time (and at Configure for the
  `WINDOWS_AD_PASSWORD` fallback) when it contains carriage return or
  line feed characters. The password is streamed on stdin and read
  host-side with `ReadLine()`, so a line break — typically a trailing
  newline from an untrimmed secret file — used to silently truncate
  it and surface later as an opaque AD `authentication_failed`. The
  diagnostic suggests `trimspace()` for `file()`-sourced values and
  never echoes the secret; clean passwords (spaces and punctuation
  included) are accepted unchanged.
- `windows_scheduled_task` / `windows_service` (#626): refresh no
  longer treats a failed host read as "does not exist". The scheduled
  task read only maps a genuine not-found (`ObjectNotFound` CIM query)
  to absence, and the service read now runs `Get-Service
  -ErrorAction Stop`, mapping only the genuine not-found signatures to
  absence and erroring on anything else. A transient Task Scheduler,
  SCM or RPC failure during plan now returns an error diagnostic
  and preserves prior state instead of silently dropping the resource
  and proposing a recreate. Genuine deletions are still detected as
  absence and removed from state (EC-2).
- `windows_scheduled_task` (#625): changing `principal.user_id` (or
  switching `principal.logon_type` to `Password`) without bumping
  `password_wo_version` used to re-register the task passwordlessly
  when the resulting logon type is `Password`, silently dropping the
  stored credential bound to the prior identity. Such identity changes
  now fail closed before any host change, asking
  for a `password_wo_version` bump with the new principal's password.
  Unrelated updates with an unchanged principal still succeed without
  resending the password, and a case-only respelling of `user_id` is
  the same identity and needs no bump.
- `windows_service` (#624): every update used to re-apply the service
  account with `sc.exe config obj=` and no password for non-built-in
  accounts, which could clear the stored credential. An unchanged
  `service_account` is now omitted from updates that send no password,
  so unrelated changes (for example a description-only update) leave
  the stored account and credential untouched. Changing
  `service_account` to a non-built-in account without sending a
  password (`service_password_wo` with a `service_password_wo_version`
  bump, or a changed legacy `service_password`) now fails closed
  before any host change, and the winclient refuses to apply a
  non-built-in account passwordlessly on create and update
  (`invalid_parameter`) before any service is created or mutated.
  Changing the account to a built-in account (`LocalSystem`,
  `NT AUTHORITY\*`) still needs no password. Configurations that
  change `service_account` to a non-built-in account must now supply
  its password on the same apply.
- `windows_legacy_package` (#623): a user-supplied `log_path` that
  already exists on the host (for `exe`, a `.out`/`.err` sibling too,
  or a directory at `log_path`) now fails closed with
  `invalid_parameter` before the installer runs and is left untouched,
  instead of being overwritten (MSI `/l*v`, the EXE stdout/stderr
  redirects and the merge write) and deleted after a successful run.
  Remove or rename the existing path (for example a log retained by a
  previous failed run) or choose a different `log_path`, then re-apply.
  Auto-generated log paths under `$env:TEMP\windows_legacy_package`
  are unchanged, including deletion of the verbose — potentially
  secret-bearing — log after a successful run unless `keep_log` is
  set.
- `windows_capability` (#622): a capability accepted as `Staged` with
  `restart_pending=true` (DISM awaiting a reboot to finish the install)
  no longer traps Terraform in a permanent empty plan with
  `installed=false` once the reboot clears the flag. The status
  attributes are pure Computed and nothing else could differ for an
  unchanged configuration, so every subsequent plan reported
  "No changes". ModifyPlan now forces convergence: when the prior
  state is a known non-Installed state (`Staged`, `InstallPending`,
  `UninstallPending` or `NotPresent`) with `restart_pending=false`,
  the host-observed status attributes (`display_name`, `installed`,
  `install_state`, `restart_pending`) are planned unknown, making the
  next plan a non-empty in-place update whose Update re-runs the
  idempotent install — reaching Installed or failing retryably
  (for example `transitional_state` while CBS is still busy, or
  `install_failed` for a Staged result with no restart pending),
  never a silent empty plan while `installed=false`. Installed
  state, and any state still awaiting its reboot
  (`restart_pending=true`), force nothing, so no perpetual diff is
  manufactured while a restart is pending; a null/unknown or
  unenumerated prior status likewise never forces. A case-only
  `name` spelling still folds to the state spelling, so a forced
  convergence plan is an update, not a replacement. The provider
  still never reboots the host automatically. No configuration
  change is required.
- `windows_eventlog` (#621): destroy with `restore_on_destroy` now
  verifies the restore read-back against the captured snapshot —
  maximum size (tolerating host rounding), retention/`LogMode`,
  enabled and log file path (tolerating `%SystemRoot%` expansion) —
  mirroring the apply verification, instead of reporting success on
  write+readback alone. If the host does not reflect the captured
  values (for example a Group Policy refresh races `SaveChanges`),
  destroy fails with an `unknown` error carrying `policy_override`
  in its context and the resource and its snapshot remain in state
  for a retry, instead of silently discarding the snapshot. No
  configuration change is required.
- `windows_power_plan` (#620): when `create_if_missing` duplicated a
  plan and a later apply step failed (writing setting values,
  activation or verification), the duplicated plan was orphaned on
  the host and repeated failing applies accumulated copies. Settings
  are now resolved before duplication, and any script-reported
  failure after duplication deletes the duplicated plan again —
  restoring the previously active plan first when the duplicate was
  already activated. If that cleanup fails, the error reports
  `duplicated_plan_guid` and the provider makes a further best-effort
  attempt to delete the plan when inactive; on an update the GUID is
  also recorded in private state so destroy can delete it when
  inactive, unless a previously recorded duplicated plan still
  exists and could not be confirmed gone, in which case the earlier
  GUID stays recorded and the new GUID remains only in the error
  for manual removal. On a first create the GUID cannot persist in
  private state (no state exists yet), so it can be removed manually with
  `powercfg /delete <guid>` once inactive. A transport timeout or
  cancellation mid-script cannot be cleaned up by the script; check
  `powercfg /list` afterwards and delete any orphaned duplicate
  manually. No configuration change is required.
- `windows_power_plan` (#620, successful-flow fix): a successful
  `create_if_missing` apply no longer fails with "Provider produced
  inconsistent result after apply" on `plan`. When duplication
  returns a fresh GUID, state now preserves the configured `plan`
  spelling (alias or template GUID) while `plan_guid` reports the
  fresh duplicated GUID recorded as the owned plan; reads keep that
  projection, so the next plan is empty instead of re-duplicating.
  No configuration change is required.
- `windows_partition` (#619): a Create that fails after the partition
  was created (for example applying `is_hidden`/`is_active`) now
  deletes the just-created partition again instead of orphaning it
  untracked, so an immediate retry is not blocked by a consumed
  letter/extent. If the rollback also fails, the error reports both
  failures and identifies the orphaned partition (disk, key, letter,
  offset, size) for manual removal or re-import. No configuration
  change is required.
- `windows_directory` (#618): attribute handling is now a masked
  read-modify-write over the managed bits (hidden/readonly/system)
  instead of rebuilding the attribute set from scratch, so unmanaged
  attributes (e.g. archive, not-content-indexed) set outside Terraform
  are no longer silently cleared on every create/adopt/update;
  `SetAttributes` is skipped entirely when the managed bits already
  match. Reads also no longer materialise the full child array just
  to count it: `item_count`/`exists_children` now stream
  `EnumerateFileSystemInfos()` with an O(1) counter, and the delete
  path probes only the first entry before rejecting a non-empty
  directory.
- `windows_file` (#618, sibling of the `windows_directory` fix above):
  `Set-FileAttrs` applies the same masked read-modify-write over its
  five managed bits (archive/hidden/readonly/system/temporary),
  preserving unmanaged bits (e.g. not-content-indexed) that the old
  from-scratch rebuild cleared on every write; `Normal` is stripped
  when combined with any other bit, as it is only valid on its own.
- `windows_file` (#617): `source_url` userinfo is now rejected at plan
  time (credentials belong in `source_url_headers`), and download errors
  are redacted to scheme+host+path in both `download_on` modes — including
  wrapped `*url.Error` and third-URL (`Location`-parse) scrubbing.
  Configured `source_url_headers` are stripped monotonically on
  cross-hostname or https->http downgrade redirects in both modes (a
  redirect that only changes the port on the same hostname keeps them);
  target-side downloads now follow redirects manually per-request.
  Sibling `windows_legacy_package` likewise rejects `source_url`
  userinfo and redacts its download error context.
- `windows_net_ip_address` (#616): Create/Update now refuse a new or
  widened address whose connected prefix would cover the SSH client IP
  and win route selection over the current management route
  (`management_path_at_risk`), diverting the return path onto the wrong
  interface (or on-link delivery where a gateway route carried it). An
  unparsable current route (or invalid client IP) with a covering
  candidate fails closed as `management_path_unknown`.
  `unsafe_skip_management_check = true` bypasses the guard. Delete is
  deliberately unchanged in #616: the exact-address check still
  protects the management address itself, but deleting the sole owner
  of a connected route that `Find-NetRoute` selected could drop the
  SSH session mid-delete (recoverable — the server IP is untouched,
  reconnect works, and deleting a gone address is a no-op success); a
  route-owner delete guard mirroring `windows_net_route` is a
  follow-up outside #616 scope.
- `windows_iis_app_pool` (#615): app-pool create/update/delete now hold
  the global IIS write lock like site/binding writes, so parallel applies
  no longer race on applicationHost.config; lock-wait timeout surfaces as
  `config_locked`. The lock is in-process only — external writers
  (appcmd, IIS Manager, other provider processes) can still race, and the
  existing flake retry is retained for that case.
- `windows_iis_app_pool`, `windows_iis_site` and `windows_iis_binding`
  (#615, F01/F02 follow-up): IIS operations now abort with a timeout
  diagnostic (including `bytes_before_stall` / time-to-first-byte
  context) after 60 seconds without a single byte of output on stdout
  or stderr, so a stalled PowerShell call no longer parks until the
  `timeouts {}` deadline while holding the global IIS write lock — a
  legitimate operation silent longer than 60 seconds now fails instead
  of running to the configured timeout. The `timeouts {}` value now
  budgets lock wait and execution separately, so worst-case wall time
  queued behind other IIS writers can reach about 2x the configured
  value (the lock-wait timeout error still suggests retrying with
  `-parallelism=1`); app-pool/site/binding writes can additionally spend
  up to the existing <=30s in-lock heartbeat probe. After lock
  acquisition, execution runs on a fresh budget of the configured value
  rather than the time remaining on the original deadline (the original
  deadline no longer bounds execution); cancelling the Terraform
  operation explicitly still aborts execution promptly — execution
  remains bounded by that fresh budget and, for IIS envelope calls, by
  the 60-second no-output watchdog. One-shot stdin delivery frames the
  script as short lines below the size that stalls a single PowerShell
  `ReadLine`, and is paced in small chunks on the wire. One-shot calls
  also retry a bounded number of times (at most 5 attempts, with
  full-jitter exponential backoff between attempts) when — and
  only when — the stdin writer completed yet no EOF-confirmation
  sentinel or stdout byte latched, proving the remote script never
  started; blind retry remains prohibited (see ADR-0016). Lab
  validation found the gate-shape deployments and the full ladder
  final-error clean, while internal pre-sentinel attempts on
  kb32-remainder shapes can still stall and are recovered by the
  preconditioned jittered retry — no claim is made that the
  underlying Win32-OpenSSH stdin-forwarding stall is eliminated.
- `windows_smb_share` (#614): `Sync-SmbShareAccess` now tracks Allow
  and Deny ACEs independently per trustee. Windows allows both for the
  same account at once; the old SID → single-level observed map kept
  only the last ACE enumerated, so convergence could declare the ACL
  correct while a hidden ACE survived forever — a blocked user still
  allowed (residual Allow behind the Deny) or an allowed user still
  denied. Phase 1 now removes the wrong-type ACE explicitly (Unblock
  for a Deny that should not be there, Revoke for an Allow that should
  not be there) without disturbing a correct ACE of the other type,
  and phase 2 removes both types for stale trustees.
- `windows_smb_share` (#613): a managed share is no longer exposed with
  `New-SmbShare`'s default `Everyone:Read` grant during creation.
  Desired trustees are resolved before the share exists (an
  unresolvable principal fails with `principal_not_found` and leaves
  nothing behind), the share is born with the desired ACL passed to
  `New-SmbShare` itself, and a failed post-create sync removes the
  just-created share instead of leaving an exposed, untracked share
  that blocks retries with `already_exists`. The effectively-empty
  managed case (every set empty or omitted) is created with a
  restrictive `Everyone` deny placeholder and ends with that lone deny
  ACE — Windows cannot carry a zero-ACE ACL (revoking the last ACE
  leaves `Everyone:Deny`, lab-verified), so the provider maps the
  floor entry to an empty `no_access` state while `observed_access`
  still shows `Everyone:No`. Unmanaged mode is unchanged (documented
  `Everyone:Read` default with its plan warning).
- `windows_certificate` (#612): destroy no longer deletes a private key
  that another certificate still uses. With `delete_private_key = true`
  (default), the remove path now scans every enumerable store in both
  locations for a keyed certificate sharing the target's persisted key
  container (same public key and container identity, or an unobservable
  identity — the #686 create-side semantics, restricted to CNG
  identities for the distinct-container exemption because legacy-CSP
  deletion is modulus-global; a same-key certificate backed by a
  distinct CNG container does not block deletion). When a
  survivor exists the store entry is still removed, the shared key
  container is kept, and destroy warns naming the surviving
  certificate(s) so the second certificate is not silently left
  keyless. A scan failure fails destroy before anything is deleted.
  Previously the key container was deleted unconditionally whenever the
  target certificate had a private key.
- Provider `active_directory` block (#611): the ADR-0015 empty-string
  opt-out is now reachable for `server` and `username`. Their
  `LengthAtLeast(1)` schema validators rejected `""` at plan time, so an
  aliased provider could not drop the inherited `WINDOWS_AD_SERVER` /
  `WINDOWS_AD_USERNAME` fallback (and `password = ""` alone only turned
  inheritance into a credential-pairing error). Both validators are
  removed, mirroring `password` (#552 precedent): setting any attribute
  to `""` blocks its environment fallback; `""`/`""` runs without a
  second-hop credential, while a genuinely half-set credential still
  fails the pairing check. No configuration change is required unless
  you adopt the opt-out.
- `windows_disk` / `windows_partition` / `windows_volume` (#610): the pagefile/crash-dump
  placement guard (`Test-DiskProtected`) now fails closed as documented.
  Drive letters are read from the `Get-Partition` object itself
  (`DriveLetter` / `AccessPaths`) instead of a per-partition `Get-Volume`
  call whose empty catch swallowed real storage failures as "partition
  has no drive letter", which could let a mutation proceed against a disk
  hosting the active pagefile or crash-dump target. Letter-less
  partitions (EFI/MSR/RAW) contribute no letter; any genuine probe
  failure propagates to the guard's fail-closed path. No configuration
  change is required.
- `windows_dsc_resource` (#689): the write-only secret channel is now
  generalised by value shape. New `properties_wo_int`,
  `properties_wo_int_list`, `properties_wo_bool`, `properties_wo_bool_list`
  and `properties_wo_object` attributes (all `Sensitive` + WriteOnly, all
  sharing the `properties_wo_version` rotation counter) sit alongside the
  existing `properties_wo` / `properties_wo_list` channels, so integer,
  boolean and embedded-instance secrets — including arrays of embedded
  instances — no longer have to stay in plaintext `properties`. The
  secret-sounding-name heuristic now scans nested keys at any depth and
  of any type: plain `properties` warns at plan (re-checked at apply when
  values were unknown at plan), and `current_state_json` drops
  secret-sounding values of every schema type, including on the
  `windows_dsc_resource` data source. Private-state write-only property
  names are pruned to the current configuration after a successful apply,
  so redaction no longer becomes permanent. Migration note:
  secret-sounding keys in `destroy_properties` are now refused at
  plan, apply and delete (previously warning-only) because there is no
  write-only channel at destroy time and the values would persist in
  plaintext state; remove the secret-sounding properties from the
  destroy configuration (an absent-state destroy usually needs only key
  properties such as `Ensure`), or clean up the instance out-of-band and
  remove it from state with `terraform state rm`. Moving a property
  from `properties` to a `properties_wo*` channel purges its plaintext
  value from state on the next apply. No other configuration change is
  required.
- `windows_certificate` (#686): PFX private-key cleanup no longer
  silently orphans unsupported key types or keys shared across
  stores. Private-key removal now returns a structured outcome
  (`deleted` / `unsupported:<key type>` / failure): a generic
  CNG/CSP-backed deletion path is attempted for key types without a
  typed RSA/ECDSA accessor. An RSA key deletes first through a
  freshly opened `RSACryptoServiceProvider` matched by public
  modulus against the containers already present in the store
  keyset (entry is RSA-modulus eligibility, not the certificate's
  own key-object type, which is unreliable in the provider's
  persistent PowerShell session), because neither the typed
  `RSACng` accessor's `Delete()` nor a certificate-associated CSP
  object's `Clear()` reliably removes the CSP container in that
  session (both can report success while the container file
  remains); a modulus-matched container that survives the fresh
  `Clear()` in-session is escalated through guarded
  `certutil -delkey` by container name, each step recorded in the
  proof reason (the keyset file is never deleted directly) —
  falling through to the own-object and persisted typed-CNG routes
  when no CSP container matches; typed CNG deletion runs only for
  persisted keys, and an RSA `deleted` is proof-gated to
  verified-absent: the precise key container captured before
  deletion (CSP provider/type/scope/name or CNG provider/scope/
  unique name) is verified absent by targeted open, so an
  unreadable third-party container cannot fail a proven deletion
  and a distinct duplicate container is proven gone even while a
  stored certificate carrying the same key remains. When the
  container identity is unknown or the targeted proof cannot
  conclude, the gate falls back to the global proofs — the PInvoke
  enumeration (now tri-state present/absent/indeterminate, with
  correct CAPI provider types and the NCrypt machine-key flag) or,
  when a modulus-matched Strong container was engaged or a CSP
  deletion was performed, managed enumeration when the PInvoke
  proof is unavailable or match-free (never on a positive match,
  and only when every container could be read) — with the captured
  proof exception recorded on failure and the alternate route
  attempted first, on both the create-cleanup and destroy paths.
  A failure now distinguishes a proven-present container from an
  absence that could not be proven. Create-cleanup failures also
  surface the deletion helper's reason
  (`cleanup_failed_reasons`) alongside the thumbprints. Keys with no deletion API are
  threaded into `cleanup_failed_thumbprints` plus
  `cleanup_unsupported_keys` (`<thumbprint>=<key type>`) — as a
  provider warning naming thumbprint and key type on a successful
  create, and in the error diagnostic context on a failed create
  (`already_exists`, `Add` failures). A generic CSP key whose
  `Clear()`/`Dispose()` fails is now recorded as a cleanup failure
  instead of a deletion. Destroy likewise warns naming thumbprint
  and key type for an unsupported key instead of looking like a clean
  deletion: the outcome rides the remove script's `Emit-OK` payload
  (`unsupported_key`) through the winclient `Delete` result to a
  provider warning diagnostic (destroy itself has no cross-store
  sharing guard — see the `delete_private_key` attribute docs). The
  sharing guard now enumerates every
  enumerable store in both locations (custom stores via `Cert:`
  discovery, the target store always included; a `Cert:` discovery
  failure fails closed — skip + report — instead of narrowing the
  snapshot to a subset of store names), a
  genuinely keyless stored certificate never protects a candidate
  so the `already_exists` keyless-leaf path removes its
  just-imported container. The guard now compares key-container
  identity, not just the public key: a distinct duplicate container
  carrying the same key as a stored certificate is deleted, the
  stored certificate's own container is protected, and when either
  identity is unknown the guard falls back to the public key and
  fails closed. Same-container duplicates are deleted once without
  a false cleanup failure. Candidates skipped because a stored
  keyed certificate shares their container (or their public key
  when an identity is unknown) are recorded
  (`cleanup_skipped_thumbprints` on a failed create, merged into
  `cleanup_failed_thumbprints` on success) instead of silently
  skipped, so protected material is never invisible. Known limit: keys
  persisted by a bundle import that throws before the collection
  materialises cannot be enumerated through the managed API on
  PS 5.1/.NET Framework and may remain on the host — audit the
  key stores manually (see the `windows_certificate` resource
  docs). No configuration change is required.
- `windows_ssh_server` (#688): the legacy firewall sweep fingerprint and
  the unique managed rule's Read/converge shape now also include the
  interface-alias filter (`Get-NetFirewallInterfaceFilter`, pinned to
  `Any`) and the security filter (`Get-NetFirewallSecurityFilter`, pinned
  to the unscoped plain-creation defaults: `NotRequired`
  authentication/encryption, `OverrideBlockRules` false, and `Any`
  local/remote user and remote-machine principals). A same-display-name
  rule scoped to a specific interface or to specific users/computers is
  now foreign for the one-time sweep and is never removed by it
  (previously it could be swept if every other fingerprint field
  matched). Symmetrically, an out-of-band alias/security scoping of the
  managed unique rule now reads as drift (`firewall_enabled` false on
  refresh, so the next plan shows a diff) and is widened back to
  `Any`/unscoped on the next apply, alongside the existing filter
  repairs. Sweep re-arm semantics are now sticky: setting
  `migrate_legacy_firewall_rule = false` records the decision, so
  removing `false` later does not re-arm the sweep for that resource
  instance (recreate the resource to run the migration later). The
  fingerprint stays bound to the effective sshd port at sweep time, so a
  legacy rule left on a previous port is never swept — remove it
  manually. Compatibility: the tightened sweep removes fewer rules
  (safer), and hosts with an alias/security-scoped managed rule may see
  a new (repairing) diff on the next plan — that is intended. The
  diff and repair materialise when `firewall_enabled = true` is
  declared; when it is undeclared (Optional+Computed), the planned
  value comes from the refreshed state, so declare `true` to force
  the repair. The apply also verifies the managed rule converged to
  the strict shape before the legacy sweep runs: a repair whose
  filter resets do not take fails loudly and removes no legacy rule,
  so the one-time sweep stays armed for the retry. No
  configuration or state migration is required.
- `windows_feature` (#687): management tools in the install post-check are
  now verified by the Windows-resolved identity set (captured pre-install
  via `Install-WindowsFeature -IncludeManagementTools -WhatIf`,
  intersected with the reachable `SubFeatures` tree; the previous
  depth-1 `*Mgmt*`/`*Management*` pattern scope is now only an explicit
  fallback when that probe is empty or unreliable, e.g. an
  already-converged install). A recursive pattern check remains
  rejected: depth-2 names such as `Web-Mgmt-Compat` can legitimately
  remain `Available` after a successful `-IncludeManagementTools`.
  `Read` now also walks the recursive sub-feature tree, and the new
  additive computed attributes `observed_subfeatures`
  (`<name>=<install_state>` entries sorted by name) and
  `management_tools` (the persisted verified set, mirrored as
  `observed_subfeatures` on the data source) are persisted on
  Create/Update/Read, so out-of-band sub-feature removal now produces
  a non-empty plan that repairs via Update when
  `include_sub_features` or `include_management_tools` requests them.
  A plan-time warning is emitted whenever
  `include_management_tools` is known true at plan time: RSAT-separate
  tools outside the feature's `SubFeatures` tree are not covered by the identity
  verification or drift detection. Migration note: hosts with
  pre-existing sub-feature drift may show a new (repairing) diff on
  the next plan — that is the intended behaviour fix; the new state
  attributes are additive and no configuration change is required.
  Docs for `windows_feature` (`install_failed` post-check and the
  management-tools limitation), `windows_winget_package`
  (`uninstall_not_converged`), `windows_legacy_package`
  (`still_installed`) and `windows_language_pack` (`install_failed`
  post-check) now describe these #652 error kinds and limitations.
- `windows_firewall_profile` (#685): the lockout guard's service axis
  now probes the Windows service owning this session's `sshd`
  (session-verified listener / session ancestry) instead of only
  admitting `Any`/empty/`*`/`sshd`. A competing inbound `Block`
  scoped to any specific service — including a renamed `sshd`
  service (e.g. `sshd2`) — now counts as competing unless the
  probed session service name proves it excludes this session, and
  an unknown probe counts as competing (fail-closed), so profile
  tightening that was previously certified can now be refused
  with `would_lock_out`. On the `Allow` side only
  `Any`/empty/`*`, the legacy `sshd`, or the probed session
  service name admit, as before. When the probe cannot prove
  exclusion, set `unsafe_skip_management_check = true` to bypass.
  No state migration is required.
- `windows_firewall_rule` (#684): the anti-lockout guard no longer proves
  a rule's `program` is a different file from the running `sshd` by
  spelling inequality. Junction/reparse, 8.3 short-name, forward-slash,
  `\\?\` extended-length, symlink or hardlink spellings of the `sshd`
  path now count as may-admit on the prior side, so narrowing such a
  covering `Allow` rule (e.g. `remote_address`) is refused fail-closed
  (`management_path_at_risk`) instead of cutting the SSH session. On the
  proposed side only lexical spellings of the probed `sshd` path
  (slash/prefix/separator variants and `%SystemRoot%`/`%windir%`/
  `%ProgramFiles%` expansions, or `Any`/`"*"`), provably admit; alias
  and genuinely different programs do not. Because program identity
  cannot be resolved provider-side, narrowing even a genuinely
  different program's covering rule can now be refused — set
  `unsafe_skip_management_check = true` to bypass. `edge_traversal_policy`
  is now also a guarded narrowing axis: `Allow` -> `Block`/`DeferToUser`/
  `DeferToApp` on a covering rule is refused (only `Allow` qualifies).
  No state migration is required.
- `windows_firewall_rule` (#655): the `program`, `service` and `group`
  validators are now structural only. Values are sent verbatim
  through PowerShell quoting (`psQuote`), so the previous blacklist
  rejection of `;`, `$`, parentheses, backticks, quotes, `&`, `|` and
  `<`/`>` is gone: parenthesised paths such as
  `C:\Program Files (x86)\app.exe`, `%SystemRoot%` tokens, `MSSQL$INSTANCE`
  service names and resource-string groups such as
  `@%SystemRoot%\system32\firewallapi.dll,-37302` now validate and
  round-trip. Only line breaks (CR/LF) and null bytes are rejected,
  and `program` additionally rejects `*`/`?` wildcards except the
  exact value `"*"`, because Windows itself rejects embedded
  wildcards in program paths (such values previously passed plan
  validation and failed at apply). Address canonicalisation is now
  by value via `net/netip`: CIDRs mask to their network address,
  IPv6 spellings compress to lowercase, IPv4-mapped forms
  (`::ffff:c000:201`) normalise to their dotted form and are
  preserved, range endpoints canonicalise individually, and
  duplicates collapse by canonical value — so non-canonical address
  spellings in configuration converge with an empty plan. No
  migration is required: configurations whose program contains
  embedded `*` or `?` wildcards (previously accepted by plan
  validation but rejected by Windows at apply) are now rejected
  at plan time instead, while all other existing configurations
  still validate and host values round-trip unchanged.
- `windows_feature` (#652): install now verifies that the requested
  sub-features and management tools actually converged, instead of
  trusting the parent feature alone — an installed parent can still
  carry not-installed sub-features (e.g. `Web-Server` installed with
  `Web-Ftp-Server` only available). With `include_sub_features`, every
  recursive sub-feature must be `Installed` after install; with only
  `include_management_tools`, the post-check covers only the direct
  (depth-1) sub-feature children whose names match
  `*Mgmt*`/`*Management*` — deeper `*Mgmt*` descendants (e.g.
  `Web-Mgmt-Compat`/`Web-Mgmt-Service` under `Web-Mgmt-Tools`) are
  not checked, because `-IncludeManagementTools` installs only the
  manifest-applicable direct management tools (lab-verified:
  `-IncludeManagementTools -WhatIf` reports no pending work while
  those descendants remain `Available`). Any other
  state fails as `install_failed` (post-check) naming the missing
  features, except `InstallPending` when the install result reports a
  pending restart (`RestartNeeded` or a
  `SuccessRestartRequired`-family exit code), because only then will
  the pending reboot finish that feature's install. In mgmt-only
  mode, descendants of the direct management children and management
  tools not reachable via the parent's `SubFeatures` tree (e.g.
  separate RSAT-style features) are not covered by the post-check — a
  documented limitation; they are still installed via
  `-IncludeManagementTools`. With neither flag set, only the parent
  is checked, as before.
- Restore snapshots (#658): `windows_eventlog`, `windows_timezone`,
  `windows_ntp`, `windows_firewall_profile`, `windows_power_plan` and
  `windows_pagefile` with `restore_on_destroy = true` but no captured
  snapshot (resources created before snapshot capture existed, or a lost
  snapshot) previously destroyed without restoring and without any
  warning until destroy. They now warn at plan and refresh time that
  destroy will not restore, expose the new computed
  `restore_snapshot_captured` attribute (true only when the flag is set
  and a usable snapshot is present), and plan one unknown value so the
  first post-upgrade apply performs a one-time re-baselining update that
  captures the current values. Pre-Terraform values were never captured
  and cannot be recovered; a later destroy restores the re-baselined
  values, and Delete now reports snapshot provenance (captured at
  creation/import/late enablement, or re-baselined). On older provider
  releases the same capture can be forced manually by toggling
  `restore_on_destroy` from `false` to `true`.
- `windows_ssh_server` (#654): the pre-#581 legacy firewall migration is
  now a bounded, one-time, tightened sweep. On the first apply whose
  firewall block runs (and on destroy, if that never happened), rules
  exactly matching the lab-verified pre-#581 creation fingerprint
  (braced-GUID name, `Any` profile, inbound/allow, edge traversal
  `Block`, single TCP port filter for the sshd port, `Any`/`Any`
  addresses and `Any` program/service/interface-type) are removed after
  the unique managed rule is ensured, with one apply-time warning per
  removed rule naming it and its address scope; any deviation makes a
  same-display-name rule foreign and untouchable. The sweep runs at
  most once per resource instance (tracked in private state, set only
  after a successful firewall apply). New opt-out:
  `migrate_legacy_firewall_rule = false` disables the sweep entirely
  (including on destroy) and records no marker. Operators with
  hand-made rules byte-identical to the legacy fingerprint should set
  the opt-out before upgrading: such rules are indistinguishable from
  genuine legacy ones and will be swept (with a warning) on the first
  post-upgrade firewall apply. Separately, drift of the unique managed
  rule is now converged in place to its full desired shape on every
  firewall apply (display name, direction, action, profile, enabled,
  edge traversal and all five filters; the desired shape keeps the
  creation defaults, so out-of-band narrowing such as a profile or
  remote-address restriction is widened back), presence is judged on
  that same strict shape, and an apply that still has not converged
  fails loudly instead of persisting `firewall_enabled = true`.
- `windows_environment_variable` (#664): the value now travels to the
  host as JSON on stdin (`RunPowerShellWithInput`), never interpolated
  into the PowerShell script body, in both plain `value` and write-only
  `value_wo` modes (name/subkey/scope still travel via `psQuote`).
  Rotating `value_wo` by bumping `value_wo_version` now updates in place
  via `Update` instead of forcing replacement, so there is no window in
  which the variable is deleted or blanked; changing only the write-only
  value without bumping the version remains a no-op. Import no longer
  persists the observed value in state: it stores `value = null` with
  the state-only sentinel `value_wo_version = 0` (below the configured
  `>= 1` floor) and warns, and the first apply — with `value`, or
  `value_wo` plus a version — reconciles the variable in place. State
  imported by earlier versions may already contain the observed value;
  that history cannot be un-leaked by this change — rotate the secret
  and purge the affected state history (including state backups and
  logs).
- ssh-agent re-dial (#663): a re-dial after a failed agent round-trip is
  now bounded by the operation deadline (the earlier of the dial
  timeout and the in-flight dial's bound) and is aborted promptly by
  `interrupt()`, instead of blocking up to the full configured timeout
  past a shorter resource deadline.
- Bounded winclient downloads and handshakes (#662): the persistent REPL
  handshake now reads its two startup lines through a bounded reader capped
  at 8 KiB per line, so a remote end streaming a newline-free line forever
  fails promptly with a capped `replHandshakeError` (naming only the cap,
  never line content) instead of growing memory without bound; EOF
  partial-line semantics are unchanged, and the overflow takes the existing
  pinned one-shot fallback, whose output is likewise capped. The five
  tool-managed install resources (`windows_winget_package`,
  `windows_powershell_module`, `windows_capability`,
  `windows_language_pack`, `windows_feature`) now pre-flight at least
  1 GiB of free space on the target's system drive before starting their
  install tool and fail with a new typed `insufficient_disk_space` error
  without starting the tool when that headroom is unavailable (including
  when free space cannot be determined). Residual risk: the preflight is a
  minimum-headroom floor, not a hard cap — payload sizes remain
  tool-managed, so a payload larger than the free headroom can still fill
  the volume mid-operation, bounded only by the operation timeout. Unlike
  `windows_file` / `windows_legacy_package`, whose target-side downloads
  remain hard-capped.
- `windows_iis_binding` (#661): https certificate detachments and site
  auto-start failures are now hard errors. An `Update` that would detach
  the last certificate from an https binding — a thumbprint deferred as
  unknown at plan time (e.g. a `windows_certificate` count toggling to
  zero) that resolves to a known null at apply, previously applied as a
  certless https binding — is now rejected at apply with "https needs a
  certificate" on `certificate_thumbprint` (breaking for such
  configurations; the certless hostile-SNI shape stays legal). A `Create`
  whose post-create site auto-start check/start fails now persists the
  binding in state (tainted) and returns an error instead of a
  warning-only success, so the next apply replaces the binding and
  retries once the cause is fixed.
- `windows_smb_share` (#653): new additive computed-only `observed_access`
  state attribute reporting the host access list as `<Name>:<Level>`
  entries in both managed and unmanaged modes (an empty set when the
  host carries no entries). In unmanaged mode a broad observed entry
  (`Everyone` / `Authenticated Users`) now warns on apply and refresh,
  anchored at `observed_access`, until an access set is configured; a
  plan whose access sets are only partially unknown warns conditionally
  that the unmanaged `Everyone:Read` default may remain. No
  configuration change is required and the second plan stays empty.
- `windows_certificate` (#651): a failed PFX create no longer orphans
  the private keys the bundle import persisted on the host. Every
  failure path after the import (`already_exists`, store-open
  failures, a bundle with no keyed certificate, `Add` failures, and
  partial imports) now falls through to one guarded cleanup phase
  that removes the persisted-but-unstored keys before the original
  error is emitted unchanged — never deleting a key whose public key
  backs a certificate currently in the target store (including the
  pre-existing leaf on `already_exists`). Cleanup failures are
  surfaced instead of swallowed: in the error context on failure
  (`cleanup_failed_thumbprints` / `cleanup_skipped_thumbprints`),
  and, when a successful create could not remove an extra
  certificate's key, as a provider warning naming the thumbprints.
  Note: hosts where an earlier failed PFX create already orphaned
  key containers are unaffected by this fix — audit
  `%ProgramData%\Microsoft\Crypto\RSA\MachineKeys` (CAPI) and the
  CNG key stores for leftover containers and remove them manually
  if they are not referenced by a stored certificate.
- `windows_certificate` (#657): the private-key exportability probe is
  now policy-based and dispatched by key type: RSA and ECDSA CNG keys are
  classified by `CngExportPolicies` (the `AllowExport` vs `None`
  distinction verified on Windows PowerShell 5.1 and PowerShell 7;
  either allow bit counts as exportable), and legacy CSP RSA keys by
  `CspKeyContainerInfo.Exportable`. Keys that cannot be opened or
  classified, and probe failures, now report unknown and keep the
  planned value instead of a confident `false`. This replaces
  the previous `ExportParameters($true)` probe on the legacy
  `$C.PrivateKey`, which was RSA/CSP-only and always threw on CNG keys,
  so every CNG (RSA and ECDSA) certificate with a private key read
  back as non-exportable, forcing a replacement whenever
  `exportable = true` was planned. Import likewise no longer
  persists a confident `false` for a keyed certificate whose
  exportability the host does not report.
- `windows_local_user` (#659): `account_expires = ""` is now rejected
  at plan time instead of failing apply with an inconsistent result
  (planned `""` vs actual `null`); omit the attribute for no expiry.
- `windows_local_group_member` (#656): per-member SID translation
  failures in the tier 2 (CIM) and tier 3 (`net localgroup`) enumeration
  fallbacks now fail the tier instead of emitting the unresolved name
  (e.g. `DOMAIN\user`) as the member SID, which previously dropped the
  membership from state on the next refresh. When every tier fails — or
  a tier returns a non-SID member SID, which is now validated Go-side —
  the read surfaces `enumeration_failed` with the tier and offending
  entry named, preserving prior state; re-import any
  `windows_local_group_member` resources previously dropped from state
  once enumeration succeeds. The `windows_local_groups` inventory
  likewise fails the whole list on an invalid member SID. Tier 3 now
  parses `net localgroup` output positionally — it collects the
  non-blank lines after the member separator and drops the last one
  (the localized success footer, always last on exit 0) — so the
  footer can no longer become a phantom member on non-English hosts,
  and orphaned SID-shaped names returned by CIM are used directly as
  the SID.
- `windows_winget_package`, `windows_legacy_package`,
  `windows_language_pack` (#652): uninstall/apply no longer trust a bare
  exit code. Winget uninstall now re-reads the package after an
  acceptable exit code (0 or `NO_APPLICATIONS_FOUND`) and fails as
  `uninstall_not_converged` when the package is still detected, instead
  of reporting a converged destroy. Legacy-package MSI uninstall now
  confirms the product is gone (Uninstall entry absent, or MSI
  `ProductState` no longer installed when an entry key remains) before
  reporting success or deleting the uninstall log; a product that is
  still installed fails as `still_installed` with the log retained, and
  a retry whose msiexec exits 1605 (product already gone, empty
  Uninstall key left) takes the same confirmation path instead of
  failing as `exit_code_invalid`. In both cases the resource stays in
  state so a retry can converge it.
  Language-pack apply now also verifies that requested
  Speech/Handwriting/OCR optionals are installed, failing as
  `install_failed` (post-check) naming the missing capabilities when
  they are not. Reboot-required results are exempt from the new
  confirmation checks: winget reboot exit codes and MSI exit code 3010
  still succeed without a re-read.
- `windows_domain_membership` (#647): empty `password`/`password_wo`
  values are now rejected at plan time, and any configured
  `password_wo` (even empty, as defence in depth) purges the persisted
  password from state instead of resurrecting it. Operators who
  switched to `password_wo` should verify their state contains no
  `join_credential.password` and rotate the credential if it lingered
  in shared state.
- `windows_firewall_rule` (#648): the anti-lockout guard now refuses
  updates that narrow the scope (profile, local/remote address, remote
  port, program, service, interface type) of an inbound Allow rule
  covering the SSH session, unless the new value provably still admits
  it. Some updates that applied before are now refused;
  `unsafe_skip_management_check = true` remains the opt-out.
- `windows_firewall_profile` (#649): the lockout guard now judges
  coverage on the port the SSH session actually arrived on (not the
  configured provider port), and an Allow rule only counts when its
  remote port, interface alias and program path also admit the session.
  Competing Block rules count unless their scope provably excludes it.
  Dotted-netmask addresses (`10.0.0.0/255.255.255.0`) are now
  recognised. Some profile changes that applied before are now refused.
- `windows_local_group_member` (#650): the resource and data source
  now refuse every operation on a domain controller with
  `unsupported_on_domain_controller`, where they previously changed
  domain group membership. Breaking for configurations that relied on
  this: remove the state with `terraform state rm` after checking the
  membership in Active Directory.
- `windows_environment_variable` (#574): `value` is now Sensitive on
  the resource and the data source (redacted in plan/apply output)
  and a write-only variant exists: `value_wo` + `value_wo_version`,
  following the certificate/file pattern. Exactly one of `value` /
  `value_wo` must be set; in write-only mode the secret is never
  persisted in state (`value` stays null through create/read/update)
  and rotating it means bumping `value_wo_version` (replacement).
  `value` changed from Required to Optional (existing configs are
  unaffected; the schema gains the two new optional attributes).
- `winclient` (#573): ssh-agent interactions are now deadline-bounded.
  The agent `Signers` callback previously blocked on the agent socket
  with no deadline, so a wedged agent hung the provider past both the
  configured timeout and context cancellation. Agent operations
  (dial, Signers, Sign) now run under a per-operation connection
  deadline of the earlier of the configured timeout and the in-flight
  dial's context bound, serialised through an agent guard (which also
  stops concurrent handshakes interleaving agent frames).
- `winclient` (#572): inbound streams and target-side downloads are
  now size-capped. REPL (and one-shot) stdout/stderr accumulation is
  bounded per stream (16 MiB retained tail, read fragment-wise so
  even a newline-free flood cannot grow memory inside the reader);
  truncation is reported on the stderr return. The shared
  target-side download fragment now streams via HttpClient with a
  byte counter — aborting and removing the partial file past the cap
  (1 GiB for both callers; note `windows_file` target-mode downloads
  above 1 GiB previously worked and now abort with a clear size
  error) instead of
  `Invoke-WebRequest -OutFile` filling the target volume before any
  checksum check. Verified live on LAB 203 (Server 2025): a
  never-ending chunked source aborts past the cap and leaves no file.
- `windows_os_info` (#570): `os_language` is no longer always empty.
  The read script derived it from `(Get-Culture).Name` after the
  envelope prelude pins `CurrentCulture` to InvariantCulture (where
  the name is `""`). It now reads the culture-independent system
  locale (`Get-WinSystemLocale`, the same source `windows_language_pack`
  uses for its system UI language), falling back to the
  Win32_OperatingSystem `OSLanguage` LCID via `CultureInfo`.
- `timeouts` (#568): timeout validation and coverage are now
  consistent across the provider. Every resource and data-source
  `timeouts {}` block is built through a shared helper that appends
  the positivity validator (`timeoutDurationValidator`), so
  `create = "0s"` or negative durations are rejected at plan time on
  all resources instead of expiring misleadingly at apply (previously
  wired only on the provider timeout and `windows_domain_membership`).
  `windows_language_pack` — the only resource without a `timeouts {}`
  block — now exposes one (create/read/update/delete, default 30m),
  honoured by its CRUD handlers. The capability / language-pack /
  PowerShell-module timeout diagnostics now name the resource
  `timeouts` block instead of the provider timeout, which only bounds
  connection establishment. The directory, environment_variable,
  file, local_group, local_group_member, local_user and
  powershell_profile `ImportState` implementations now run under the
  resource-default deadline instead of blocking indefinitely on a
  hung session. A schema-wide coverage test
  (`TestTimeoutsValidatorCoverage`) guards against regressions.
- `winclient` (#565): a REPL request write that fails after a partial
  write is no longer retried on a fresh session. Previously every
  write error was classified as "never reached the REPL", but a
  partial write can be executed host-side with truncated stdin
  (e.g. at a base64-aligned boundary) — replaying it could double
  side effects or mask the real state (e.g. an account created with
  a truncated password, then replayed). Only zero-byte write
  failures retry; partial writes now surface as an
  ambiguous-outcome error (`replPartialWriteError`) inviting
  refresh/reconciliation.
- `winclient` (#564): the management-path `@@LOCALPORT@@` placeholder
  is now substituted only on the probe script's exact assignment
  line, instead of a global replace over every script. A user value
  containing the literal token (registry value, environment
  variable, description, file content) previously had it silently
  rewritten to the session's ephemeral port; such values now
  round-trip byte-for-byte. The probe still receives the executing
  session's source port at execution time.
- `windows_firewall_rule` (#559): the `local_address` /
  `remote_address` and `local_port` / `remote_port` validators now
  accept the full grammar Windows Firewall supports and Read/import
  produce — address keywords (`LocalSubnet`, `DNS`, `DHCP`, `WINS`,
  `DefaultGateway`, `Internet`, `Intranet`, `IntranetRemoteAccess`,
  `PlayToDevice`, `CaptivePortal` — the keywords other than `Any`
  optionally suffixed with `4`
  or `6`), IP-IP ranges, and port keywords (`RPC`, `RPCEPMap`,
  `Teredo`, `IPHTTPSIn`, `IPHTTPSOut`, `PlayToDiscovery`) — instead
  of rejecting them at plan time. The keyword sets were verified
  against a real Windows host (Server 2025), whose own error text
  enumerates them; the previously documented `Remoteinternet` and
  `RPC-EPMap` spellings are not accepted by the host cmdlet
  (`RPC-EPMap` folds to `RPCEPMap`). Imported system rules can now
  be declared verbatim in config and converge; keywords
  canonicalise to the host spelling in any casing. Invalid values
  (unknown keywords, reversed or mixed-family ranges, spaced or
  signed numeric ranges, shell metacharacters) are still rejected
  at plan time. The management-path guard's allow-retention check
  now uses a directional port predicate so keyword ports no longer
  count as provably covering on the proposed side. No schema
  attribute changed.
- `windows_certificate` (#554): a PFX bundle with several
  private-key-carrying certificates now imports only the tracked
  leaf. Previously every keyed certificate was added to the store
  but only the first was recorded in state, leaving the rest as
  untracked orphans (never removed at destroy, exportable when
  `exportable = true`), and a partial failure mid-loop orphaned the
  ones already added. Additional keyed certificates are now reported
  at apply as a warning naming their thumbprints; this resource does
  not store them, and their persisted private keys are removed
  best-effort after the leaf import (a key shared with a stored
  certificate is kept). A failed create leaves no certificate
  behind. Note for
  upgraders: bundles relying on the extra keyed certificates having
  been silently installed must split the bundle or use separate
  resources.
- `windows_legacy_package` (#553): `uninstall_args`,
  `uninstall_command` and the discovery-only `display_name_pattern`
  are now updatable in place instead of ForceNew. Correcting a wrong
  uninstall command previously planned a replacement whose Delete
  step ran the old, wrong command from state and blocked the apply;
  the corrected value is now recorded in state and used by the next
  uninstall. No schema attribute was added or removed. An `exe`
  configuration with neither `display_name_pattern` nor
  `uninstall_command` is now rejected at plan time (previously only
  at Create — so an import-adopted EXE resource whose config sets
  neither must now declare one, e.g. `display_name_pattern` set to
  the imported DisplayName, which is discovery-only and harmless),
  since both are now removable in place. Audit of the
  related ForceNew attributes: `windows_service.binary_path` stays
  ForceNew (the winclient Update path cannot change a service binary
  path in place), `windows_feature.include_sub_features` /
  `include_management_tools` stay ForceNew (they change the installed
  feature set), `windows_winget_package.override` stays ForceNew
  (install-time only; upgrades never re-apply it), and
  `windows_language_pack.source` stays ForceNew (install provenance).
- `windows_scheduled_task` (#550): updating a task whose triggers are
  exclusively `OnEvent` no longer accumulates `EventTrigger` XML nodes
  on every apply. The XML injection fragment now removes previously
  registered event triggers before appending the configured ones (and,
  for OnEvent-only updates, every leftover trigger element), so the
  registered trigger set always equals the configured set and the
  follow-up plan converges.
- `windows_partition` (#548): protected partition types — the EFI
  system GUID, `msr`, `recovery` (or its GUID) and MBR `0x27` — are now
  rejected at plan time (provider validators, backed by a winclient
  check and a host-side create guard). This is breaking by design for
  configurations using those values: they previously applied and then
  bricked the resource, because Read/Update/Delete refuse protected
  partitions. Recovery for an already-bricked partition: remove the
  resource from configuration/state (`terraform state rm`, since
  `terraform destroy` is refused too) and remove or re-type the
  partition out-of-band on the host (e.g. diskpart), then re-import or
  recreate as a normal (`basic_data`) partition.
- `windows_firewall_rule` (#544): a management-path lockout guard now
  refuses, fail-closed (`management_path_at_risk` /
  `management_path_unknown`, nothing applied), creating or updating an
  enabled inbound `Block` rule covering the SSH port the provider session
  arrived on, and disabling or deleting the inbound `Allow` rule covering
  it. This is breaking by design for configurations that would have cut
  the provider's own SSH session: such applies now error instead of
  severing the transport mid-apply. The new
  `unsafe_skip_management_check` attribute (default `false`, matching
  `windows_net_route` / `windows_net_ip_address`) bypasses the guard
  entirely. The guard is profile-blind — it does not determine which
  firewall profile the SSH session uses, so it can refuse a rule scoped
  to a profile that would not have blocked the session — and it likewise
  ignores local/remote address, program, service and interface-type
  scoping (a scoping-narrowing update to a covering `Allow` may pass
  unrefused, while a scoped `Block` may be refused despite not covering
  the session). A covering
  `Allow` is refused on removal without enumerating other rules, so a
  redundant second `Allow` for the SSH port cannot be proven to exist and
  the removal is refused anyway; set the opt-out for deliberate removals.
- `windows_local_group_member` / `windows_local_groups` (#561): a total
  member-read failure now errors (`enumeration_failed`, state preserved)
  instead of collapsing to an empty member list that removed the resource
  from state as if the membership were absent; a tier that
  authoritatively reports a confirmed-empty group still reads empty.
  The dead WMI tiers (the legacy WMI cmdlet is unavailable on PowerShell
  7) are replaced by CIM (`REFERENCES OF` `Win32_GroupUser` against the
  `Win32_Group` key path, plus a CIM group-name fallback), the
  `net localgroup` tier now checks its exit code and its member
  separator line, and `windows_local_groups` with `include_members` surfaces the
  failure instead of fabricating empty members (only a group that
  vanishes mid-read still degrades to empty). No schema change.
- `windows_eventlog`, `windows_timezone`, `windows_ntp`,
  `windows_firewall_profile` and `windows_power_plan` (#563): enabling
  `restore_on_destroy` after creation (false -> true in an update) now
  captures a snapshot of the live values at that update — before any
  host change — so a later destroy actually restores. The snapshot is
  the state live at enablement time, not the original pre-Terraform
  state an earlier enablement would have captured; the snapshot is
  dropped whenever an update runs with the flag disabled — including
  an import-time snapshot, which the first such update forfeits —
  and a subsequent enablement re-captures the then-live state. If
  the live state cannot be read at enablement, the update fails
  before changing the host instead of proceeding without a snapshot
  (destroy would otherwise restore nothing). An existing snapshot is
  still carried forward verbatim and never overwritten by an update. For `windows_power_plan`, an existing snapshot keeps its
  best-effort extension with pre-update values for newly added
  settings, and the owned (duplicated) plan record is preserved
  across toggles even though the restore payload itself is dropped
  while the flag is false. Create-time and import-time capture are
  unchanged.
- `windows_local_user` (#566): the perpetual diff on `account_expires`
  configs using a UTC offset (e.g. `+01:00`) or fractional seconds is
  fixed by normalizing the planned value in ModifyPlan to the canonical
  UTC seconds form Windows reads back (fractional seconds truncated).
  Offset and fractional forms remain accepted; the first plan after
  upgrading may show a one-time planned-value canonicalization. Stored
  instants are unchanged for plain-`Z` seconds configs.
- `windows_local_user`, `windows_scheduled_task` (#569): breaking
  validation — `password_wo` (and `principal.password_wo`) now requires
  the matching `password_wo_version` at plan time, matching the
  `windows_service` / `windows_file` siblings. Configurations that set a
  WriteOnly password without its version counter previously planned
  cleanly but could never rotate (and, on scheduled tasks, a defaulted
  version of 0 masked the omission); they now fail validation with a
  clear diagnostic. Create-time `password_wo` users must add
  `password_wo_version = 1` (for scheduled tasks, any explicitly
  configured version — presence, not value — satisfies the check).
  Rotation with a version bump is unchanged, and reusing the same
  version with a new `password_wo` value remains a no-op by design, as
  on all sibling resources: the version counter, not the (undiffable)
  WriteOnly value, drives rotation.
- `windows_iis_binding` (#571): breaking validation — an `https` binding
  without `certificate_thumbprint` is now rejected at plan time (and by
  the winclient Create path) instead of creating a certless TLS listener.
  Configurations that relied on a certificate bound out-of-band (e.g. via
  `netsh http add sslcert`) must now set `certificate_thumbprint` to bring
  the certificate under management. The certless hostile-SNI shape
  (`require_sni = true` with a hostile host header, which cannot carry a
  certificate) remains legal by design. Separately, a `Start-Website`
  failure during create (site `serverAutoStart`) is no longer swallowed:
  the binding is still created and recorded in state, and the failure
  surfaces as a `Site auto-start failed` warning carrying the start error.
- `windows_firewall_profile` (#545): the SSH lockout guard is stricter and
  now also covers `restore_on_destroy`. Coverage requires an enabled
  inbound `Allow` rule that truly admits the provider session: with
  `allow_local_firewall_rules = false` only non-local (Group Policy)
  store rules count, remote/local address scoping must cover the SSH
  client/server addresses (keywords such as `LocalSubnet` are treated
  conservatively as not covering), program scoping must admit `sshd`,
  service scoping must admit `Any`/`sshd`, interface-type scoping must be
  `Any`, and a covering enabled inbound `Block` rule defeats coverage. A
  `NotConfigured` default inbound action on an enabled profile is now
  treated as effectively blocking. A restore that would lock out the
  session is refused fail-closed (`would_lock_out`, nothing applied,
  resource state retained) instead of being applied blind. This can
  newly refuse applies that previously passed (for example tightening a
  profile whose only SSH allowance is a locally stored rule while
  `allow_local_firewall_rules = false`). The new
  `unsafe_skip_management_check` attribute (default `false`, matching
  `windows_firewall_rule`) bypasses the guard on apply and on restore.
- `windows_local_user`, `windows_local_group` (#546): host-side
  operations — create, read, update, password rotation,
  enable/disable, delete, import and both singular data sources —
  now refuse on a domain controller (`DomainRole >= 4`) with a typed
  `unsupported_on_domain_controller` error, mirroring the inventory
  data sources (`windows_local_users` / `windows_local_groups`), which
  already refused. Pre-existing Go-side validations (e.g. CRLF
  password, built-in account) retain their existing errors. On a
  domain controller the `Microsoft.PowerShell.LocalAccounts` cmdlets
  address the domain database, not local accounts, so managing them
  there was never valid.
  There is no opt-out attribute. This is breaking for configurations
  targeting a domain controller: apply, refresh, import, the singular
  data sources and even `terraform destroy` now fail fast instead of
  acting on domain accounts. A refresh failure keeps the existing
  state (it is not treated as drift/removal); to retire a pre-fix
  resource recorded in state against a domain controller, run
  `terraform state rm` on it and remove it from configuration —
  `terraform destroy` will refuse. Member servers and workstations are
  unchanged: the guard only fires at `DomainRole >= 4`. Out of scope:
  `windows_local_group_member` is unaffected by this change.
- `windows_local_group_member`, `windows_file_acl`,
  `windows_smb_share` (#547): identity
  matching is now strict about qualifiers. A qualified declared identity
  (`DOMAINE1\svc-app`) no longer matches the same account name reported
  under a different domain or machine qualifier — previously the bare
  account name was compared on both sides, so `DOMAINE1\svc-app` ACEs could
  silently match a different domain's trustee (including in FileACL
  authoritative reconciliation), and a qualified group-member lookup could
  bind another host's or domain's same-named member. The bare fallback is
  now one-way: a bare declared/requested name still matches a qualified
  observed name, and exact (case-insensitive) qualified names and SIDs
  match as before. Tradeoff: qualified local identities stop matching
  after a machine rename — use a bare name or a SID for those, both of
  which are still supported. Additionally, a bare
  `windows_local_group_member` import ID or data-source `member_name`
  that matches members under multiple qualifiers now errors as ambiguous
  (listing every candidate name and SID) instead of silently binding the
  first match; qualify the name or use the member SID import form. The
  same-class fix applies to `windows_smb_share` trustee matching.
- Provider configuration (#552): an attribute explicitly set in HCL —
  including to an empty string, e.g. `password = ""` or `host_key = ""` on
  an aliased provider — is now honoured over its `WINDOWS_*` environment
  fallback instead of being silently refilled from the environment, so a
  credential or host pin configured for one provider instance is never
  offered to another host. Unset attributes are unchanged and still fall
  back to the environment. This is breaking for configurations that relied
  on `""` being refilled from the environment (undocumented behaviour):
  such configurations now fail loudly downstream with a
  missing-credential/host/username error instead of connecting with the
  environment value.
- `windows_smb_share` (#557): configuring no access set at all now emits a
  plan warning ("No access set configured: Everyone:Read default remains")
  instead of silently keeping the Windows default `Everyone:Read` grant on
  the share. This is warning-only: unmanaged mode is retained and no host
  change is made, so existing shares keep their current access list.
  Configure any one of `full_access`, `change_access`, `read_access` or
  `no_access` — including an empty set such as `read_access = []`, which
  manages authoritatively to no access at that level — to control access
  explicitly and silence the warning. Configurations that set at least one
  access set behave as before.
- `windows_certificate` (#562): `exportable` is now observed from the host
  on read-back instead of echoing the planned value, so adopting a
  certificate whose private key is exportable under `exportable = false`
  (including via `terraform import`) shows as drift and forces replacement
  through the existing `RequiresReplace` modifier; a keyless or unreported
  key keeps the configured/default `false`. If a PFX-sourced certificate
  loses its private key out-of-band (e.g. `certutil -delkey`),
  `has_private_key` refreshes to `false` and the next plan forces
  replacement on `pfx_wo_version` to re-import the configured bundle.
  PEM-sourced certificates and PFX certificates that still carry their key
  are unchanged. A PFX bundle containing no private key is now rejected at
  create (`certificate_no_private_key`) instead of importing keyless —
  such a resource would be replaced on every plan — so public-only
  material must use `certificate_pem`.
- `windows_dsc_resource` (#567): string-typed DSC secret properties can now
  be supplied through the new write-only `properties_wo` map (with the
  `properties_wo_version` rotation counter, mirroring
  `credential_properties_wo`) instead of plain `properties`, so their
  values never persist in state or plan; `current_state_json` redacts them
  (the property names — never values — are remembered in provider private
  state so refresh redacts too), and they never feed the Terraform ID
  hash. A name-only plan-time warning flags secret-sounding names
  (`password`/`secret`/`token`/`apikey`/`api_key`/`credential`) left in
  plain `properties` or `destroy_properties` (false positives possible,
  e.g. a boolean `PasswordNeverExpires`). As a backstop, Get-output
  redaction is always on for string-typed secret-sounding properties
  regardless of recorded names, covering the data source and refreshes
  predating the first post-upgrade apply (non-string types such as a
  boolean `PasswordNeverExpires` are retained). Residuals: no real DSC
  module fixture was available to verify against (coverage is
  synthetic-schema unit tests; hosts echoing write-only values from `Get`
  in cleartext is assumed, not observed); array-typed (`string[]`) secret
  properties have no write-only channel and stay in plain `properties`
  (warning only); `destroy_properties` has no write-only channel
  (warning only); a write-only property used as the sole identity (Key)
  property contributes nothing to the ID hash (credential precedent), so
  instances differing only there collide; innocuous-named string secrets
  (e.g. a `Value` or `Passphrase` property containing no listed substring)
  are name-heuristic blind spots — the resource path covers them only
  after the first apply recorded their exact names, while the data source
  and pre-first-apply refresh cannot. The PSCredential flow
  (`credential_properties_wo`) is unchanged.
- `windows_domain_membership` (#541): rotating
  `join_credential.username`, `join_credential.password` or
  `join_credential.password_wo` no longer forces replacement. The
  credential is an action input (used to join/unjoin), not desired host
  state, so rotation is now an in-place, state-only update with no
  remote change or reboot — previously replacement re-joined an
  already-joined host and failed with `already_joined`. The rotated
  `password` is persisted to state so a future destroy with
  `unjoin_on_destroy = true` uses it; switching to `password_wo` purges
  any previously persisted password. `domain`, `ou_path` and `server`
  still force replacement.
- `windows_firewall_rule` (#543): `name` containing PowerShell wildcard
  characters (`*`, `?`, `[`, `]`, backtick) is now rejected at plan time
  (resource and data source), on `terraform import`, in the data source
  Read, and by the winclient Create/Update/Delete paths (`invalid_input`,
  before any script is dispatched). Previously the `NetFirewallRule -Name`
  wildcard expansion could match and modify or delete unmanaged rules.
  Resource refresh (`Read`) is deliberately not guarded so existing rules
  keep refreshing — but this is a breaking change for pre-existing managed
  rules whose literal names contain the rejected characters: they can no
  longer be planned, updated, destroyed or imported. Escape hatch:
  `terraform state rm` the resource, remove the rule out-of-band with an
  exact filter (`Get-NetFirewallRule | Where-Object Name -eq '<literal>' |
  Remove-NetFirewallRule`), then recreate or re-import it under a
  wildcard-free name. Names without the rejected characters are unaffected.
- `windows_feature`, `windows_capability` and
  `windows_legacy_package` (#549): a configured `name` (feature and
  capability) or `product_id` (legacy package) whose casing differs from
  the host-reported canonical casing no longer breaks apply with an
  "inconsistent result after apply" error or loops on perpetual
  replacement. `id` keeps the canonical host casing, while `name` and
  `product_id` preserve the configured spelling when it matches the host
  value case-insensitively, and a case-only spelling change no longer
  forces replacement. Existing state converges on the next apply without
  recreation.
- `windows_service` (#551): `status` drift is now visible and corrected.
  `status` is now Optional+Computed and `Read` writes back the observed
  runtime state instead of echoing the prior desired value, so stopping
  a `Running`-configured service out-of-band (or starting a
  `Stopped`-configured one) surfaces a non-empty plan and the next apply
  re-enforces the configured state. Previously the echoed desired value
  made the plan report "No changes" and the service was never restarted.
  Observe-only users (no `status` configured) are plan-neutral via
  `UseStateForUnknown`: `status` is populated with the observed state
  after the first Read. `current_status` is retained (back-compat
  duplicate of the same observed value).
- `windows_iis_app_pool`, `windows_iis_site` and `windows_iis_binding`
  (#555): a name containing a backtick (a legal IIS name character, and
  the PowerShell wildcard escape character) is now wildcard-escaped
  consistently on every `-Name` selection — delete, start/stop, cleanup
  and the site/binding read paths — so e.g. deleting pool ``a`b`` can no
  longer collapse onto a coexisting pool named `ab`. App-pool creation
  still receives the literal configured name. No schema change; names
  without a backtick are unaffected.
- `windows_feature`, `windows_legacy_package`, `windows_language_pack`
  and `windows_winget_package` (#556): apply/delete now fail loudly when
  a post-condition is unmet instead of recording a false success.
  `windows_feature`: a `Success=false` cmdlet result, a feature still not
  `Installed` after install, or still `Installed` after uninstall is an
  error (`install_failed` / `uninstall_failed`), and a persisted
  not-installed state now forces a reinstall update on the next plan.
  `windows_legacy_package`: an installer that reports success but leaves
  no detectable Uninstall entry — including an EXE install that merely
  adopts a pre-existing matching entry unchanged — is now
  `install_not_detected` and keeps the installer log. EXE installs
  configured with `uninstall_command` only (no `display_name_pattern`)
  keep working: they are read back by an exact `name` match, and now fail
  loudly only when no entry with that exact name is detected.
  `windows_language_pack`:
  Add is verified installed afterwards and Delete is verified removed
  afterwards (`install_failed` / `remove_failed`); previously swallowed
  optional-FoD/DISM removal errors now surface, and DISM package matching
  requires both the tag and a `Language*Pack` token. Delete also cleans
  up optional-FoD/DISM residue on retries where the pack itself is
  already gone. `windows_winget_package`:
  a package missing or off-pin after install is `install_not_converged`
  (and an empty version after upgrade is `upgrade_not_converged` even
  unpinned). Packages whose installed version winget cannot report will
  now fail every install/upgrade until the version is detectable.
  Breaking-ish: previously-green applies may now fail when
  the post-condition is unmet; re-running `terraform apply` converges
  once the cause is fixed. No schema change.
- `windows_ssh_server` (#558): the managed inbound firewall rule is now
  addressed by a deterministic unique rule name
  (`Terraform.windows_ssh_server.sshd`, stamped alongside the unchanged
  display name) instead of the shared display name, so only the
  Terraform-managed rule is modified or removed when same-named
  duplicates exist. Removal failures now surface as errors (absence is
  re-verified by name) instead of being swallowed, and
  `firewall_enabled` is judged on that unique rule only (enabled,
  Allow, Inbound, TCP, effective port) — a disabled or mis-scoped
  same-named rule no longer reads as present. Existing deployments
  migrate on the next apply (one-time reconverging apply): with
  `firewall_enabled = true` the unique rule is created first, then
  shape-matching legacy duplicates (Inbound/TCP/Allow on the effective
  port, any enabled state) are removed individually by their own name;
  with `firewall_enabled = false` the apply removes the unique rule
  *and* any such legacy shape-matching rules, so no legacy opening
  survives while state already reads `firewall_enabled = false`.
  Destroy likewise removes the unique rule plus any legacy
  shape-matching duplicates. Foreign same-display-name rules with a
  non-matching shape are untouched, and a failed legacy removal on the
  `true` path leaves the unique rule in place so a retry converges.
  Note `firewall_enabled` may read `false` until the first apply after
  upgrading, even though a legacy rule still opens the port; legacy
  shape matching is evaluated at the live effective port (port 22 on
  destroy when no config is present), so a legacy rule left over from
  a previous port is not shape-matched. No schema change.
- `windows_registry_value` (#560): `expand_environment_variables = true`
  now converges. `value_string` always holds the raw (unexpanded) value,
  and the expanded form is exposed in the new computed
  `value_string_expanded` attribute (null when the flag is off).
  Previously Read returned the expanded value into `value_string`, so a
  `%VAR%`-style config produced a perpetual diff. Switching
  `value_string` back to the raw `%VAR%` form converges on refresh with
  no registry write; keeping the expanded form in config instead earns
  one in-place update that rewrites the registry value to that literal
  (losing the `%VAR%` token). Values created directly with an expanded
  config are unaffected (the registry already holds that literal, so
  raw state equals config). The data source now accepts `name = ""`
  to read the Default (unnamed) value (only the NUL-byte restriction of
  the resource applies), and its `value_string`, `value_strings` and
  `value_binary` attributes are now Sensitive (display change only);
  its `expand_environment_variables` semantics are unchanged (the
  expanded form is selected into `value_string` when the flag is on).
- `windows_dsc_resource` (#660): the secret-sounding property-name
  heuristic is widened — `privatekey`, `passphrase`, `connectionstring`,
  `accesskey`, `sharedkey`, `encryptionkey`, `signingkey` and `authkey`
  substrings are now recognised (case- and underscore-insensitively,
  through one shared matcher) by both the plan-time warning validator
  and the always-on `current_state_json` redaction, which now also
  covers secret-sounding string[] properties (bool/int properties such
  as `PasswordNeverExpires` stay retained). A new write-only
  `properties_wo_list` attribute carries secret values for string[]-typed
  DSC properties (sharing the `properties_wo_version` rotation counter):
  values travel on stdin, never persist in state or plan, are redacted
  from `current_state_json` and excluded from the ID hash. Secret
  properties of other types (bool, integer, embedded) still have no
  write-only channel and must stay in `properties` (documented
  limitation). The `destroy_properties` warning is now explicit that
  values persist in state, plan and history with no write-only channel
  at destroy time; remove the secret requirement from the destroy
  configuration or clean up out-of-band and `terraform state rm`.

## [0.7.0] - 2026-12-24

### Resources

#### Added

- `windows_update_settings` resource: manages the client-side Windows
  Update settings (WSUS intranet service, target groups, per-class scan
  sources, Automatic Updates, restart/active-hours, quality-update
  deferral and compliance deadlines, end-user access locks) via the
  `WindowsUpdate.admx` policy registry keys as a tri-state singleton
  (null = Not Configured, the registry value is deleted; explicit
  false/0 = Disabled, DWORD 0 is written). Destroy removes every
  managed value. Import by the fixed ID `windows_update_settings`;
  `timeouts` default to 10m.
- `windows_powershell_module` resource: declaratively ensures a PowerShell
  module is present machine-wide (AllUsers scope) via PSResourceGet
  (`Install-PSResource` / `Get-InstalledPSResource` /
  `Uninstall-PSResource`) over SSH + PowerShell, optionally at a pinned
  exact version (in-place updates; `allow_prerelease` gates prerelease
  installs). Requires PowerShell 7.4+ (`pwsh`) with
  `Microsoft.PowerShell.PSResourceGet` on the target host and a repository
  (default `PSGallery`) already registered host-side — installs always
  pass `-TrustRepository -AcceptLicense -Confirm:$false` (naming the
  repository in config is the trust decision) and never fall back to
  CurrentUser scope. Import by bare module name.
- `windows_powershell_profile` resource: declaratively manages a
  PowerShell profile file (`$PROFILE`) on a remote Windows host — the
  path is resolved host-side from `edition` (`pwsh`/`powershell`) ×
  `profile_type` (never configured, never guessed) and content comes
  from exactly one of `content` / `content_base64` / `content_wo` +
  `content_wo_version` / `source`, encoded with `encoding` (`utf8bom`
  default) and written verbatim with SHA-256 drift detection. Primary
  use: a machine-wide profile that auto-loads modules installed by
  `windows_powershell_module`. Import by composite
  `<edition>:<profile_type>` ID.
- `windows_winget_package` resource (#527): opt-in `track_latest` mode
  (`version` must be null) that converges the installed package to the
  latest catalog version whenever a strictly newer version is known —
  tracked upgrades never downgrade and never re-apply `override` — plus
  computed `available_version` and `is_update_available` attributes
  (empty `available_version` means unknown, not a guarantee of being
  up to date).

#### Changed

- `windows_winget_package` resource (#527): `version = "latest"` (any
  case) is now rejected at validation time pointing to
  `track_latest = true`; previously it passed validation and failed
  remotely as version_not_available.

### Data Sources

#### Added

- `windows_update_settings` data source: reads the current client-side
  Windows Update settings without managing them — the same tri-state
  `WindowsUpdate.admx` policy configuration as the twin resource
  (absent value = null/Not Configured, explicit false/0 = Disabled),
  plus `reboot_required` and the COM pending-update status
  (`pending_update_count` always equals `len(pending_update_titles)`,
  with last scan/install times). Singleton with no lookup keys; the
  Terraform ID is the fixed marker `windows_update_settings`. The COM
  pending search is fail-closed (a stopped `wuauserv` or failed search
  is a read error, never a fabricated zero) and is bounded by
  `timeouts.read`, defaulting to 10m.
- `windows_powershell_module` data source: reads the observed
  AllUsers-scope state of a PowerShell module via PSResourceGet without
  managing it — lookup by `name` with an optional exact `version` filter;
  reports `installed_version` and `description`, synthesizes `id` from the
  canonical host-casing module name, and errors `not_found` when the module
  (or the pinned version) is absent from AllUsers scope (CurrentUser-only
  and inbox `$PSHOME` modules included). Requires PowerShell 7.4+ (`pwsh`)
  with `Microsoft.PowerShell.PSResourceGet` on the target host.
- `windows_powershell_profile` data source: reads the observed metadata
  (resolved path, SHA-256, size, last write time) of an existing
  PowerShell profile file on a remote Windows host without managing it —
  lookup by `edition` (`pwsh`/`powershell`) × `profile_type`, synthesizes
  `id` as `<edition>:<profile_type>`, and errors `not_found` when the
  profile file is absent. Metadata-only: profile content is never
  returned. `current_user_*` types resolve against the SSH session
  account's profile.

#### Changed

- `windows_winget_package` data source (#527): `available_version` and
  `is_update_available` now return real values (strictly-newer
  availability from the catalog probe) instead of hardcoded stubs.

## [0.6.0] - 2026-12-23

### Resources

#### Added

- `windows_capability` resource: manages a single Windows Capability
  (Feature on Demand) via `Get/Add/Remove-WindowsCapability` — installs
  only if not present, destroy removes only if present. One capability
  per resource (use `for_each` over a set of names for batch installs);
  optional on-host `source` payload with `limit_access` (never passed to
  reads/removes); `install_state`/`installed`/`display_name` observed on
  read and `restart_pending` plus a reboot-required warning (the provider
  never reboots automatically). Import by exact capability name (e.g.
  `OpenSSH.Server~~~~0.0.1.0`).
- `windows_pagefile` resource (#498): manages the Windows virtual-memory
  pagefile pending configuration singleton on the target host — the
  registry `PagingFiles` value plus the `Win32_ComputerSystem`
  `AutomaticManagedPagefile` flag (flag written first, then the registry
  value, with best-effort rollback and post-write verification). Either
  `automatic_managed = true` lets Windows manage sizes for all drives, or
  `volumes` lists per-drive entries (`drive_letter`, `initial_size_mb`,
  `maximum_size_mb` — the `0`/`0` pair is the system-managed sentinel and
  custom sizes are at least 2 MB — or `no_pagefile = true` assertions).
  Drift compares the pending configuration only; `active_volumes` projects
  the `Win32_PageFileUsage` runtime state and `reboot_required` reports a
  pending reboot with a warning diagnostic (the provider never reboots the
  host). The resource ID is the host MachineGuid; delete is state-only
  unless `restore_on_destroy` re-applies the snapshot captured at creation
  (or import) time. Import by any non-empty ID (the live pending
  configuration is adopted). `timeouts` default to 10m.

#### Changed

- `windows_ssh_server` resource (#521): enhanced surface — advanced
  directives (`kex_algorithms`/`ciphers`/`macs`/`host_key_algorithms`,
  `authentication_methods`, `listen_addresses`, `address_family`,
  `protocol`, `log_level`, `syslog_facility`, `max_auth_tries`,
  `max_sessions`, `max_startups`, `login_grace_time`,
  `client_alive_interval`, `client_alive_count_max`), `subsystems`,
  managed `match_blocks`, `extra_config_lines`, managed `host_keys` with
  `host_key_regenerate_on_change` rotation (strict SYSTEM ACLs before
  swap), and computed `authorized_keys_paths`. Provisioning is delegated
  to `windows_capability` (`OpenSSH.Server~~~~0.0.1.0`) — this resource
  never installs or uninstalls OpenSSH.

### Data Sources

#### Added

- `windows_capability` data source: reads the observed state of a single Windows Capability (Feature on Demand) without managing it — lookup by exact `name` (e.g. `OpenSSH.Server~~~~0.0.1.0`); reports `display_name`, `install_state` and `installed` (true exactly when Installed; NotPresent/Staged/pending states still succeed) plus `restart_pending`; a name absent from the host catalog is a hard read error.
- `windows_pagefile` data source: singleton read-only view of the Windows pagefile pending configuration without managing it — no lookup keys; reports the pending `automatic_managed` mode, the per-volume `volumes` (`no_pagefile` always `false`: drives absent from the pending registry value are never synthesised as assertions), `total_initial_size_mb`/`total_maximum_size_mb` (zero in automatic mode), the runtime `active_volumes` and `reboot_required` when pending changes still need a reboot to take effect. The Terraform ID is the host MachineGuid; `timeouts.read` defaults to 10m like the twin resource.

#### Changed

- `windows_ssh_server` data source (#521): full effective view —
  advanced gap-4 directives, `subsystems`, managed `authorized_keys`
  with `authorized_keys_paths`, **all** effective `match_blocks`
  (managed and unmanaged), `global_directives`, raw `effective_config`,
  discovered `host_keys` and `host_public_keys`.

### Changed

- `windows_ssh_server` upgrade notes: `config_hash` is now computed
  with the v2 canonical form (advanced directives, `HostKey` lines,
  subsystems, extra lines and managed `Match` blocks included), so
  its value changes exactly once on upgrade even when `sshd_config`
  is untouched — computed-only, with no resource replacement and no
  forced restart (an empty follow-up plan). Duplicate-directive
  parsing now follows sshd semantics: first occurrence wins for
  singleton directives (superseding the former last-wins reading),
  while `Port`/`ListenAddress`/`HostKey`/`Subsystem` still collect
  every occurrence. Destroy semantics are unchanged in effect but
  now documented explicitly: `terraform destroy` strips **all**
  managed-keyword directive lines from `sshd_config` — every
  advanced directive, every `Subsystem` line (including a
  pre-existing default `sftp` subsystem this resource never
  configured) and every `HostKey` line — plus the managed
  `extra_config_lines`/`Match` marker blocks, restoring the legacy
  five defaults and leaving sshd running; unmanaged Match blocks,
  unknown directives and key files themselves are left untouched
  (host key files remain on disk as residue).
- Dependencies: `golang.org/x/crypto` 0.60.0 → 0.61.0, with
  `golang.org/x/sys`, `golang.org/x/text`, `golang.org/x/tools` and
  `golang.org/x/mod` (#510).
- Dependencies: `golang.org/x/crypto` 0.61.0 → 0.62.0, with
  `golang.org/x/net` 0.64.0 → 0.65.0 (#523).

### Fixed

- `windows_file`: `terraform validate` no longer falsely rejects a
  variable/local/ternary-derived `source_url_sha256` as missing — the CV-4
  (`download_on = "target"`) check and the plaintext-HTTP digest gate now
  defer to plan when the digest (or `download_on`) is unknown; a known
  missing digest still errors, and at apply a digest still unknown (resolved
  from config, falling back to plan) is refused before any plaintext-HTTP
  download is fetched (#518).
- `windows_ssh_server`: detached sshd restarts/stops are now verified
  before the apply returns success, and managed host-key ACLs are
  purge-then-verified by SID. Previously a restart-triggering apply
  reported `service_state=running` from the pre-restart read-back even
  when the detached restart failed to bring sshd back (false success
  over a dead sshd, the sole management channel), and a rotated host
  key could swap in carrying an extra explicit ACE that sshd refuses.
  Applies that restart sshd now wait (bounded, context-aware; 120 s
  restart / 60 s stop budgets) for sshd to verifiably return — a fresh
  authenticated read, or a capture-only banner/host-key-fingerprint
  proof that never relaxes host-key verification — and fail loudly
  with no state persisted if sshd does not return within the budget
  (behavior change: such applies now error instead of exiting 0);
  `stopped` is likewise verified before success instead of being
  eventually consistent. Host-key repair now removes every
  non-allowlisted ACE and re-reads the ACL, requiring owner SYSTEM
  (`S-1-5-18`) and FullControl ACEs for SYSTEM and Administrators
  (`S-1-5-32-544`) only, throwing before any swap/restart on residue.
- `windows_ssh_server`: omitting previously configured lists (gap-4,
  `host_keys`, `subsystems`, `match_blocks`) now plans empty (prior
  state preserved via `UseStateForUnknown` plus a `ModifyPlan` rescue
  of the computed trio) instead of a perpetual known-after-apply diff
  on `host_key_fingerprints`/`config_hash`/`authorized_keys_paths`
  that made the follow-up plan exit 2. The rescue compares
  `host_keys` on type/bits/path only, restores nested
  fingerprint/public_key from prior state, and resets copied
  bits/path to unknown on a cross-type retype so a retyped key never
  inherits a stale fingerprint; real changes still plan and apply
  normally, and `config_hash` is never planned from prior state on a
  real change.
- `windows_ssh_server`: three acceptance-driven fixes. Managed
  `match_blocks` read-back no longer drops the first block (the
  globals/tail split now starts at the first managed-match
  `# BEGIN` marker, and kept globals strip match markers, so
  rewrites and destroy leave no orphan `Match` segments; files
  already contaminated by the old bug keep their orphan blocks as
  unmanaged tail — restore such an `sshd_config` out-of-band once).
  Every `sshd -t` validation (candidate, live recheck, delete
  candidate) is now time-bounded (30 s, process killed on expiry):
  a candidate that makes `sshd -t` hang fails loudly as
  `invalid_config` naming the timeout with the live config
  untouched, instead of hanging the apply and orphaning remote
  processes. `host_key_fingerprints` (both twins) now returns bare
  SHA256 fingerprint tokens instead of whole `ssh-keygen -l`
  lines (behavior change: elements lose the bits/comment/`(TYPE)`
  parts; consumers needing those use
  `host_keys[].type`/`bits`/`path`/`public_key`, and comment-only
  `.pub` changes no longer churn the computed list).

## [0.5.0] - 2026-12-19

### Security

- `windows_legacy_package`: installer logs no longer persist secrets in
  clear text on the host by default (#346). A verbose MSI log records
  public property values, so secrets passed via `install_args` were
  written to `$env:TEMP\windows_legacy_package\` (or `log_path`) and kept
  there, while `install_args` itself was visible in plan output and state.
  New WriteOnly `install_args_wo` (+ `install_args_wo_version` rotation
  counter, following the `*_wo_version` convention) is concatenated after
  `install_args` at exec time and never persisted in state; new `keep_log`
  (bool, default `false`, updatable in place) deletes the installer log
  after a successful run and keeps it after failure for troubleshooting.
  Set `keep_log = true` to preserve the previous behaviour. Note:
  `uninstall_args` stays a plain persisted attribute (WriteOnly values are
  unavailable at destroy time), so never put secrets there — and the MSI
  uninstall log honors `keep_log` the same way.

### Breaking

- `windows_scheduled_task`: `triggers` is now a Set of trigger objects
  (was a List), and the nested `days_of_week` is now a Set of strings
  (was a List) (#324). Configurations need no change — HCL list literals
  convert to sets — but a reorder of triggers or weekdays no longer
  produces a diff. Element references such as `triggers[0].type` no longer
  work on sets: use `tolist(triggers)[0].type` or `one(triggers).type`
  (the data source likewise exposes `triggers` as a set). Two triggers with
  identical attribute values now collapse to a single set element, so
  duplicate identical triggers must be disambiguated (e.g. distinct
  `start_boundary`) instead of listed twice. The `windows_scheduled_task`
  data source exposes the same shapes as sets. State upgrade: prior state containing List values is
  upgraded automatically (v0 -> v1: element values are preserved, only the
  collection kind changes). If a stale state needs manual repair, use
  `terraform state rm` followed by `import`.

- `windows_file`: `attributes` is now a Set of strings (was a List)
  (#324). Configurations need no change and a reorder of attributes no
  longer produces a diff. State upgrade: prior state containing a List is
  upgraded automatically (v0 -> v1, values preserved). If a stale state
  needs manual repair, remove it (`terraform state rm`) and re-import the
  file (content below the import ceiling is read back; otherwise the first
  apply rewrites the file and converges).

- `windows_directory`: the `ensure` attribute (`present`/`absent`) is
  removed (#319). The resource always manages presence: create adopts an
  existing directory, a directory removed out-of-band drops from state,
  and removal is done by destroying the resource (with
  `recursive_delete` controlling non-empty deletes). For
  `ensure = "absent"`, delete the entire `windows_directory` resource
  block and apply (or `terraform destroy -target
  windows_directory.<name>`); do not just delete the `ensure` line.
  State upgrade: prior state containing `ensure` is upgraded automatically
  (the attribute is dropped). The common `ensure = "present"` case converges
  on the next refresh/plan; if a stale state needs manual repair, use
  `terraform state rm` followed by `import`.

- `windows_certificate` data source: `most_recent` now defaults to `false`
  (#328). A subject lookup matching several certificates without an explicit
  `most_recent = true` is an ambiguous-lookup error instead of silently
  resolving to the most recently issued one. Configs relying on the old
  silent pick must set `most_recent = true` explicitly.

### Changed

- Data source hygiene, safe subset (#328):
  - `windows_local_users` / `windows_local_groups`: the shared per-element
    schema builders no longer panic on an unsupported attribute type; they
    return an error diagnostic instead, so a future attribute addition fails
    closed at schema build time.
  - `windows_hostname` Delete is now a pure no-op: no client call is issued
    on destroy (previously it delegated to the documented no-op
    `HostnameClient.Delete`). There is no `restore_on_destroy` flag on this
    resource — a computer name cannot be "un-renamed" — so destroy only logs
    a warning and drops the resource from state.
  - Provider schema validation is stricter: `port` must be 1-65535 and `host`
    must be non-empty when explicitly configured (both still Optional; null
    keeps the `WINDOWS_HOST` / `WINDOWS_PORT` env fallbacks). The `timeout`
    duration parsing diagnostic in Configure is unchanged (already covered).
  - Collection data source IDs are documented as query-IDs (hex SHA-256 of
    the normalised filter set) in the `id` descriptions of
    `windows_network_adapters`, `windows_local_groups` and
    `windows_installed_software`.
  - Verified, no change needed: no singleton data source sets a literal
    `"current"` ID in provider code (remaining `current` strings are test
    labels, import IDs and acc-test resource names).
  - Deferred with notes: schema `Default`s for data source inputs
    (`policy_store`, certificate `store_location`/`store_name`) are blocked —
    `terraform-plugin-framework` v1.19.0 data source attributes have no
    `Default` field (only resource schemas do), so the Go-resolved Read
    fallbacks stay; canonical observed member names as Computed attributes
    and `Configure`-time acceptance helpers are deferred as larger churn.

- Plan-time validation is stricter (fail fast at plan instead of at apply)
  (#324):
  - `windows_firewall_rule`: `local_port`/`remote_port` entries must be
    `Any`, a numeric port (`80`), or a numeric range (`8000-8100`).
  - `windows_file`: `attributes` entries must be one of `hidden`,
    `readonly`, `archive`, `system`, `temporary` (the `system`/`temporary`
    mutual exclusion is still enforced by the cross-field validator).
  - `windows_net_ip_address`: `prefix_length` must be 1-128 (the IPv4 1-32
    refinement against the address family is unchanged).
  - `windows_iis_app_pool`: `identity_username` must be non-empty and shaped
    like `DOMAIN\user` (including `BUILTIN\...` / `NT AUTHORITY\...`), a UPN
    (`user@domain`), or a bare local name.
  - `windows_scheduled_task` already validates `days_of_week` against the
    weekday enum and `triggers` size at plan time; no change there.
  - `windows_scheduled_task.triggers`, its nested `days_of_week`, and
    `windows_file.attributes` are now Sets (see Breaking above).

### Added

- `windows_ssh_server` resource (#515): manages the OpenSSH Server
  (sshd) singleton in place — `sshd_config` global directives (`Port`,
  `PasswordAuthentication`, `PubkeyAuthentication`,
  `PermitEmptyPasswords`, `StrictModes`) with atomic temp-file writes,
  `sshd -t` validation and restart only on effective config change, host
  key generation with strict ACLs, per-user `authorized_keys`
  management, plus the `sshd` service state/startup and the inbound
  firewall rule. Destroy never uninstalls OpenSSH (restores `Port 22` +
  pubkey defaults, leaves sshd running). Import by the fixed id `sshd`.
- New `windows_language_pack` resource: installs a Windows language pack
  via Features on Demand capability (`Add-WindowsCapability`) or DISM
  `.cab` (`Add-WindowsPackage`) and configures system/user UI language
  (`Set-WinSystemLocale` / `Set-WinUserLanguageList` /
  `Set-WinUILanguageOverride`), input methods and regional format
  (`Set-Culture`) with reboot tracking. One resource instance manages a
  single BCP-47 language tag (`language` is Required + ForceNew, the
  Terraform ID); multi-language setups use one instance per tag
  (`for_each` / `count`). `type` (`LanguagePack` / `LanguageInterfacePack`
  / `FeatureOnDemand`) and `install_via_capability` are ForceNew; UI,
  input-method, regional-format, optional Speech/Handwriting/OCR
  capabilities and `remove_unused_languages` pruning apply in place.
  `reboot_required` reports a pending reboot (the provider never reboots
  automatically). Import by BCP-47 tag (e.g. `fr-FR`).
- `windows_iis_binding` data source: reads the observed state of an existing IIS binding (site_name + binding_information) without managing it.
- `windows_partition` data source: reads the observed state of one existing partition without managing it — lookup by `disk_unique_id` plus `guid` (GPT) or `offset_bytes` (MBR); protected partitions are refused with `protected_storage`.
- `windows_dsc_resource` data source: reads the live state of one Windows DSC resource instance without managing it — lookup by `module_name` + `resource_name` with optional `module_version` pin and `properties` Test/Get input; reports `in_desired_state`, redacted `current_state_json`, `resolved_module_version` and `reboot_required` (Test/Get only, never Set; no credential inputs).
- `windows_language_pack` data source: reads the installed language pack state plus live UI/input/culture settings for one BCP-47 language tag without managing it — lookup by `language`; reports `installed`, `capability_name`, live `system_ui_language`/`user_ui_languages`/`input_methods`/`regional_format`, Speech/Handwriting/OCR FoD states and `reboot_required` (a missing pack is a hard read error).
- `windows_ssh_server` data source (#515): singleton read-only view of
  the OpenSSH Server (sshd) state without managing it — no lookup keys;
  reports the effective `sshd_config` global directives (`port`,
  `password_authentication`, `pubkey_authentication`,
  `permit_empty_passwords`, `strict_modes`), the `sshd` service
  `service_startup`/`service_state`, `firewall_enabled`, SHA256
  `host_key_fingerprints` and drift-detection `config_hash` (a missing
  sshd installation is a hard read error).
- `windows_legacy_package`: new `display_name_match` attribute
  (`legacy`/`wildcard`/`regex`/`exact`, default `legacy`) selecting how
  `display_name_pattern` is evaluated against `DisplayName` (#405).
  Previously the pattern was tried as a wildcard (`-like`) and then as a
  regex (`-match`) under a silent catch; `legacy` preserves that union
  bit-for-bit while `wildcard` (`-like` only), `regex` (`-match` only,
  unanchored — anchor with `^...$` for a full match) and `exact` (`-ceq`)
  are explicit. Invalid patterns in `wildcard`/`regex` mode now fail with
  `invalid_parameter` (pattern plus the .NET error) instead of matching
  nothing. The mode is discovery-only (changing it applies in place) and is
  ignored when `installer_type` is `msi`. State upgrade: v0 state is
  upgraded automatically (v0 -> v1 sets `display_name_match = "legacy"`),
  so existing configurations converge with no diff.

- Release supply chain (#352): `release.yml` now publishes only from a tag
  on `main` whose build, vet, unit tests and golangci-lint pass (the latest
  `testacc-windows` result is reported as a warning). Each release ships an
  SPDX SBOM per archive and a GitHub build provenance attestation covering
  every file in `SHA256SUMS`, verifiable with `gh attestation verify`. GPG
  signing of the checksums is unchanged.

- New `windows_dsc_resource` resource (#293): generic gateway managing one
  instance of any DSC resource on the target host through
  `Invoke-DscResource` (`Test`/`Set`/`Get`). Every operation first checks
  the Local Configuration Manager (`Get-DscLocalConfigurationManager`) and
  fails closed with `lcm_conflict` (with remediation text) when the node
  uses Pull refresh mode or reports a busy/pending LCM state; LCM settings
  are never changed. The resource schema is fetched per operation with a
  scoped `Get-DscResource -Name -Module` query (never unfiltered) and
  property values are coerced and validated pure-Go (string/int/bool/list,
  one-level embedded objects, ValueMap allow-lists, mandatory/Key checks).
  Convergence is Test-driven (`Set` only on drift, verified by a follow-up
  `Test`, else `not_converged`). Property values travel on stdin as a JSON
  document plus a separate credential line rebuilt server-side into
  `PSCredential` objects; only module/resource names reach the script body
  (via `psQuote`). Credential `Get` output is redacted (null-dropped) into
  the informational `current_state_json`, which never drifts.
  `module_name`/`resource_name` are Required + ForceNew, `module_version`
  pins an exact version (else the highest installed, reported in
  `resolved_module_version`), `properties` is a Required dynamic object,
  `credential_properties_wo` is an Optional Sensitive WriteOnly map keyed by
  property name (+ `credential_properties_wo_version` rotation counter,
  mirroring `windows_service`), `destroy_properties` is an Optional dynamic
  object applied with `Set` on destroy (full replacement, e.g.
  `Ensure = "Absent"`; unset means state-only destroy).
  `in_desired_state` reports the last `Test` outcome and is always planned
  as true so a failed Test produces an update plan; `reboot_required` warns
  (the provider schedules no reboot). The ID is
  `<module>|<resource>|<sha256 of the canonical key-properties JSON>` (Key
  properties, else mandatory, else sorted-all). Import is unsupported (the
  gateway cannot reconstruct property authorship; write matching config and
  let the first apply adopt the state). `timeouts` default to 30m
  (create/update/delete) and 10m (read). No data source in v1.

- New `windows_ntp` resource and `windows_ntp` data source (#287):
  manages the Windows Time service (W32Time) time source singleton on the
  target host — sync `type` (`NTP`, `NT5DS`, `AllSync`, `NoSync`), the
  ordered NTP peer list (`W32Time\Parameters\NtpServer`, `addr,flags`
  space-separated, flags default `0x9` and normalised lower-case), the
  `special_poll_interval_seconds` (`NtpClient\SpecialPollInterval`,
  16-86400), the `reliable` flag (`Config\AnnounceFlags` `5`/`10`), the
  NTP server role (`NtpServer\Enabled`) and the max
  positive/negative phase corrections. Writes go through
  `Set-ItemProperty` (values via `psQuote`) followed by
  `w32tm /config /update` (exit-code gated) and an optional
  `w32tm /resync /rediscover` whose failure is a warning, never an
  error; every apply re-reads and verifies. The `W32Time` service is set
  to `Automatic` start and started unless `manage_service` is false (for
  operators whose `windows_service` resource owns W32Time). No
  locale-dependent `w32tm` text is ever parsed: the registry is the
  source of truth and `/query /source` is read as an opaque peer name.
  Peers are required for `NTP`/`AllSync` and forbidden for
  `NT5DS`/`NoSync` (plan-time); warnings cover domain-joined hosts not
  using `NT5DS`, Group Policy overrides, an enabled Hyper-V time-sync
  provider and the UDP/123 firewall implication of the server role. The
  resource ID is the host MachineGuid; delete is state-only unless
  `restore_on_destroy` re-applies the snapshot captured at creation (or
  import) time. Import by any non-empty ID (the live time source is
  adopted). The data source is the singleton read-only view (same type
  name, `timeouts.read`). `timeouts` default to 5m.

- New `windows_eventlog` resource and `windows_eventlog` data source
  (#289): manages the size and retention policy of an existing event log on
  the target host (classic logs such as `Application`, `System`, `Security`,
  and modern channels such as `Microsoft-Windows-PowerShell/Operational`)
  through the .NET `EventLogConfiguration` API (`Get-WinEvent -ListLog`
  plus `SaveChanges()`). The log name is matched literally (a `/` in a
  channel name is part of the name, never a path or wildcard). `name` is
  Required + ForceNew (the Terraform ID); `maximum_size_bytes` (multiple of
  64 KiB, at least 1 MiB, plan-validated) and `retention` (`overwrite` /
  `Circular`, `archive` / `AutoBackup`, `retain` / `Retain`), `enabled` and
  `log_file_path` are Optional+Computed — only configured attributes are
  assigned before `SaveChanges()`, and the re-read state verifies every
  configured property took effect. Frequencies: `enabled = false` on a
  classic log fails closed with `unsupported`; shrinking below the current
  file size warns (Windows applies it after the next clear or archive);
  sizes above 4 GiB on classic logs warn; `retain` on the `Security` log
  warns at plan time (`CrashOnAuditFail` can halt the host); a Group Policy
  `MaxSize` / `Retention` / `AutoBackupLogFiles` value is reported through
  `policy_override` with a warning (the GPO value wins at the next refresh).
  Read drops a log removed out-of-band from state (`not_found`);
  `record_count` / `file_size_bytes` are Computed-only informational
  counters that never drift. Delete is state-only by default; with
  `restore_on_destroy` it re-applies the pre-existing values captured into
  private state at creation (or import) time. Import by exact log name. The
  data source looks up by `name` and reuses the sibling resource default for
  `timeouts.read`. `timeouts` default to 5m.

- New `windows_iis_binding` resource (#285): manages one IIS binding on a
  site on the target host (`New-WebBinding -SslFlags` / `Remove-WebBinding`,
  `AddSslCertificate` / `RemoveSslCertificate`). Identity is
  `<site>|<protocol>|<bindingInformation>` (e.g.
  `web|https|*:443:example.com`, IPv6 bracketed). `site_name`, `protocol`,
  `ip_address` (default `*`, netip canonical), `port` and `host_header`
  (lower-case) are ForceNew; `require_sni` (`SslFlags` bit 0, https plus
  host required), `certificate_thumbprint` (40 hex, https required) and
  `certificate_store_name` (`My`/`WebHosting`) update in place (remove plus
  re-add in one script). Create checks site-exists, then the global
  conflict scan (`already_exists` with an import hint on the site,
  `conflict` naming the other site), then the certificate (present in
  `Cert:\LocalMachine\<store>` with a private key) and the HTTP.sys SSL
  ownership (`ssl_binding_conflict`); the certificate is added with
  binding rollback on failure and the site auto-starts when its
  `serverAutoStart` asks for it. Binding the SSH management port (provider
  port or probed `ManagementPath` `ServerPort`) is refused fail-closed
  with `would_lock_out` before anything is applied. Read matches the exact
  binding; Delete removes the certificate first, then the binding
  (idempotent). `timeouts` default to 10m. No data source in v1.

- New `windows_volume` resource and `windows_volume` data source (#292):
  last of the storage trio — formats one partition on a data disk on the
  target host (`Format-Volume` / `Get-Volume` / `Set-Volume`) and manages its
  volume label in place. Identity is the Get-Volume UniqueId (the
  `\\?\Volume{...}\` object path); the hosting `partition_id` is the
  `windows_partition` ID (`<disk_unique_id>|<guid>` on GPT,
  `<disk_unique_id>|<offset>` on MBR, parsed with the shared
  `ParsePartitionID` helper). Create resolves the disk and the partition by
  the GUID/offset key (never the scan-time number), refuses protected
  storage fail-closed (shared guard with #290/#291), refuses
  already-formatted partitions with `already_formatted` unless
  `allow_format_existing` is set, then formats quick by default (`full_format`
  selects a slow full format) and re-reads. `partition_id`, `file_system`
  (`NTFS`/`ReFS`/`exFAT`/`FAT32`, canonicalized at plan) and
  `allocation_unit_size` (power-of-two 512 B-2 MiB, narrowed per file
  system; `NTFS` 512-65536, `FAT32` 512-32768, `exFAT` 512-2097152, `ReFS`
  4 KiB or 64 KiB only) are ForceNew — changing `file_system` plan-warns
  that replacement reformats and destroys data — while `file_system_label`
  (32 chars for `NTFS`/`ReFS`, 11 for `exFAT`/`FAT32`) updates in place via
  `Set-Volume`. Read by UniqueId drops gone or unformatted (null/RAW)
  volumes from state; Delete is state-only with zero remote calls (volumes
  are never unformatted; the `delete` timeout knob stays exposed but
  unconsumed, like `windows_disk`). Import by UniqueId or drive letter
  (`E:`), resolving the hosting `partition_id` host-side. The data source
  looks up by exactly one of `drive_letter` (`C` allowed: reads never change
  the volume), `unique_id` or `file_system_label` (exact, case-insensitive;
  several matches are an error). `timeouts` default to 30m.

- New `windows_partition` resource (#291): manages one partition on a data
  disk on the target host (`New-Partition` / `Get-Partition` /
  `Resize-Partition` / `Set-Partition` / `Remove-Partition`), including its
  drive letter. Identity is `<disk_unique_id>|<guid>` on GPT and
  `<disk_unique_id>|<offset>` on MBR (never the scan-time partition number,
  which is informational only). Create refuses protected, offline, read-only
  or RAW disks (`disk_not_ready`), checks the largest free extent
  (`insufficient_space` carries it in the message), creates with
  `-AssignDriveLetter:$false` and then assigns the configured letter
  explicitly (upper-cased `D`-`Z`; `A`/`B`/`C` rejected; in use is a
  `drive_letter_in_use` error). `size_bytes` grows in place (shrink refused
  with `shrink_not_supported` in v1); `use_maximum_size` is create-only and
  later growth is not automatic; `offset_bytes`, `gpt_type`
  (`basic_data`/`msr`/`recovery` or GUID, GPT only) and `mbr_type`
  (`IFS`/`FAT32`/`FAT32_LBA`/`EXTENDED`/`NTFS`, hex or decimal byte, MBR
  only) force replacement. The boot/system/EFI/MSR/recovery/pagefile guard
  fails closed with `protected_storage`. Delete destroys the partition and
  its data (docs recommend `lifecycle { prevent_destroy = true }`); a
  missing partition is success. Import by `id`. `timeouts` default to 15m.
  No data source in v1.

- New `windows_disk` resource and `windows_disk` data source (#290):
  adopts a physical disk on the target host (`Get-Disk` / `Set-Disk` /
  `Initialize-Disk`) by exactly one of `unique_id` (the stable identity and
  Terraform ID, preferred), `serial_number`, `location` or `number`
  (scan-time assignment that can shift across reboots, so using it warns).
  Zero matches are an error, several are an `ambiguous_disk` error. The
  resource never creates or destroys disk hardware: Create adopts the disk,
  initializes it to `partition_style` (`GPT` or `MBR`) only when it is RAW
  (anything else with a different style is a `partition_style_mismatch`
  error), enforces `is_offline` / `is_read_only` in place, and Delete only
  drops the adoption from state with no remote call. Disks hosting the OS
  (`is_boot` / `is_system`), the active pagefile, the crash-dump target, or
  clustered disks are refused fail-closed with `protected_storage`, as is a
  disk whose placement cannot be determined (guard shared with #291/#292 in
  the new `internal/winclient/storage_common.go`: selector resolution,
  CIM MI_RESULT/HRESULT-first classification, pure-Go size parsing and GPT
  GUID constants). The resource ID and the data source ID are the disk
  `UniqueId`; `timeouts` default to 10m. Import by UniqueId.

- New `windows_timezone` resource and `windows_timezone` data source
  (#286): manages the system time zone of the remote Windows host, which is
  a singleton — the host always has exactly one, so Create and Update share
  one idempotent Set operation (`Set-TimeZone`, or `tzutil.exe /s
  "<id>_dstoff"` — gated on `$LASTEXITCODE` — when
  `daylight_saving_disabled` is true), Read refreshes from the live host and
  never removes the resource from state, and Delete makes no remote change
  unless `restore_on_destroy` re-applies the pre-existing values captured
  into private state at creation (or import) time. Windows IDs are used
  (e.g. `Romance Standard Time`); IANA IDs such as `Europe/Paris` are
  rejected at plan time with a hint. Exposes `display_name`,
  `base_utc_offset`, `supports_daylight_saving_time`, the live
  `current_utc_offset` (all formatted server-side in invariant culture) and
  `tzautoupdate_enabled`, which warns on every operation while the
  `tzautoupdate` service may move the zone out from under Terraform. The
  Terraform resource ID is anchored on the host MachineGuid. `timeouts`
  default to 5m on the resource and on the singleton data source.

- New `windows_local_groups` collection data source (#298): read-only
  inventory of every local group on the remote Windows host in a single
  round-trip — the sibling collection of `windows_local_group`. Every
  `groups` element carries the singular data source attribute set (`sid`,
  `name`, `description`) plus `is_builtin` (derived Go-side from the SID
  `S-1-5-32-*` BUILTIN prefix) and the `members` list (`name`, `sid`,
  `object_class`, `principal_source`), which is null unless
  `include_members` is true. `names` and `sids` double as exact-match
  filters (host-side `Where-Object`, sets) and as convenience outputs in
  group order; `name_regex` (RE2, Go-side), `include_builtin` (null defaults
  to true) and `include_members` (null defaults to false) narrow further.
  `groups` is sorted by name (case-insensitive), members by member SID; an
  empty match is a valid empty list. The data source ID is the hex SHA-256
  of the normalised filter set. Membership reuses a shared `Get-LgmMembers`
  projection: Tier 1 (`Get-LocalGroupMember`) captures the live
  `ObjectClass`, tiers 2/3 (`Win32_GroupUser`, `net localgroup`) report
  `Unknown`. Orphaned SIDs keep an empty member `name` on this path; the
  member resource keeps its own `""`-to-SID coercion untouched. Backed by
  the new `winclient.LocalGroupLister` interface (`List` on the existing
  `LocalGroupClient`); running on a domain controller (`DomainRole >= 4`)
  is a typed `unsupported_on_domain_controller` error.
  `timeouts.read` defaults to 10m like the other collection-family data
  sources.

- New `windows_domain_membership` data source (#299): singleton read-only
  view of the sibling resource's observed state — `part_of_domain`, the DNS
  `domain` (empty when workgroup-joined, never the workgroup name), the
  `workgroup` (empty when joined), `computer_name`, `dns_host_name` with
  `fqdn` as its alias, the NetBIOS `netbios_domain` (Win32_NTDomain with a
  first-DNS-label fallback, empty when not joined), the `domain_role`
  (Win32 0-5 mapped to its documented name; unknown values are a hard
  error), `pending_reboot`, the `secure_channel_ok` result (`null` when
  the host is not joined or when `check_secure_channel` is `false`), and
  the stable `machine_id` (HKLM MachineGuid) as the data source ID.
  `check_secure_channel` (Optional+Computed, default `true`) skips the
  `Test-ComputerSecureChannel` probe for inventory-only reads. Reuses the
  sibling resource's `winclient.DomainMembershipClient` via a new
  `ReadWithOptions` method (`Read` keeps its historical probed behavior, so
  the resource is untouched); `timeouts.read` defaults to 2m.

- New `windows_iis_app_pool` resource and `windows_iis_app_pool` data
  source (#283): manages an IIS application pool on the target host
  (`WebAdministration`: `New-WebAppPool`, `Get-ItemProperty` /
  `Set-ItemProperty IIS:\AppPools\<name>`, `Remove-WebAppPool`,
  `Start-WebAppPool` / `Stop-WebAppPool`). Every non-identity attribute is
  Optional+Computed — only configured attributes are enforced, unconfigured
  ones reflect the observed value (same semantics as
  `windows_firewall_profile`). A `SpecificUser` identity takes
  `identity_username` plus the WriteOnly `identity_password_wo`, which
  travels on stdin, never reaches state or logs, and is re-sent only when
  `identity_password_wo_version` changes (same pattern as
  `windows_local_user`). Runtime `state` (`Started` / `Stopped`) is enforced
  only when configured. Create refuses existing pools with an import hint
  (half-created pools are deleted best-effort); Delete refuses with `in_use`
  while sites or applications still reference the pool, listing them. This
  change also delivers the shared IIS helper (`internal/winclient/iis_common.go`):
  the PowerShell prelude (InvariantCulture, `Ensure-IIS` detection of
  W3SVC/WAS + `WebAdministration` with an actionable `iis_not_installed`
  error pointing at `windows_feature` `Web-Server`), the shared `Classify-IIS`
  fragment, IIS TimeSpan <-> minutes conversion, pool-name validation, and a
  3-attempt retry (short backoff) of writes that hit the
  `applicationHost.config` file-has-changed-on-disk flake.

- New `windows_iis_site` resource and `windows_iis_site` data
  source (#284): manages an IIS site on the target host
  (`WebAdministration`: `New-Item IIS:\Sites\<name> -Bindings @()`,
  `Get/Set-WebConfigurationProperty` for the root application
  (`applicationPool`, `enabledProtocols`, `preloadEnabled`), the root
  virtual directory (`physicalPath`) and the XPath-escaped site filters,
  `Set-ItemProperty IIS:\Sites\<name>` for `serverAutoStart`,
  `logFile.*` and `limits.*`, `Remove-Website`, `Start-Website` /
  `Stop-Website`). The site is always created with zero bindings — the
  `bindings` attribute is a Computed-only read-only view (`protocol` plus
  `binding_information`) owned by `windows_iis_binding` (#285).
  `name` is Required + ForceNew (the Terraform ID); `site_id` is
  Optional+Computed + ForceNew (when unconfigured IIS allocates the
  lowest free ID itself, 1-4294967295 when set); `physical_path` is
  Required and updated in place, with a host-side `%SystemDrive%`
  expansion plus a literal `Test-Path` existence check (`path_not_found`,
  never `mkdir`); every other setting is Optional+Computed — only
  configured attributes are enforced, unconfigured ones reflect the
  observed value (same semantics as `windows_iis_app_pool`). Create
  refuses existing sites with an import hint and colliding IDs with
  `id_conflict` (naming the conflicting site); a missing pool or path
  yields `app_pool_not_found` / `path_not_found`. A configured
  `state = "Started"` on a site with no bindings leaves the site
  `Stopped` with a warning (IIS cannot run an unbound site) instead of
  failing, and a plan modifier suppresses the resulting diff while the
  site stays unbound. `timeouts` default to 10m. Import by site name.

- New standalone `windows_network_adapters` collection data source (#295):
  read-only inventory of every adapter on the remote Windows host with no
  sibling resource — `name`, `interface_index`, `interface_description`,
  `mac_address`, the derived `status` (`Up`/`Disconnected`/`Disabled`/
  `NotPresent` from the `InterfaceOperationalStatus`/`MediaConnectState`/
  `AdminStatus` numeric triple), `admin_enabled`, `link_speed_bps`
  (`ReceiveLinkSpeed`), `media_type` / `physical_media_type` (documented
  NDIS names, `""` when unknown), `is_physical` / `is_virtual`, `vlan_id`,
  the `driver_*` fields, per-family `mtu_ipv4` / `mtu_ipv6` (`null` when the
  family is unbound — 0 is never a valid MTU), `dhcp_enabled`, the sorted
  `ipv4_addresses` / `ipv6_addresses` (canonical CIDR, host bits preserved,
  link-local kept), `default_gateways`, `dns_servers`, `network_category`,
  and the advisory `is_management` flag. Optional filters: `names` (exact,
  case-insensitive), `name_regex` (RE2), `mac_address` (any common
  spelling), `status`, `physical_only` and `include_hidden` (only the names
  and the two bools reach the host; the rest filter Go-side). A single
  round-trip collects `Get-NetAdapter` plus the bulk `Get-NetIPInterface` /
  `Get-NetIPAddress` / `Get-NetRoute` (default routes) /
  `Get-DnsClientServerAddress` / `Get-NetConnectionProfile` collections
  joined by interface index. `adapters` is sorted by `interface_index`; an
  empty match is a valid empty list. The data source ID is the hex SHA-256
  of the normalised filter set. Backed by a new
  `winclient.WindowsNetworkAdaptersClient` (`List`); `timeouts.read`
  defaults to 10m like the other net-family data sources.

- New standalone `windows_os_info` data source (#294): read-only view of
  the OS inventory of the remote Windows host with no sibling resource —
  `product_name`, `version`, `build_number` / `ubr` (combined as
  `full_build`), `display_version`, `edition_id`, the numeric `sku` with
  its `sku_name`, `installation_type`, `is_server` / `is_server_core`,
  `product_type` (Workstation/DomainController/Server), `architecture`
  (x86/x64/arm/arm64), `install_date`, `last_boot_time`, `system_drive`,
  `windows_directory`, `os_language`, `powershell_version`; the stable
  machine ID (HKLM MachineGuid) is exposed as the data source ID (`"current"`
  fallback when empty). Unknown SKU / product / architecture codes degrade
  to `""` instead of erroring. Backed by a new `winclient.OSInfoClient`
  (`Read` in a single round-trip via the shared `runEnvelope` helper);
  `timeouts.read` defaults to 1m. Also amends ADR-0009 with the standalone
  and collection data source conventions (plural collection names, new
  winclient file pair, sorted `ListNestedAttribute` outputs with empty as
  valid, dedicated `<R>Lister` interface) and records that the `_info`
  suffix ban only disambiguates sibling pairs.

- New standalone `windows_installed_software` collection data source
  (#296): read-only inventory of the Uninstall registry hives on the
  remote Windows host — `name`, `version`, `publisher`, `install_date`
  (YYYY-MM-DD, `""` when missing or unparseable), `install_location`,
  `product_code` (MSI ProductCode GUID normalised to upper-case with
  braces, `""` for non-MSI key names), `is_msi`, `architecture` (`x86`
  for the WOW6432Node hive, otherwise the host architecture),
  `scope` (`machine`/`user`) with `user_sid`, `estimated_size_kb`,
  `uninstall_string` / `quiet_uninstall_string` and `registry_key`.
  Optional filters: `name_regex`, `publisher_regex` (RE2, Go-side),
  `product_code` (any common spelling, the only filter pre-applied
  host-side), `include_system_components`, `include_updates` and
  `include_user_installs` (additionally enumerates the Uninstall keys of
  the loaded per-user hives under `HKU`). `packages` is sorted by name
  (case-insensitive), then version, then registry key; an empty match is
  a valid empty list, and `skipped_entries` counts keys skipped because
  their values were unreadable (DisplayName-less keys are silently
  omitted, not counted). The machine hives are shared with
  `windows_legacy_package` through the new
  `UninstallRegistryHivePaths` constant (kept aligned by test);
  `Win32_Product` is never queried. Backed by a new
  `winclient.WindowsInstalledSoftwareClient` (`List`, single
  round-trip); `timeouts.read` defaults to 10m like the other
  collection-family data sources.

- New `windows_local_users` collection data source (#297): read-only
  inventory of every local user account on the remote Windows host in a
  single round-trip — the sibling collection of `windows_local_user`.
  Every `users` element carries the singular data source attribute set
  (`sid`, `name`, `full_name`, `description`, `enabled`,
  `password_never_expires`, `user_may_not_change_password`,
  `account_never_expires`, `account_expires`, `last_logon`,
  `password_last_set`, `principal_source`) plus `is_builtin` (derived
  Go-side from the SID RID: numeric and below 1000), with `names` and
  `sids` convenience lists in the same order. Optional filters:
  `name_regex` (RE2 on the SAM name, case-sensitive unless prefixed
  with `(?i)`), `enabled` (null means all) and `include_builtin`
  (null defaults to true). `users` is sorted by name
  (case-insensitive); an empty match is a valid empty list. The data
  source ID is the hex SHA-256 of the normalised filter set. Backed by
  the new `winclient.LocalUserLister` interface (`List` on the existing
  `LocalUserClientImpl`, sharing the exact `Get-UserData` projection and
  Go-side mapping of the sibling `Read` — no new winclient file, a
  documented deviation from the ADR-0009 standalone rule; `LocalUserClient`
  and its fakes are untouched); running on a domain controller
  (`DomainRole >= 4`) is a typed `unsupported_on_domain_controller`
  error since the LocalAccounts cmdlets address the domain database
  there. `timeouts.read` defaults to 10m like the other
  collection-family data sources.

- New `windows_power_plan` resource and `windows_power_plan` data
  source (#288): manages the active power plan singleton on the target
  host — `plan` (a GUID or an alias: `balanced`, `high_performance`,
  `power_saver`, `ultimate_performance`, normalised to the canonical
  GUID at plan time) plus optional per-setting AC/DC overrides
  (`settings` of `subgroup`/`setting` GUIDs or `powercfg` aliases such
  as `SUB_DISK`/`DISKIDLE`, at least one of `ac_value`/`dc_value`,
  `>= 0`). Aliases resolve in Go (plan) and on the host via
  `powercfg /aliases` (subgroup/setting, cached per call); existence
  checks read WMI `root\cimv2\power` (`Win32_PowerPlan` `IsActive`),
  values are written with `powercfg /setacvalueindex|/setdcvalueindex`
  and the plan is activated with `powercfg /setactive` (exit-code
  gated; `Win32_PowerPlan.Activate()` is never called), then verified
  by re-reading `Win32_PowerPlan` + `Win32_PowerSettingDataIndex`.
  `powercfg /query` text is never parsed and GUID-only identity never
  touches the localised `ElementName` (surfaced as informational
  `plan_name`). Missing plans are a `plan_not_found` error unless
  `create_if_missing` duplicates the template
  (`powercfg /duplicatescheme`); DC values are stored even on hosts
  without a battery. The resource ID is the host MachineGuid; delete
  is state-only unless `restore_on_destroy` re-activates the snapshot
  plan and values captured at creation (or import) time, and a
  duplicated plan is deleted on destroy only when inactive.
  `timeouts` default to 5m. Import by any non-empty ID (the live plan
  is adopted). The data source is the singleton read-only view (active
  plan plus the full `plans` list) with `timeouts.read`.

### Fixed

- Release pipeline: SBOMs are no longer listed in `SHA256SUMS`
  (dedicated `sbom` ID in `.goreleaser.yml` + `checksum.ids: [default]`).
  The Terraform Registry accepts only zip and manifest entries in the
  checksummed set and rejected the v0.5.0 assets for their
  `.sbom.json` lines, so the version never appeared in the registry.
  A `release-check` step now fails if SBOMs re-enter `SHA256SUMS`.
- `windows_iis_binding` (#483): `protocol` and `certificate_store_name`
  are now validated case-insensitively and the configured spelling is
  preserved in plan, so a value such as `HTTP` no longer fails
  validation or produces a perpetual diff against the canonical `http`
  read back from IIS (F19). Concurrent binding writes that starve on the
  global IIS configuration write lock now fail with an actionable
  diagnostic recommending `-parallelism=1` or larger `timeouts` (F34).
- `windows_iis_app_pool` (#484): the recycling read-back right after an
  update no longer returns stale values (e.g.
  `recycling_private_memory_kb` read as `0`) that surfaced as Terraform
  "Provider produced inconsistent result" errors; the provider now polls
  until the written recycling fields are visible (F10). Pool names
  containing braces are rejected at plan time (F01).
- `windows_dsc_resource`: the provider no longer fails to compile on 32-bit
  targets (`386`, `arm`), which would have broken the next release
  (`math.MaxInt64` compared to a `uint`). Found by the GoReleaser snapshot
  run for #352.

- Transport: a parked SSH/pwsh session is now probed
  (`keepalive@openssh.com` channel request, 5s deadline) before it is
  reused (#342). A session dropped while idle (sshd `ClientAlive*`, NAT or
  firewall idle timeout, host reboot) is replaced by a fresh one before any
  byte of the request is sent, instead of failing with "outcome unknown" or
  hanging until the operation timeout on a half-open connection. On a
  failed probe every parked session is discarded, since they share the
  host's fate. This also makes `TestTransportRecoversFromDroppedSession`
  deterministic (#343).

- `windows_domain_membership`: `ou_path` and `server` are now
  ForceNew (RequiresReplace) instead of warn-and-ignore (#327).
  Changing either now plans a replacement (a new join) instead of
  silently persisting unapplied desire as state, and the `ModifyPlan`
  create-only warning is removed. `Update` now re-reads the live host
  to refresh the Computed attributes (`computer_name`,
  `pending_reboot`, `secure_channel_ok`) instead of copying prior
  state, so an out-of-band reboot or drift is reflected after apply.
  `Update` therefore requires host reachability: an unreachable host
  fails the update instead of keeping prior values, and drift that
  `Read` would drop from state (left domain, joined another domain
  outside a pending reboot) is an `Update` error.

- Secrets hardening (#323): `windows_registry_value` `value_string`
  and `value_binary` are now `Sensitive` (registry payloads may carry
  passwords, tokens or keys, so Terraform masks them in plans and
  state displays). There is no WriteOnly variant: values are read
  back on refresh. `windows_certificate` `pfx_password_wo` now
  `AlsoRequires` `pfx_base64_wo` (a password without its bundle is
  rejected at plan time) and forces replacement like the bundle it
  decrypts. Deliberately unchanged: account/user names stay
  non-Sensitive (only password material is Sensitive); `*_wo_version`
  counters keep their existing shapes (`windows_scheduled_task`
  keeps `Computed` + default `0` with `AtLeast(0)`, the others stay
  `Optional` + `AtLeast(1)`) so existing configurations keep
  applying; legacy (state-persisted) passwords keep value-based
  rotation and do not require a version counter.

- No network I/O in `windows_file` plan (#325): `ModifyPlan` never
  downloads `source_url`. A pinned `source_url_sha256` is used as-is
  for `content_sha256`; an unpinned URL leaves it unknown until apply
  fetches the payload, so an unreachable mirror no longer breaks or
  flaps `terraform plan`. Provider-side downloads (apply) now send
  `User-Agent: terraform-provider-windows`, retry transient failures
  (transport errors, HTTP 5xx) twice with a short backoff, fail fast on
  permanent ones (bad URL, HTTP 4xx, oversized body), and stay bounded
  by the resource `timeouts` (or the 10m download cap, whichever hits
  first). Enabling `source_url_insecure_skip_verify` additionally warns
  at apply time, where the download actually happens.

- Import verification via live Read with timeout (#326):
  `windows_firewall_rule` import now bounds its verify Read with the
  10m resource default (previously unbounded) and still fails closed
  when the rule is missing. `windows_hostname` import no longer trusts
  the ID blindly: it validates the non-empty machine-GUID shape
  (8-4-4-4-12 hex) and verifies the live host under the 10m default
  timeout, failing the import on unreachable hosts, GUID mismatches
  (another machine's ID), or empty reads; the observed live state (not
  the raw ID) seeds the imported state. `windows_feature`
  `install_state` (pure-Computed) no longer carries a schema `OneOf`
  validator: unexpected host spellings surface as a Read-time error
  diagnostic from the state projection instead of schema rejection.

- `windows_firewall_profile`: partial configurations can be created
  again. Unset `Optional+Computed` settings (planned `unknown` on
  create) are now skipped like `null` instead of aborting with
  "Unknown Windows Firewall profile setting". Only values known at
  plan time are sent to `Set-NetFirewallProfile`, matching the
  documented partial-management contract and the `ntp` / `timezone` /
  `power_plan` convention. The configured `GpoBoolean` settings
  (`Enabled`, `AllowInboundRules`, `NotifyOnListen`, `LogBlocked`, ...)
  are now sent as quoted `'True'` / `'False'` strings: on current
  Windows builds these parameters reject a splatted `$true` / `$false`
  ("Invalid cast from 'System.Boolean' to 'GpoBoolean'"). The restore
  path (`restore_on_destroy`) used the same unquoted tokens and is
  fixed as well. Both found by a manual lab run: a profile tuning
  only `log_blocked` + `log_max_size_kilobytes` could never converge.

- `windows_partition`: alias configurations (`gpt_type = "basic_data"`,
  `mbr_type = "IFS"`) can be created again. The canonicalising plan
  modifiers rewrote the configured value unconditionally, which Terraform
  rejects on create ("planned value does not match config value") since
  there is no prior state to converge against. They now only rewrite when
  the canonical value matches the prior state; on create the configured
  spelling is kept in state and the canonical form lands on refresh, and a
  genuine type change still forces replacement. The attributes are now
  `Computed` and every `Optional+Computed` setting carries
  `UseStateForUnknown`, so unset values plan prior state instead of
  `unknown` (which forced perpetual replacement through `RequiresReplace`).
- `windows_disk`: adoption by `unique_id` failed on hosts whose IDs carry
  surrounding whitespace (e.g. XenServer `XENSRC ...` IDs with a trailing
  space): the selector is normalised Go-side but the PowerShell match
  compared the raw host value. The host side is now trimmed like the
  `serial_number` / `location` branches. Unconfigured selector coordinates
  now resolve to the observed host values instead of leaking `unknown`
  into state ("invalid result object after apply" on every adopt).
- `windows_partition` / `windows_volume`: `New-Partition`, `Set-Disk`
  and `Set-Volume` declare no `Confirm` parameter on current Windows
  builds (Server 2025), so the blanket `-Confirm:$false` made every
  create fail with "parameter cannot be found". The flag is dropped for
  exactly those three cmdlets. `New-Partition -GptType` additionally
  rejects the bare GUID on these hosts, so the provider now sends the
  braced form. All found by a manual lab run against a secondary test
  disk (adopt -> carve -> format -> idempotence verified live).
- Diagnostic context: `truncate()` cut stdout/stderr excerpts at a byte offset,
  so on a localized host (e.g. "Accès refusé") the excerpt could end inside a
  multi-byte character and reach the user as a `U+FFFD` replacement at the cut
  (#404). It now backs off to the previous rune start.

## [0.4.0] - 2026-11-11

### Added

- New `windows_registry_key` resource and `windows_registry_key` data
  source (#280): the resource ensures a registry key exists, optionally
  purges unmanaged value names (`purge_unknown_values` with an explicit
  `managed_value_names` allow-list; the Default value is `""`), and
  optionally removes the key on destroy (`delete_key_on_destroy`, with
  `recursive` for subkey trees). Defaults are no-ops: unknown values are
  only reported in `unknown_value_names`, and the key is left in place on
  destroy. The key never carries value payloads — each `hive/path/name`
  keeps a single owner via `windows_registry_value` — and descriptions
  warn about Group Policy-managed `Policies` paths.

## [0.3.1] - 2026-11-07

### Fixed

- CI (`testacc-lab-container`): attach the `tfacc-win` container to a
  dedicated `tfacc-secondary` NAT network and export the new vNIC alias as
  `WINDOWS_TEST_INTERFACE`, so the `dns_client` / `net_ip_address` /
  `net_route` suites run instead of skipping (#242).

- `windows_net_route`: create and update no longer pass `-PolicyStore
  PersistentStore` to `New-NetRoute` / `Set-NetRoute` — that combination is
  rejected by Windows (`Invalid parameter`, system error 87), so no route
  could ever be created. Both cmdlets now run without `-PolicyStore`, which
  is the Windows default that writes the route to both stores and keeps it
  reboot-surviving; delete drops the filter as well so both copies are
  removed together. Found by running the acceptance suite against a
  secondary NIC (#242).
- Acceptance fixtures `TestAccWindowsDNSClient_Basic` and
  `TestAccWindowsNetIPAddress_Basic`: the update steps redefined an argument
  already set in the base config (`ipv4_server_addresses`, `prefix_length`),
  which HCL rejects — both tests could never pass. The fixtures now take
  the updated values as parameters (#242).

### Removed

- Acceptance skeletons `TestAccWindowsDomainMembership_{Basic,
  DriftDetection,UnjoinOnDestroy,DeleteIsNoOp}`: joining a domain is
  destructive and no CI environment provides a test domain, so they could
  never run. The join/unjoin/drift/delete lifecycle is covered by unit
  tests with a fake transport, and the plan-time guard tests
  (`InvalidDomain`, `MissingCredential`, `UnjoinNeedsStatePassword`) keep
  running in the acceptance suite. The corresponding allow-list entry is
  dropped from `.github/testacc-allowed-skips.json` (#242).

### Changed

- The minimum supported Terraform version is now documented as >= 1.11:
  WriteOnly attributes (e.g. `password_wo`, `content_wo`) require
  Terraform 1.11 and later (#239).

## [0.3.0] - 2026-11-03

### Resources

- New `windows_domain_membership` resource: joins the target host to an
  Active Directory domain (`Add-Computer`) and optionally unjoins it on
  destroy (`Remove-Computer`). The resource ID is the lower-cased domain DNS
  name; the join credential (`join_credential.username` plus exactly one of
  the state-persisted `password` or the WriteOnly `password_wo`) travels on
  stdin and never reaches the script body or logs. The create pre-flight
  refuses already-joined hosts (`already_joined` suggests import,
  `joined_to_other_domain` otherwise). `Add-Computer` runs without
  `-Restart`; when `restart` (default `false`) is set and a reboot is
  pending, a detached reboot is scheduled ~60s after the operation (deferred
  gate mirroring `windows_feature`). `ou_path` is create-only (warns on
  change, never read back); `server`, `restart` and the `unjoin_*` destroy
  behaviour update state-only with no remote action. Destroy is a no-op by
  default; `unjoin_on_destroy` (default `false`) unjoins into
  `unjoin_workgroup_name` (default `WORKGROUP`) and requires the
  state-persisted password because `password_wo` is unavailable at destroy
  time. Read drops the resource from state when the host left the domain
  out-of-band and tolerates a domain mismatch while a reboot is pending.
  Import adopts the domain DNS name and verifies the live join (#225).

- New `windows_certificate` resource: imports one X.509 certificate into a
  Windows certificate store on the target host (`Cert:\<location>\<store>`
  via `X509Certificate2` / `X509Certificate2Collection` + `X509Store.Add`).
  Exactly one payload: `certificate_pem` (stored in state in normalised
  form) or the WriteOnly `pfx_base64_wo` bundle plus `pfx_password_wo` and
  the `pfx_wo_version` rotation counter (changing only the bundle without
  bumping the version is a no-op). Payload and password travel on stdin and
  never reach state or logs. `store_location` (default `LocalMachine`) and
  `store_name` (default `My`), the payload and `exportable` (PFX only,
  default `false`) are ForceNew; only `friendly_name` updates in place and
  `delete_private_key` (default `true`) deletes the key on destroy. `Root`
  / `AuthRoot` stores warn (trust anchors), `CurrentUser` trusted roots are
  refused. Already-present thumbprints suggest import instead of failing
  opaquely; import adopts `<store_location>/<store_name>/<thumbprint>`
  (keyed certificates import with `pfx_wo_version = 1`, keyless ones with
  their normalised PEM) (#222).

- New `windows_net_route` resource: manages one persistent IP route on one
  network interface of the target host (`New-NetRoute` / `Set-NetRoute` /
  `Remove-NetRoute -PolicyStore PersistentStore`). Static routes to remote
  networks, on-link routes (next hop `0.0.0.0` / `::`) and manually managed
  default gateways. `interface_alias`, `destination_prefix` and `next_hop`
  are ForceNew (the prefix must be canonical masked CIDR, e.g. `10.0.0.5/24`
  is a plan-time error naming `10.0.0.0/24`; the next hop must share the
  prefix family, multicast/loopback rejected); only `route_metric`
  (0-9999, default 256) updates in place. Every mutating operation runs the
  management-path guard (`internal/winclient/mgmtpath.go`): deleting,
  replacing or re-metricing the exact management route is refused
  fail-closed with `management_path_at_risk`, as is a candidate that would
  hijack the SSH return path (more specific covering prefix, or the same
  prefix length with an equal-or-better effective metric via a different
  next hop or interface — ties fail closed); an undeterminable path fails
  closed with `management_path_unknown` unless
  `unsafe_skip_management_check` is set. Pre-flight refuses triplets owned
  by other protocols (`route_owned_by_other_protocol`) and suggests import
  for existing `NetMgmt` triplets (`already_exists`). Import adopts
  `<interface_alias>|<destination_prefix>|<next_hop>` for NetMgmt routes
  only (#231).

- New `windows_net_ip_address` resource: manages one static IP address on one
  network interface of the target host (`New-NetIPAddress` /
  `Set-NetIPAddress` / `Remove-NetIPAddress`). Several resources may target
  the same interface, one per address. `interface_alias` and `ip_address` are
  ForceNew (the address is stored canonically via `netip`); `prefix_length`
  and `skip_as_source` update in place. An IPv4 interface with DHCP still
  enabled needs `disable_dhcp` (tracked in private state, restorable on
  destroy with `restore_dhcp_on_destroy`); duplicate address detection rolls
  the address back. Every mutating operation consults the new shared
  management-path guard (`internal/winclient/mgmtpath.go`: `SSH_CONNECTION`
  primary plus `Get-NetTCPConnection` fallback, computed per risky operation
  and never cached), which refuses fail-closed with `management_path_at_risk`
  / `management_path_unknown` unless `unsafe_skip_management_check` is set.
  The default gateway is deliberately not managed (see `windows_net_route`).
  Import adopts `<interface_alias>|<ip_address>` for Manual-origin addresses
  only (#230).

- New `windows_firewall_profile` resource: tunes a Windows Defender Firewall
  profile (`Domain`, `Private` or `Public`) on the target host
  (`Get-NetFirewallProfile` / `Set-NetFirewallProfile -PolicyStore
  PersistentStore`). A profile always exists, so Create and Update share one
  operation that writes only the configured attributes; Delete makes no remote
  change by default, and with `restore_on_destroy` re-applies the pre-existing
  values captured into private state at creation (or import) time. An SSH
  lockout guard runs fail-closed inside every Apply: tightening the profile
  that carries the provider's own SSH session without an enabled inbound Allow
  TCP rule for the provider port is refused before anything is written.
  Group Policy owns the `ActiveStore` view (divergence documented), and
  GPO-managed `NotConfigured` tri-states are observed as unset rather than
  exposed (#223).

- New `windows_smb_share` resource: manages a single SMB share on the target
  host (`New-SmbShare` / `Set-SmbShare` / `Remove-SmbShare`) plus its
  share-level access entries (`Grant-` / `Block-` / `Revoke-SmbShareAccess`).
  `name` and `path` are ForceNew; the shared directory must already exist
  (manage it with `windows_directory`). When all four of `full_access`,
  `change_access`, `read_access` and `no_access` are omitted the host access
  list is unmanaged, otherwise all four are authoritative (empty revokes the
  level, out-of-band entries — including the `Everyone:Read` default — are
  revoked as stale, a principal may belong to at most one set, grants apply
  before stale revokes). Special (administrative) shares are reported but
  cannot be imported. `encrypt_data` defaults to `false`; enabling it is
  recommended for sensitive data (#221).

- New `windows_dns_client` resource: manages the DNS client settings of one
  network interface on the target host (`Set-DnsClientServerAddress` /
  `Set-DnsClient`). `interface_alias` is Required + ForceNew (exact,
  case-insensitive match; the id is the canonical alias). `ipv4_server_addresses`
  and `ipv6_server_addresses` are Optional + Computed lists in query order:
  `null` leaves the family unmanaged, `[]` resets it to automatic (DHCP) and a
  list replaces the static servers (pure-Go `net/netip` validators: family,
  uniqueness, no unspecified/multicast/broadcast/zone-ID, loopback allowed,
  IPv6 canonicalised with order preserved). `connection_specific_suffix` is
  Optional + Computed with DNS name rules, plus Optional + Computed
  `register_this_connection_address` / `use_suffix_when_registering` flags.
  `reset_on_destroy` (default `false`) resets the managed families to automatic
  and clears the suffix only when set. Static servers are read from the
  `Tcpip`/`Tcpip6` registry; computed `effective_ipv4` / `effective_ipv6` are
  DHCP-inclusive. Create and Update share one idempotent path (Update only
  re-sends configured changes); Read drops the resource when the interface is
  gone. Import by alias adopts both families (automatic imports as `[]`) (#229).

### Data Sources

- New `windows_certificate` data source: read-only lookup of an existing
  certificate by `thumbprint` or `subject` (exactly one), optionally
  narrowed by `store_location` / `store_name`, exposing the observed
  thumbprints, names, validity window, DNS names, key presence and friendly
  name without managing the entry. A subject lookup matching several
  certificates resolves to the most recently issued one when `most_recent`
  is true (the default); zero matches is an error. Reuses the sibling
  resource's `winclient.CertificateClient` (no new winclient code) and the
  sibling resource default for `timeouts.read` (#222).

- New `windows_net_route` data source: read-only lookup of an existing
  persistent route by `destination_prefix`, optionally narrowed by
  `interface_alias` and `next_hop`, exposing the observed interface, next
  hop, metrics, family and protocol. Several matches resolve to the lowest
  `effective_metric` winner with `match_count` telling how many matched;
  zero matches is an error. Reuses the sibling resource's
  `winclient.NetRouteClient.Lookup` (no new winclient code) and the sibling
  resource default for `timeouts.read` (#231).

- New `windows_net_ip_address` data source: read-only lookup of an existing
  static address by `ip_address` alone or together with `interface_alias`,
  exposing the observed interface, prefix length, origin, state, family and
  skip-as-source flag. Zero or several matches is an error listing the
  candidates. Reuses the sibling resource's
  `winclient.NetIPAddressClient.Lookup` (no new winclient code) and the
  sibling resource default for `timeouts.read` (#230).

- New `windows_firewall_profile` data source: read-only lookup of an existing
  firewall profile by `name`, exposing the observed settings (including
  GPO-managed `NotConfigured` tri-states as unset) without managing the
  profile. Reuses the sibling resource's `winclient.FirewallProfileClient.Read`
  (no new winclient code) and the sibling resource default for
  `timeouts.read` (#223).

- New `windows_smb_share` data source: read-only lookup of an existing share
  by `name`, exposing the observed properties, the four access lists and the
  `special` flag without managing the share. Reuses the sibling resource's
  `winclient.SmbShareClient.Read` (no new winclient code) and the sibling
  resource default for `timeouts.read` (#221).

- New `windows_dns_client` data source: read-only lookup of one interface's
  DNS client settings by `interface_alias`, exposing the static server lists
  (automatic families report `[]`), the DHCP-inclusive `effective_ipv4` /
  `effective_ipv6` lists, the suffix, the registration flags and the interface
  index/GUID without managing them. Reuses the sibling resource's
  `winclient.DnsClientClient.Read` and the sibling resource default for
  `timeouts.read` (#229).

## [0.2.0] - 2026-11-01

### Fixed

- `windows_service`: `service_password_wo` rotation never triggered — the
  WriteOnly value is null in state, so Terraform could not detect content
  changes and every `Update` either re-sent the password unconditionally or
  never rotated it. Rotation is now driven exclusively by the new
  `service_password_wo_version` counter (Int64, `Optional`, `AtLeast(1)`,
  following the `windows_local_user` `password_wo_version` precedent):
  changing the version forwards the configured secret to Windows, changing
  only `service_password_wo` without changing the version is a no-op, and a
  version change with no secret supplied fails closed instead of blanking
  the stored credential.
  `service_password_wo` now `AlsoRequires` the version, and the legacy
  `service_password` path is still value-compared for post-import recovery
  (#194).
  Action required: existing `service_password_wo` configurations must add
  `service_password_wo_version = 1` (change the value to rotate).
- `windows_service` CRUD is now bounded by a per-operation `timeouts` block
  (`create`/`read`/`update`/`delete`, 10m defaults): a stalled PowerShell/SSH
  session surfaces a timeout diagnostic instead of blocking Terraform
  indefinitely (#109, #121).
- `windows_firewall_rule` CRUD is now bounded by a per-operation `timeouts`
  block (10m defaults), for the same stalled-transport reason: a firewall
  rule change can sever its own SSH transport (#122, #123).
- The persistent PowerShell session no longer tears down, redials and
  re-executes a deterministically failing script: uncaught script errors on
  a healthy session are reported once, on the existing session, and only
  genuine transport failures trigger the re-establish-and-retry path
  (#124, #125).
- `windows_firewall_rule`, `windows_local_group_member`, `windows_local_user`,
  `windows_registry_value`, `windows_local_group`,
  `windows_environment_variable`, `windows_directory` and now
  `windows_hostname` CRUD are bounded by per-operation `timeouts` blocks
  (10m defaults), completing the campaign that started with
  `windows_service`: a stalled PowerShell/SSH session surfaces a timeout
  diagnostic instead of blocking Terraform indefinitely (#122/#123,
  #126/#132, #133/#135, #139/#141, #148/#149, #150/#151, #154/#156,
  #153/#155).
- Bumped `google.golang.org/grpc` v1.79.3 → v1.83.2 (indirect dependency
  via the plugin-framework transport): `govulncheck` reported three
  reachable vulnerabilities (GO-2026-6443 server panic on missing
  authority/Host headers, GO-2026-6348 HTTP/2 DATA fragmentation OOM,
  GO-2026-6061 xDS RBAC + HTTP/2 transport flaws); the scan is clean after
  the bump. Exposure in practice is local-only (Terraform CLI ↔ provider
  plugin over loopback) (#165).
- `windows_local_group` / `windows_local_user` Create pre-flight errors no
  longer interpolate the raw input name into a PowerShell double-quoted
  string; the already-exists message references the runtime `$existing`
  identity instead, so names containing `$` or backticks render verbatim
  (#167).
- `windows_legacy_package` downloads are integrity-gated at plan time: an
  `http://` `source_url` without `checksum` now fails planning (plaintext
  HTTP lets anyone on the network path substitute an installer that is then
  executed as the SSH user, typically an administrator). A `source_url`
  without any `checksum` warns even over HTTPS, and `md5:`/`sha1:`
  checksums warn as deprecated (both are broken for integrity purposes;
  removal reserved for a future minor). `sha512` is now accepted alongside
  `sha256`, and the resource docs record the threat model (#175).
- The SSH connect phase is now genuinely bounded by the provider `timeout`
  (TCP dial plus handshake, as documented): the handshake connection carries
  a deadline of `min(timeout, context deadline)`, lifted once the handshake
  completes, and cancelling the context aborts a stalled key exchange/auth
  promptly with a context error instead of hanging until the per-resource
  timeouts fire (#169).
- Cancelling a one-shot call no longer races with the SSH session's output
  copy goroutines: `runOneShot` closes the session and waits for
  `session.Run` before reading the captured buffers (#172).
- A transient failure establishing the first persistent session no longer
  pins the client to the slow one-shot transport: only a healthy SSH
  connection that fails the REPL handshake (positively indicating a host
  without `pwsh.exe`) falls back, now with a `tflog` warning recording the
  reason. Dial, handshake and context errors are returned as-is, so the
  operator sees the real cause and the next call still establishes the
  persistent session (#170).
- Target-side downloads (`windows_legacy_package` installer fetch and
  `windows_file` with `download_on = "target"`) share one TLS-safe
  implementation: PowerShell 7 uses the native `-SkipCertificateCheck`
  switch (the old `ServicePointManager` callback was a silent no-op there,
  so `insecure_skip_verify` had no effect), Windows PowerShell 5.1 adds
  TLS 1.2 to the existing protocols instead of replacing the set (TLS 1.0
  and 1.1 are never enabled anymore), and both the protocol set and the
  validation callback are restored afterwards instead of leaking into
  later operations of the shared session (#174).
- Release archives now ship `terraform-registry-manifest.json` both as a
  `<project>_<version>_manifest.json` release asset and inside
  `<project>_<version>_SHA256SUMS`, so the Terraform Registry records
  protocol 6.0 instead of assuming 5.0 (#176).
- Fixed PowerShell injection through Unicode single quotes: `psQuote` now
  doubles every character the PowerShell tokenizer treats as a single quote
  (U+0027, U+2018, U+2019, U+201A, U+201B), mirroring .NET's
  `EscapeSingleQuotedStringContent`. Previously only the ASCII apostrophe
  was escaped, so a value such as `x’; <code>; ’` terminated the string
  literal and executed arbitrary code as the SSH user. `psQuote` /
  `psQuoteList` moved to a dedicated `internal/winclient/psquote.go` with
  table-driven tests, and the last hand-rolled `'%s'` quoting
  (`REG_QWORD` value expression) is routed through `psQuote` (#173).
- `windows_local_user` (`password`/`password_wo`),
  `windows_scheduled_task` (`principal.password`/`principal.password_wo`)
  and `windows_service` (`service_password`/`service_password_wo`) now
  reject values containing carriage return or line feed characters at plan
  time: secrets are streamed over stdin and consumed with `ReadLine()`, so
  anything from the first line break on was silently truncated. The
  diagnostic suggests `trimspace()` for the common `file()` trailing-newline
  footgun and never echoes the secret value. No transport change, no
  `wo_version` counter change (#195).
- `windows_feature`, `windows_legacy_package`, `windows_scheduled_task`
  and `windows_winget_package` Read handlers are now bounded by a new
  `timeouts.read` value (30m/30m/5m/30m defaults, matching the other CRUD
  operations on each resource): a stalled PowerShell/SSH session during
  refresh surfaces a timeout diagnostic instead of blocking Terraform
  indefinitely (#196).
- All 11 data sources now expose a `timeouts { read }` block backed by
  `terraform-plugin-framework-timeouts/datasource/timeouts`: Read is bounded
  by the configured value, defaulting to the sibling resource default (30m
  for `windows_feature` / `windows_winget_package`, 5m for
  `windows_scheduled_task`, 10m for the other eight), so a stalled
  PowerShell/SSH session surfaces a timeout diagnostic instead of blocking
  plan forever. Omitting the block keeps the previous behavior bounded by
  the default (#197).
- `windows_feature` with `restart = true` no longer reboots the host
  mid-apply: `-Restart` is no longer passed to
  `Install/Uninstall-WindowsFeature`, whose synchronous reboot killed the SSH
  session before the result envelope was emitted — surfacing as `Create
  windows_feature failed / SSH transport error during "install" / winclient:
  powershell run: wait: remote command exited without exit status or exit
  signal` with nothing recorded in state. When the operation reports
  `RestartNeeded` and `restart` is true, the script now schedules a detached
  reboot ~60s out (`shutdown.exe /r /t 60`) after that resource's session
  teardown and state write (state removal on the Delete path). The window is
  per-resource: enable `restart = true` on at most one resource per apply (or
  apply reboot-requiring features last/separately), since a later in-flight
  SSH session on the same host can still be dropped by the reboot; scheduling
  is best-effort and never fails the already-successful operation
  (`restart_pending` still records the requirement so the operator can reboot
  manually, and a scheduling failure surfaces a warning). No reboot is
  scheduled when the operation does not require one (#200).
- `windows_file` downloads are integrity-gated at plan time, mirroring the
  `windows_legacy_package` posture (#175): an `http://` `source_url`
  without `source_url_sha256` now fails planning regardless of
  `download_on` (plaintext HTTP lets anyone on the network path substitute
  the payload before it is written to the host). A `source_url` without a
  digest still warns even over HTTPS, now worded around integrity
  verification instead of plan performance — a compromised mirror or
  account could otherwise ship a trojaned payload unnoticed — and
  `source_url_insecure_skip_verify` warns that without a pinned digest it
  voids the only remaining origin check. The resource docs record the
  threat model (#204).

### Added

- New `WINDOWS_TIMEOUT` environment fallback for the SSH dial/handshake
  timeout (Go duration, 30s default): env-only configurations (CI, Terraform
  Cloud) can now tune connection establishment without a provider-block
  attribute. An explicit `timeout` attribute still wins; malformed values
  fall back to the default (#130, #131).
- New `terraform CLI offline suite` CI job: `init`, `fmt -check`,
  `validate` and the mocked `terraform test` from `test/terraform-cli` now
  run on every PR without needing a Windows host or credentials (#134,
  #136).

### Performance

- The SSH transport no longer serialises every call onto a single
  PowerShell session: the client keeps a small bounded pool (new
  `max_sessions` provider attribute, `WINDOWS_MAX_SESSIONS` fallback,
  default 4, cap 32) and serves up to that many calls concurrently against
  one host. The same bound covers the one-shot `powershell.exe` fallback
  (hosts without `pwsh.exe`), so a plan can no longer turn into an
  unbounded dial storm. `max_sessions = 1` reproduces the previous
  behaviour. Stays under sshd's default `MaxSessions 10` out of the box
  (#180).

### Changed

- The `docs` workflow drift gate is now blocking: `go generate ./...`
  (tfplugindocs) on a clean checkout reproduces `docs/` byte-identically —
  the curated per-page content lives in the schema `MarkdownDescription`
  strings and in `examples/`, which the built-in templates render, so no
  per-resource template migration was needed — and any drift now fails CI
  instead of warning. Never hand-edit `docs/`; run `make docs` and commit
  the result (#199).

### Data Sources

- New `windows_file_acl` data source: read-only lookup of the NTFS security
  descriptor of an existing file or directory by `path`, exposing the observed
  `owner`, `owner_sid`, `target_type`, `inheritance_enabled`, `sddl` and
  `effective_access_rules` without managing the DACL. Reuses the sibling
  resource's `winclient.FileACLClient.Read` (no new winclient code) and the
  sibling resource default for `timeouts.read`. Partial fix for #206
  (`file` data source follows in a later PR).
- New `windows_directory` data source: read-only lookup of the observed
  state of an existing directory by `path`, exposing the observed
  `exists_children`, `item_count`, `last_write_time` and `attributes`
  without managing the directory. Reuses the sibling resource's
  `winclient.DirectoryClient.Read` (no new winclient code) and the sibling
  resource default for `timeouts.read`. Partial fix for #206 (`file` data
  source follows in a later PR, pending the content design decision).
- New `windows_legacy_package` data source: read-only lookup of an installed
  MSI/EXE package by `product_id` (MSI ProductCode GUID) or `display_name`
  (exact EXE `DisplayName`), exposing `installed`, `installed_version` and
  `install_date` without managing the package lifecycle. Reuses the sibling
  resource's `winclient.LegacyPackageClient.Read` (no new winclient code) and
  the sibling resource default for `timeouts.read`. Partial fix for #206
  (`file` data source follows in a later PR).
- New `windows_file` data source: metadata-only read-only lookup of an
  existing file by `path`, exposing the observed `content_sha256`,
  `size_bytes` and `last_write_time` without managing the file. Content is
  deliberately NOT exposed: returning file content from a data source would
  persist arbitrary host file bytes (frequently secrets, keys, configs) into
  terraform state on every read/plan, and winclient caps content with
  truncation anyway; metadata + digest covers the stated use cases
  (existence check, hash for triggers block, pre-deploy read). Reuses the
  sibling resource's `winclient.FileClient.Read` metadata path — the host
  computes the digest itself (`Get-FileSha256`, no bytes transferred) and
  the byte-transferring `ReadContent` path stays reserved for resource import
  (no new winclient code) — and the sibling resource default for
  `timeouts.read`. Completes all four data sources for #206.

## [0.1.1] - 2026-10-08

### Fixed

- Release archives restore the `386` and `arm` (GOARM 6) targets for
  `windows`, `linux` and `freebsd`, plus `freebsd/amd64` and
  `freebsd/arm64`. The build matrix had been reduced to
  `windows`/`linux`/`darwin` on `amd64`/`arm64` in v0.1.0, dropping the
  platforms shipped through v0.0.14 (#115).

## [0.1.0] - 2026-10-08

### Added

- New `test/terraform-cli` workspace exercising all 15 resources and 11 data
  sources through the Terraform CLI only (`init`/`fmt`/`validate`, mocked
  `terraform test`, plus `plan`/`apply`/output cross-checks/idempotence/
  `destroy` via `run-tests.sh --apply`). Flag-gated scenarios for container
  limitations (firewall, network packages, Windows feature, hostname rename).
  Live run against `tfacc-win`: 19/19 applied, 5/5 resource-vs-data checks
  PASS. Surfaced provider bugs #99, #100, #101, #102 (documented in the
  suite README with workarounds).

### Performance

- **Breaking (internal):** `internal/winclient.Client` now keeps at most one
  persistent PowerShell session open per client and reuses it across
  `RunPowerShell`/`RunPowerShellWithInput` calls, instead of dialing a fresh
  SSH connection and starting a fresh `powershell.exe` for every call. This
  amortises costly module imports (`windows_feature`'s `ServerManager` import
  alone is ~18s cold) across an entire Terraform run instead of paying them on
  every single call. Calls are serialised onto the shared session; a session
  found to be dead is transparently re-established once before the call is
  retried. `exit` inside a script now terminates the shared session rather
  than just that call — every resource was migrated off `exit 0` to a
  return-value pattern (`windows_feature`, `windows_scheduled_task`,
  `windows_legacy_package`, `windows_winget_package`), so a script that
  reports an error no longer tears down the session it is running in
  (#81).

### Fixed

- `windows_scheduled_task` could not be created with any `settings` block
  (#100): the configured ISO 8601 `settings.execution_time_limit` was passed
  straight to `New-ScheduledTaskSettingsSet -ExecutionTimeLimit`, which takes a
  `[TimeSpan]` ("Cannot convert value PT72H") — and since the attribute is
  Optional+Computed with a default, even an empty `settings` block failed. The
  generated PowerShell now converts the value with
  `[System.Xml.XmlConvert]::ToTimeSpan`. The value is stored as reported and
  compared by duration, so an equivalent spelling (`P3D` versus `PT72H`) does not
  drift. The attribute is validated as an XSD duration of days or less: year and
  month components are rejected because `ToTimeSpan` would silently approximate
  them as 365- and 30-day intervals. Trigger `execution_time_limit`/`delay` take
  no such conversion — they are string-typed CIM properties assigned verbatim —
  so they keep the full XSD grammar (`P3D`, `P1DT2H`, `P1M4DT2H5M`) and are
  compared verbatim. `PT0S` runs indefinitely on both, as documented by
  Microsoft.
- The persistent REPL session (#81) deadlocked on cold calls into chatty
  CIM/CDXML-backed cmdlets (`windows_local_user`, `windows_firewall_rule`
  reads use `Microsoft.PowerShell.LocalAccounts`/`NetSecurity`), hanging the
  provider until Terraform's own timeout. `readReplResponse` read stdout to
  completion before touching stderr; `x/crypto/ssh`'s `Session.StderrPipe`
  documents a fixed buffer shared between the two streams, so a response
  chatty enough on stderr to fill it before its stdout end marker blocked the
  remote side, with nothing draining stderr to relieve it. Both streams are
  now drained concurrently, matching how the pre-#81 transport handed
  `Stdout`/`Stderr` to `ssh.Session` as `io.Writer`s (drained by its own
  internal goroutines) rather than reading them out sequentially.
- The persistent REPL session (#81) also hung when redirected PowerShell
  output had no trailing newline (e.g. a CLIXML warning blob on stderr), so
  the bootstrap's end marker landed glued to that output on the same wire
  line. `readReplResponse` required an exact whole-line match and missed the
  marker, waiting forever on a session that never sends EOF (hanging the
  `identity-net`, `scheduling` and `storage` acceptance shards on later
  calls of already-used sessions). End markers are now recognised as a line
  suffix, keeping whatever precedes them verbatim as script output.
- The persistent session (#81) stalls on Windows PowerShell 5.1: the second
  or third stdin write of a reused `powershell.exe` session is accepted on
  the SSH channel but never reaches the child, which blocks in its stdin
  read forever with no EOF. Instrumented CI probes (remote transcript per
  REPL iteration, per-call byte deltas) localised the wedge to the 5.1
  console stdin stack under Win32-OpenSSH: identical framing under `pwsh`
  serves arbitrarily many sequential requests, and neither write pacing, an
  uncached stdin reader, nor the windows-2022 image changes the 5.1 outcome.
  The persistent session now runs under `pwsh.exe`; hosts without PowerShell
  7 transparently fall back to one `powershell.exe` process per call (the
  pre-#81 transport), which performs a single stdin write that always lands.

### Changed

- **Breaking:** the provider now connects to the target Windows host over
  **SSH** (its OpenSSH Server, invoking PowerShell) instead of WinRM. The
  `internal/winclient.Client` transport was rewritten on top of
  `golang.org/x/crypto/ssh`; the `RunPowerShell`/`RunPowerShellWithInput`
  API, the `-EncodedCommand`/stdin bootstrap, and every resource/data source
  on top of it are unchanged. The provider `port` attribute now defaults to
  `22`, and the `use_https` and `auth_type` provider attributes are removed.
  `masterzen/winrm` and its transitive NTLM/Kerberos dependencies were dropped
  from `go.mod`. The `testacc-windows` CI workflow now provisions the OpenSSH
  Server Windows capability on the runner instead of enabling WinRM.

### Added

- New resource `windows_directory`, which manages the presence, NTFS attributes
  (`hidden` / `readonly` / `system`) and absence of a directory on the target
  host. Content of the directory is never managed here: only the directory
  entry itself. Unlike `windows_file`, creating a `windows_directory` that
  already exists on the host is not an error, since a directory is naturally
  a shareable container; only a path that resolves to an existing file is
  rejected. Deleting a non-empty directory fails explicitly unless
  `recursive_delete = true`, so files not managed by Terraform are never
  silently discarded. Missing parent directories are created on demand unless
  `create_parent_directories = false`, in which case a missing parent is a
  typed, explicit error rather than a raw PowerShell exception. Pair it with
  `windows_file_acl`, which already accepts a directory target, for ownership
  and ACL management.

- New resource `windows_file_acl`, which manages the NTFS security descriptor of
  an existing file or directory: owner, DACL and inheritance protection. It
  never creates nor deletes the target, so it composes with `windows_file`,
  which preserves the security descriptor on every content update. Audit
  entries (SACL) are out of scope, and permissions are never applied
  recursively.

  `mode = "authoritative"` (the default) makes the explicit DACL exactly the
  declared `access_rule` blocks: an entry added out of band shows up as drift
  and is removed on the next apply. `mode = "additive"` enforces only the
  declared entries and leaves the rest of the DACL untouched and undiffed,
  which is what you want on a path whose permissions are partly owned by an
  installer. `Destroy` restores inheritance and strips the managed entries; it
  never deletes the secured file or directory.

  Identities are accepted as a SID, a qualified name or a bare local name, and
  are resolved on the target and **compared by SID**: renaming an account or
  qualifying it differently does not produce a spurious diff, and an orphaned
  SID left by a deleted account stays readable. Rights are compared on the
  effective access mask rather than on the `FileSystemRights` keywords, since
  the composite values overlap (`Modify` includes `Read`), and the comparison
  ignores the `Synchronize` bit, which Windows applies inconsistently: the same
  declared right lands as `0x20089` on a file but `0x120089` on a directory
  depending on which API wrote the entry.

  Observed data is exposed separately from the declarative blocks, as the
  computed `sddl` string and the `effective_access_rules` list (which includes
  inherited entries). No computed attribute lives inside an `access_rule`
  block, because Terraform cannot correlate the elements of a repeated block
  that carries computed values. `Read` reconciles rather than overwrites: a
  declared rule that matches the host is left exactly as it was written, so
  `Modify` is not rewritten into a keyword decomposition and a bare account
  name is not replaced by its qualified form.

  Two guard rails refuse a configuration that would lock an operator out: an
  `authoritative` resource with no `access_rule`, and
  `inheritance_enabled = false` with no allow entry, which would leave an empty
  effective DACL denying access to everyone including the owner.
  `preserve_inherited_on_protect` is honoured in `additive` mode but ignored
  (with a warning) in `authoritative` mode: Windows converts inherited entries
  into explicit ones only when the descriptor is committed, so the apply that
  creates those copies cannot reconcile them and no plan would ever be empty.

  Changing `owner` requires `SeTakeOwnershipPrivilege` and
  `SeRestorePrivilege`; leaving the attribute unset leaves ownership untouched
  and undiffed. The desired descriptor is streamed to the host as JSON on
  stdin, so no path, identity or right is ever interpolated into script text,
  and errors are classified from .NET exception types and Win32 codes read from
  `HResult` rather than from message text, which keeps the mapping working on a
  non-English host.

- New resource `windows_file`, which manages a single file on the target host:
  content, encoding and file attributes. Content can come from `content`
  (inline text), `content_base64` (binary), `source` (a file on the machine
  running Terraform) or `source_url` (HTTP/HTTPS), and secrets can be passed
  through the write-only `content_wo` / `content_base64_wo` attributes, which
  never reach the state or the plan and are rewritten when `content_wo_version`
  is bumped. Parent directories are created on demand, `overwrite = false`
  refuses to clobber a pre-existing file, and `attributes` enforces the
  `hidden` / `readonly` / `archive` / `system` / `temporary` flags.

  File bytes never travel in the PowerShell script: they are streamed as
  base64 on stdin and read back with `[Console]::In.ReadToEnd()`, which keeps
  quoting off megabyte payloads, avoids the fourfold blow-up of the UTF-16LE
  script encoding, and keeps content out of `-EncodedCommand`. Writes are
  atomic through a temporary file in the destination directory, so an
  interrupted apply or a full disk never leaves a truncated file. When the
  target already exists the swap uses `File.Replace`, which **preserves the
  existing security descriptor** — updating a file's content does not disturb
  an ACL managed elsewhere. Sharing violations, by far the most common failure
  mode on Windows, are retried with backoff before surfacing as `file_locked`.

  Drift detection compares SHA-256 digests rather than transferring content:
  `Read` only returns metadata, so `terraform plan` stays O(1) in bandwidth
  over any number of files and a file holding a secret is not pulled back on
  every refresh. The desired digest is computed at plan time, which is what
  makes a locally edited `source` file, or an out-of-band edit on the host,
  show up as a diff. A pinned `source_url_sha256` keeps the plan entirely
  local; without it the provider must fetch the URL on every plan and says so
  with a warning. `download_on = "target"` lets the Windows host download a
  large artifact itself and then requires the pinned digest, since the provider
  never sees those bytes.

  Importing uses the absolute path. Below 1 MiB the real content is read back
  during the import, so the first plan afterwards is clean instead of showing a
  phantom `"" -> "<content>"` diff against a file that already matches; above
  that ceiling the content is left empty and a warning explains that the first
  apply will rewrite the file.

  Ownership and ACLs are deliberately out of scope and will land as a separate
  `windows_file_acl` resource.

- Public-key and ssh-agent authentication. The provider gained
  `private_key` (PEM inline, sensitive), `private_key_path` (with `~`
  expansion), `private_key_passphrase` (sensitive) and `use_agent`, each with a
  `WINDOWS_*` environment fallback. Configured credentials are offered in the
  conventional OpenSSH order — explicit key, then ssh-agent, then password — so
  a host that refuses one method can still accept another. `password` is no
  longer required; any single method suffices.

### Security

- **Breaking:** the provider now **verifies the SSH host key** instead of
  accepting whatever the server presents. `ssh.InsecureIgnoreHostKey()` is gone
  from the default path. Verification uses either `known_hosts_path` (an
  OpenSSH `known_hosts` file, defaulting to `~/.ssh/known_hosts`) or the new
  `host_key` attribute, which pins the expected public key inline in
  `authorized_keys` form for CI and Terraform Cloud, where no `known_hosts`
  file exists. When neither is usable the provider **fails closed** rather than
  connecting unverified. A key that changes under an already-known host is
  reported as a possible man-in-the-middle, distinctly from a
  host-not-yet-known error.

  Without this check, authentication proved the client's identity to the server
  but nothing about who answered, so any host able to intercept the connection
  could have harvested credentials and the PowerShell payloads the provider
  sends — including secrets passed on stdin.

  **Upgrading:** add `host_key` (from `ssh-keyscan <host>`, fingerprint verified
  out of band) or point `known_hosts_path` at a populated file. Existing
  configurations will fail to connect until one of these is set. The escape
  hatch is `insecure_ignore_host_key = true`, which restores the previous
  behaviour, cannot be combined with `host_key` or `known_hosts_path`, and emits
  a warning on every plan and apply.

- The provider `port` attribute gained a `WINDOWS_PORT` environment fallback,
  so every connection attribute now has one — which is what the documentation
  already claimed. A value that is not a usable TCP port is ignored rather than
  dialed, leaving `New` to default to `22`.

### Fixed

- `windows_local_user`: `password_never_expires` always read back as `false`,
  producing `Provider produced inconsistent result after apply` for any account
  configured with `password_never_expires = true`. The read path took the value
  from `$User.PasswordNeverExpires`, but the `LocalUser` object returned by
  `Get-LocalUser` has no such member — it is a `New-LocalUser`/`Set-LocalUser`
  parameter only — so the expression always evaluated to `$null` and serialised
  as `false`, whatever had been written. The flag is now derived from the
  `ADS_UF_DONT_EXPIRE_PASSWD` (`0x10000`) bit of the account's ADSI `UserFlags`,
  which is exactly the bit the cmdlet parameter toggles, with a fallback to the
  `PasswordExpires`-is-null check. Because this was a read-side defect, the
  write-side workarounds it had accumulated (splitting the flags across separate
  `Set-LocalUser` calls, a follow-up `Disable-LocalUser`, a verify-and-retry
  loop, and an extra SSH round-trip to re-read state after Create/Update) are
  all removed: `Create` issues one `New-LocalUser`, `Update` one
  `Set-LocalUser`. This unblocks `TestAccWindowsLocalUser_DisabledAndFlags`.
- `windows_local_group_member` (data source): looking a member up by name failed
  with `member "<name>" not found in group "<group>"` even when the membership
  existed. `Get-LocalGroupMember` reports member names in the machine/domain
  qualified form (`MACHINE\user`), but the data source's Read matched them
  against the bare requested name with `strings.EqualFold`, which never matched.
  A new `memberNameMatches` helper now compares the bare account component (the
  part after the last `\`) with an exact-match fast path, so a bare `user`
  lookup resolves a qualified `MACHINE\user` result. The same helper is applied
  to the resource's `ImportState` name-based lookup for consistency. This
  unblocks `TestAccWindowsLocalGroupMemberDataSource_Basic`. (#73)
- `windows_scheduled_task`: trigger datetime boundaries (`start_boundary`,
  `end_boundary`) could come back from `Get-ScheduledTask` with a `+00:00`
  offset (e.g. `2026-01-01T08:00:00+00:00`) while the plan held the canonical
  `Z` form, causing Terraform to reject the apply with `Provider produced
  inconsistent result after apply` even though both denote the same instant. The
  `winclient` layer now canonicalizes every datetime it maps into state
  (`start_boundary`, `end_boundary`, and the read-only `last_run_time` /
  `next_run_time`) to UTC RFC3339 `Z` via a new `normalizeDT` helper in
  `stPayloadToState`, mirroring the PowerShell `Format-DT` behaviour. (#72)
- `windows_scheduled_task`: on a trigger type where an interval is not
  applicable (e.g. `weeks_interval` on a `Daily` trigger, `days_interval` on a
  `Weekly` trigger), the Computed attribute could stay `unknown` after apply,
  causing Terraform to reject the result with `Provider returned invalid result
  object after apply`. On a create the prior model *is* the plan, where an unset
  `Optional+Computed` interval is `unknown`; `buildTriggerObject` copied that
  `unknown` when Windows reported the interval as `0`. It now only preserves a
  prior interval value when it is *known* and otherwise resolves to `null`.
  Applies symmetrically to `days_interval` and `weeks_interval`. (#70)
- `TestAccWindowsLocalGroupMemberDataSource_Basic` hardcoded a lookup of the
  built-in `Administrator` account in the `Administrators` group. That account
  is disabled/renamed on GitHub-hosted `windows-latest` runners, so the data
  source read failed with `member "Administrator" not found in group
  "Administrators"`. The test now provisions its own throwaway group, user, and
  membership via the sibling resources and looks the pair up through the data
  source (mirroring the `windows_local_user` data-source fixtures), keeping it
  host-agnostic. Test-only fix. (#63)
- `windows_local_user` acceptance fixtures embedded the account name in the
  password literal (`"P@ssw0rd-Acc-" + name + "!"`). Windows password-complexity
  policy rejects any password containing the user's samAccountName, so create
  failed with `InvalidPasswordException` before the resource/data source was
  ever read (seen on `TestAccWindowsLocalUserDataSource_ByName` and `_BySID`).
  The data-source fixture and the two resource fixtures that still interpolated
  `name` now use fixed complexity-satisfying literals; the password is never
  asserted (ADR-LU-3). Test-only fix. (#62)
- `windows_scheduled_task`: creating a task in a non-root folder whose `path`
  carried a trailing backslash (e.g. `"\\TF\\"`) failed with `The filename,
  directory name, or volume label syntax is incorrect. (Exception from HRESULT:
  0x8007007B)` — `ITaskFolder::CreateFolder` rejects a folder name ending in a
  backslash. `Ensure-TaskFolder` now normalises the path with `TrimEnd('\')`
  before the `GetFolder`/`CreateFolder` calls (matching `Remove-EmptyFolder`),
  keeping the root path a no-op. Regressed after #54. This also unblocks
  `TestAccWindowsScheduledTaskDataSource_Basic`, which uses a trailing-backslash
  fixture path. (#61)
- Data-source `_NotFound` acceptance tests for `windows_registry_value`,
  `windows_service`, and `windows_scheduled_task` left `ExpectError: nil`
  while deliberately exercising a *not found* case. The provider returned the
  expected error, but with no error `regexp` the step treated it as a failure.
  Each test now sets an `ExpectError` regex targeting that data source's
  not-found diagnostic (e.g. `No Windows service named .* was found`), so the
  tests pass in `testacc-windows`. Test-only fix. (#56)
- `windows_local_user` data-source acceptance tests: the `_ByName` and
  `_BySID` fixtures built names as `"tf-acc-ds-name-"`/`"tf-acc-ds-sid-"`
  plus the default `tf-test` suffix, yielding 22- and 21-character names
  that exceeded the schema's `LengthBetween(1, 20)` on `name`, so the plan
  failed before reaching WinRM (`Invalid Attribute Value Length`). The
  prefixes are now `"ds-name-"`/`"ds-sid-"` (15/14 chars resolved), keeping
  the names unique and within the limit. (#55)
- `windows_scheduled_task`: folder creation called a non-existent COM method
  `CreateSubFolder` on `ITaskFolder`, so creating any task in a non-root folder
  failed with `[System.__ComObject] does not contain a method named
  'CreateSubFolder'`. `Ensure-TaskFolder` now uses the correct
  `ITaskFolder::CreateFolder`, which builds the entire nested folder tree in a
  single call; the creation stays idempotent via a `GetFolder` guard. This also
  unblocks `TestAccWindowsScheduledTaskDataSource_Basic`/`_NotFound`, which share
  the folder fixture. Mock-based unit tests could not catch this COM-runtime
  bug; a script-level regression guard now pins the correct method. (#54)
- `windows_local_group_member`: fixed an unterminated PowerShell regex
  literal (`'^-+`) in the member-listing script. The missing closing
  quote swallowed the rest of the script, so every read failed with a
  `WinRM transport error` (`Unexpected token 'The' ...`). Any read of the
  resource or data source was inoperative on the host; unit tests (mocks)
  did not catch it. Now `'^-+'` is properly closed. (#53)
- `windows_feature` data-source acceptance test: `TestAccWindowsFeatureDataSource_NotFound`
  had `ExpectError: nil` while the data source deliberately raises a diagnostic
  for a missing feature, so the framework treated the expected error as a
  failure. The step now matches the provider's actual detail wording via
  `regexp.MustCompile("No Windows feature named .* was found")`, mirroring the
  not-found idiom used by the sibling `firewall_rule` / `environment_variable`
  data-source tests. (#43)
- `windows_local_user` acceptance tests: the data-source suites no longer
  assume the built-in `Administrator` account (name / well-known RID-500 SID),
  which is disabled/renamed on GitHub-hosted `windows-latest` runners. Both
  `TestAccWindowsLocalUserDataSource_ByName` and `_BySID` now provision their
  own throwaway local user via the sibling resource and look it up through the
  data source, referencing the fixture's attributes (including the SID
  Windows assigns) so the tests are host-agnostic. (#42)
- `windows_scheduled_task` acceptance tests: corrected stale HCL that used
  singular `action {}` / `trigger {}` blocks. `actions`, `triggers`, and
  `principal` are nested attributes in the current schema and must use
  assignment syntax (`actions = [{ ... }]`, `principal = { ... }`), not block
  syntax — the block form fails config validation with `Blocks of type ... are
  not expected here` / `argument ... is required`. Updated the affected
  `TestCheckResourceAttr` state paths accordingly (e.g. `principal.user_id`,
  `actions.0.execute`). (#41)
- `windows_firewall_rule`: Create/Update no longer fail with
  `Cannot convert value "True" to type ...NetSecurity.Enabled`. The `-Enabled`
  parameter is an enum, not a `[bool]`, so the generated PowerShell now emits
  the `'True'`/`'False'` string tokens instead of `$true`/`$false`. (#40)
- winclient transport: PowerShell scripts are no longer inlined on the command
  line via `-EncodedCommand`. Only a fixed bootstrap is passed on the command
  line; the real script (UTF-16LE base64) is streamed on stdin, keeping the
  command line at a constant ~600 chars. This resolves `The command line is too
  long.` failures on larger scripts — notably the `windows_service`,
  `windows_firewall_rule`, `windows_local_group_member` and
  `windows_registry_value` data-source reads — while preserving UTF-16LE
  fidelity for non-ASCII values. (#39)
- The provider `timeout` attribute was documented as an "operation timeout",
  but it only ever bounded connection establishment (`net.Dialer.Timeout` and
  `ssh.ClientConfig.Timeout`). Command duration is bounded by the request
  context, i.e. the per-resource `timeouts {}` block. Behaviour is unchanged;
  the description now says what the attribute does, so raising it to
  accommodate a slow install is no longer mistaken for a fix.
- `Configure` rejected an unknown value for the string credentials but silently
  accepted one for `port`, `timeout`, `use_agent` and `insecure_ignore_host_key`,
  where it would collapse to the zero value — dialing port 22, or flipping host
  key verification — instead of failing. All connection attributes are now
  checked.
- Transport failures were reported with four different wordings across the
  resources (`powershell transport error`, `PowerShell transport error`,
  `transport error`, `SSH transport error`). They all say `SSH transport error`
  now, which is also what the transport actually is.

### Fixed (acceptance suite)

- `windows_scheduled_task` updates failed with "A parameter cannot be found
  that matches parameter name 'Description'". `Set-ScheduledTask` has no
  `-Description` parameter, unlike `Register-ScheduledTask` used on create. The
  description is now set on the task object and written back, and it is applied
  unconditionally so clearing it in the configuration clears it on the host.
  (#82)
- `windows_scheduled_task` import failed with a framework Value Conversion Error
  on `timeouts`. With no prior state to copy from, the attribute kept its Go
  zero value, whose object carries no attribute types, so the framework saw
  `tftypes.Object[]` where the schema declares
  `Object["create","delete","update"]`. Import now writes a null value carrying
  the schema's types, and both halves derive from one `timeouts.Opts` so they
  cannot disagree. (#83)


- `TestAccWindowsServiceDataSource_Basic` looked up a service named `SSH`,
  which does not exist: the SCM name for OpenSSH Server is `sshd` (`OpenSSH SSH
  Server` is only its display name). A leftover of the WinRM -> SSH rename,
  which also left the data block labelled `winrm`.
- `TestAccWindowsLocalGroupMemberDataSource_Basic` still failed after #73. The
  qualified-name lookup worked, but the data source then wrote the
  host-qualified name Windows returns (`HOST\\alice`) back into `member_name`,
  which is a **Required** argument, so it no longer matched the configuration.
  It now echoes the value as written; `member_sid` remains the resolved
  identity, and the resource's `member_name` is Computed and still holds the
  canonical form.

### Changed (CI)

- Acceptance pre-checks required `WINDOWS_PASSWORD` specifically, in 21
  duplicated copies. The public-key leg of the matrix clears that variable on
  purpose -- to prove the key alone authenticates -- so 69 of the 85 tests in the
  `rest` shard skipped there, and the failures among them were invisible. The
  suite now requires a host, a username and **at least one** credential, in a
  single shared `testAccRequireEnv` mirroring `winclient.buildAuthMethods`. The
  auth method the provider recommends is no longer the one it does not test.

- The acceptance suite is now sharded across runners (`feature`, `feature-ds`,
  `rest`), cutting wall clock from ~12min to ~6min. Two thirds of the runtime is
  `windows_feature`: `Get-WindowsFeature` imports the ServerManager module on
  every call (~18s) and each call gets a fresh SSH connection and
  `powershell.exe`, so Terraform's 5-6 reads per test pay it 5-6 times.
  Sharding rather than `t.Parallel()` because DISM and `Install-WindowsFeature`
  are machine-global and serialised by Windows; separate runners are separate
  machines. The floor is the slowest single test, so going further needs a
  persistent PowerShell session in `winclient`.
- Shard filters are anchored on `^TestAcc`, which also stops the acceptance job
  re-running the ~200 unit tests that `test.yml` already covers on ubuntu.
- Fixed the `publickey` leg, which never authenticated: `ssh-keygen -N '""'` is
  a PowerShell 5.1 workaround and under `pwsh` 7 passes two literal quotes as
  the passphrase, leaving the key encrypted and unusable under `BatchMode`.

### Documentation

- `README.md` still described the provider as WinRM-based, and its example
  configuration set the removed `auth_type` attribute — a copy-paste that no
  longer plans. It now covers the SSH transport, how to enable OpenSSH Server on
  the target, the three authentication methods, host key verification and the
  full set of `WINDOWS_*` variables.
- Added **ADR-0010** (SSH as the transport) and **ADR-0011** (verify host keys by
  default, and fail closed), recording the two decisions behind #78 and #79 —
  including the invariants `auth.go` must preserve and the known ssh-agent
  limitation on Windows.
- The KDust pipeline prompts (`.claude/agents/`, `.kdust/prompts/v2/`) still
  instructed agents to target "PowerShell Remoting (WinRM)" and to mock WinRM,
  so the next generated resource would have been specified against the old
  transport. They now describe the SSH client and its `RunPowerShell` surface.
- `CLAUDE.md` claimed CI fails on `docs/` drift; the `docs` workflow is
  deliberately a schema-validation gate with a non-blocking drift step. The note
  now matches the workflow, and `make test`'s documented timeout matches the
  `GNUmakefile`.
- Documented that ssh-agent authentication is unavailable when Terraform itself
  runs on Windows, since the agent is exposed as a named pipe rather than a Unix
  socket.

### Internal

#### Changed

- Data sources normalization: aligned acceptance test naming to `TestAccWindows<R>DataSource_<Case>`,
  removed the unused `client *winclient.Client` field from data sources that only need their typed sub-client,
  unified the `schema` import alias in `datasource_windows_environment_variable.go`,
  moved `windowsScheduledTaskDSModel` and friends from `resource_windows_scheduled_task.go` to
  `datasource_windows_scheduled_task.go`, and sorted `provider.DataSources()` alphabetically.
- Resources normalization: renamed hostname test files to match the project convention
  (`*_test.go` for unit, `*_acc_test.go` for acceptance), removed the unused `client *winclient.Client`
  field from 9 resources whose Configure stored it without ever reading it back, aligned
  `windows_local_group_member` acceptance test names to `TestAccWindows<R>_<PascalCase>`,
  and sorted `provider.Resources()` alphabetically.

### Data Sources

#### Added

- `windows_winget_package` data source: read-only lookup of a single
  winget-managed package on a remote Windows host via WinRM and the
  `Microsoft.WinGet.Client` PowerShell module. Reuses the twin resource's
  `winclient.WingetPackageClient.Read` pipeline (Equals(Id) filter,
  ARP-only detection, single retry on `source_unreachable`) and surfaces
  an explicit `not_found` Terraform error when the package is absent
  from both the catalog and ARP — data sources never silently
  produce empty state.

### Added

- **WriteOnly credential attributes (Tier 3, TPF v1.14.1)** on every
  resource that previously persisted plaintext passwords in
  `terraform.tfstate`:
  - `windows_local_user.password_wo` (paired with the existing
    `password_wo_version` rotation counter).
  - `windows_service.service_password_wo` (paired with the legacy
    `service_password`; no version counter is needed because the
    WriteOnly value is re-read from configuration on every plan and
    forwarded to `Set-Service` unconditionally — re-supplying the same
    value is naturally idempotent).
  - `windows_scheduled_task.principal.password_wo` (re-uses the
    existing `principal.password_wo_version` counter as the rotation
    trigger; the Update path was already version-gated so no
    server-side change was needed).

  All three new attributes are declared with `WriteOnly: true,
  Sensitive: true` and are **never written to `terraform.tfstate`** —
  the framework strips the value from state automatically after each
  CRUD response. They are mutually exclusive with their legacy
  state-persisted counterpart (`resourcevalidator.Conflicting` at the
  resource level for `local_user` / `service`, inline check inside
  `scheduledTaskPrincipalCrossFieldValidator` for `scheduled_task`
  because the attributes live inside a nested block).

  The legacy `password` / `service_password` / `principal.password`
  attributes are now flagged with a `DeprecationMessage` pointing at
  the WriteOnly replacement; `terraform plan` will surface the
  deprecation warning on every run until the operator migrates. The
  attributes themselves remain functional — removal is scheduled for
  v2.x.

  Migration is one-line per credential and does not require a state
  rewrite:

  ```hcl
  # Before (legacy, persisted in state)
  resource "windows_local_user" "svc" {
    name     = "svc-app"
    password = var.svc_password   # <- persisted
  }

  # After (Tier 3, never persisted)
  resource "windows_local_user" "svc" {
    name                = "svc-app"
    password_wo         = var.svc_password   # <- WriteOnly
    password_wo_version = 1                  # increment to rotate
  }
  ```

- **Structured `tflog.Debug` instrumentation on every CRUD hot path**
  for the eight resources that previously had zero `tflog` coverage
  (`windows_service`, `windows_scheduled_task`, `windows_registry_value`,
  `windows_local_user`, `windows_local_group`, `windows_feature`,
  `windows_legacy_package`, `windows_winget_package`). Payloads always
  include the natural identifier (name, id, sid, hive+path+name, or
  package_id+source) and never include sensitive values — passwords
  are represented exclusively by their `password_wo_version` counter.
  Notable: `windows_scheduled_task` Update logs a computed
  `password_rotated` boolean so operators can audit credential
  rotations from the log stream alone (no provider-level trace
  required).

- GitHub Actions CI pipeline (`.github/workflows/`):
  - `test.yml`: build + `go vet` matrix on Go 1.22 / 1.23, unit tests
    with race detector and coverage upload, and `golangci-lint v1.61`
    using the existing `.golangci.yml` ruleset. Triggered on every push
    to `main` and on pull requests.
  - `docs.yml`: regenerates `docs/` via `go generate ./...`
    (tfplugindocs) and fails the run if the worktree drifts. Acts as a
    hard gate against schema changes that forget to refresh the
    Markdown shipped to the Registry. Path-filtered to provider /
    examples / templates / tooling changes.
  - Acceptance tests (`TF_ACC=1`) are deliberately not run in CI — they
    require a live Windows host over WinRM and belong in a separate
    self-hosted runner / lab pipeline.
- `.github/dependabot.yml`: weekly grouped Go-module and
  GitHub-Actions updates. Major bumps on `terraform-plugin-framework`
  and `terraform-plugin-go` are explicitly ignored (manual review
  required because of breaking-change cadence).
- `.github/pull_request_template.md`: enforces a contributor checklist
  covering unit tests, linting, doc regeneration, CHANGELOG entry, and
  TF_ACC validation when applicable.

### Fixed

- **`windows_registry_value.hive`: invalid schema declared both
  `Required: true` and `Computed: true`.** Terraform itself rejected the
  combination at schema validation time
  (`cannot set both Computed and Required`), but the bug had remained
  hidden until tfplugindocs was wired into CI as part of Tier 2/4 — no
  step in the previous workflow ever ran
  `terraform providers schema -json` on the live provider. Fixed by
  removing the spurious `Computed: true`; the `hiveNormalizePlanModifier`
  contract (uppercase normalisation) is preserved unchanged because plan
  modifiers operate on the planned value regardless of `Computed`.

### Changed

- `go.sum` populated for the modules introduced in Tier 2
  (`terraform-plugin-framework-timeouts`, `terraform-plugin-docs`) and
  for `terraform-plugin-testing` (pinned to **v1.10.0** — the last
  release that targets Go 1.21+/1.22 without bumping the project
  toolchain to Go 1.25). The latter was already imported by three
  acceptance-test skeleton files under the `acceptance` build tag but
  had never been reflected in `go.mod`. Without this pin
  `go mod tidy` would resolve to the latest 1.16.x line which requires
  Go 1.25.8 and breaks the entire module graph for current consumers.
- `.github/workflows/docs.yml`: drift detection step is now
  `continue-on-error: true` while the per-resource templates under
  `templates/` are stubs. The schema-validation half of the workflow
  remains hard-blocking — it is what surfaced the
  `windows_registry_value.hive` bug above. See the inline header in
  the workflow for the migration plan.
- `.github/workflows/docs.yml`: pre-installs Terraform 1.9.8 via
  `hashicorp/setup-terraform@v3` so tfplugindocs picks up the binary
  from `PATH` instead of triggering its bundled `hc-install` download
  path, which fails on `terraform-plugin-docs <=v0.20.1` because of an
  expired GPG signing key.

### Security

- **`windows_service` and `windows_scheduled_task`: stop embedding plaintext
  passwords in PowerShell `-EncodedCommand` payloads.** Both resources used to
  render `service_password` / `principal.password` into the script body via
  `psQuote`, which meant the cleartext was visible to anyone with access to
  WinRM trace logs, IIS WMSvc traces, or any host-side `Set-PSDebug` /
  `Start-Transcript` output on the target. The script body is now scrubbed of
  password values: the plaintext is piped over stdin and read by the script
  through `[Console]::In.ReadLine()` (mirrors the existing `ADR-LU-3` pattern
  used by `windows_local_user`). Regression-guard unit tests assert the
  password is absent from the rendered script and present on stdin
  (`TestCreate_PasswordInjectedViaStdin_NotInScriptBody` and the equivalent
  Update / scheduled-task variants). No state-format or schema change; no
  user action required.

### Added

- Per-operation `timeouts {}` block on the four long-running resources —
  `windows_winget_package`, `windows_legacy_package`, `windows_feature` and
  `windows_scheduled_task` — backed by
  `terraform-plugin-framework-timeouts`. Users can now bound the wall-clock
  duration of `Create`, `Update` and `Delete` independently of the
  provider-level WinRM transport timeout. Defaults: 30 minutes for the three
  package/feature resources (large downloads, MSI/MSIX execution,
  AD-Domain-Services with sub-features), 5 minutes for scheduled tasks
  (CRUD via the `ScheduledTasks` PowerShell module is fast). The block is
  Optional+Computed; absent configuration keeps the default. Note: on
  `windows_legacy_package` the new wall-clock budget is layered on top of
  the existing installer-process `timeout_seconds` attribute; both are
  preserved (different scopes, not redundant).

- `tools/tools.go` and `generate.go` to pin and invoke
  `terraform-plugin-docs` (`tfplugindocs`). `make docs` (alias for
  `go generate ./...`) regenerates the registry-rendered documentation
  under `docs/` directly from the live provider schema, including the new
  `timeouts {}` blocks. The `tools` build tag keeps the generator out of
  the production binary.

- `windows_legacy_package` resource: manages the full lifecycle (install /
  update / uninstall) of Windows software distributed as legacy installers —
  Windows Installer `.msi` packages (via `msiexec.exe`) and `.exe` wrappers
  (InstallShield, NSIS, Inno Setup) via `Start-Process` — over WinRM.
  Complements `windows_winget_package` for software not available via winget
  or shipped as a local/internal binary. Source resolution from local
  `source_path` or fetched `source_url` (mutually exclusive, schema-enforced),
  with mandatory checksum verification (`sha256` / `sha1` / `md5`) before
  exec. MSI ProductCode is auto-extracted at Create when `product_id` is
  omitted. Detection reads both 64-bit and `Wow6432Node` Uninstall registry
  hives; EXE installs are located by `display_name_pattern` (wildcard /
  regex against `DisplayName`) or via an explicit `uninstall_command`. Default
  `valid_exit_codes = [0, 3010]` (3010 = soft reboot). In-place updates for
  `valid_exit_codes`, `timeout_seconds`, `log_path`, `environment` (marked
  sensitive — may carry license keys / proxy creds); all other attributes are
  ForceNew. Import supported by ProductCode GUID (MSI) or exact DisplayName
  (EXE). Drift on manual uninstall removes the resource from state and
  triggers re-create on next apply.

- `windows_winget_package` resource: manages the full lifecycle (install /
  update / uninstall) of a Windows software package via the Microsoft Windows
  Package Manager (`winget`) using the `Microsoft.WinGet.Client` PowerShell
  module over WinRM. Supports create, in-place version update, drift detection,
  deletion, and import. Package scope is always `SystemOrUnknown` (machine-level)
  with silent mode enforced and agreements auto-accepted. Covers 7 attributes:
  `package_id` (ForceNew), `source` (default `winget`; ForceNew), `version`
  (optional pinned version; in-place update), `override` (ForceNew; no control
  chars), `id` (composite `<source>:<package_id>`), `installed_version`
  (observed), and `name` (observed). Handles 9 error kinds with typed
  diagnostics: `module_missing`, `already_installed`, `version_not_available`,
  `blocked_by_policy`, `permission_denied`, `source_unreachable` (1 retry),
  `catalog_error`, `resource_in_use` (3× back-off retry), and `unknown`.
  Import format: `<source>:<package_id>` (first-colon split).

- `windows_firewall_rule` data source: reads the observed state of a Windows
  Defender Firewall rule by its stable technical `name` (InstanceID). Mirrors
  the resource schema in read-only form (no plan modifiers, no defaults beyond
  an implicit `policy_store = "PersistentStore"` applied at Read time). Returns
  an explicit error diagnostic when the rule is not found in the target policy
  store. Reuses the resource's `listFromStrings` helper and the
  `*winclient.FirewallRuleError` enrichment path for typed diagnostics.

- `windows_firewall_rule` resource: manages the full lifecycle of a Windows
  Defender Firewall with Advanced Security rule on a remote host via WinRM +
  PowerShell (`NetSecurity` module). Supports create, in-place update, drift
  detection, deletion, and import. Covers all 19 rule attributes including root
  properties (`direction`, `action`, `profile`, `edge_traversal_policy`,
  `group`, `policy_store`) and filter sub-objects (`protocol`, `local_port`,
  `remote_port`, `local_address`, `remote_address`, `program`, `service`,
  `interface_type`) retrieved via the `Get-NetFirewall*Filter` pipeline.
  Enum fields are normalised to canonical English values regardless of host
  locale (InvariantCulture pinning, ADR-FR-5). Empty filter lists are
  normalised to `["Any"]` to prevent permadiff (ADR-FR-6). Cross-field
  validators enforce profile exclusivity (CV-1) and port/protocol compatibility
  (CV-2). `name`, `group`, and `policy_store` are ForceNew. `GroupPolicy` and
  `RSOP` stores are read-only and return an explicit diagnostic. Import ID
  format: `<name>` (PersistentStore assumed) or `<policy_store>/<name>`.
  Requires Local Administrator on the target host.

- `windows_scheduled_task` resource and data source: manages the full lifecycle
  of a Windows Scheduled Task on a remote host via WinRM + PowerShell
  (ScheduledTasks module, Windows Server 2012+ / Windows 8+). Supports create,
  in-place update, drift detection, deletion, and import. Features include:
  recursive task-folder creation and pruning; configurable principal (including
  domain accounts with semantic write-only password and `password_wo_version`
  rotation counter, ADR-ST-3); up to 32 sequential executable actions; up to 48
  triggers of types `Once`, `Daily`, `Weekly`, `AtLogon`, `AtStartup`, and
  `OnEvent` (XML-injection route for OnEvent, ADR-ST-5); full task settings
  block (`New-ScheduledTaskSettingsSet`). Cross-field validators enforce
  password/logon-type mutual exclusion (EC-4/EC-5) and trigger type–field
  compatibility (EC-7). Import ID format: `<TaskPath><TaskName>` (e.g.
  `\MyFolder\MyTask`). Requires Local Administrator on the target host.



- `windows_environment_variable` resource and data source: manages (or reads)
  a single Windows environment variable (`machine` or `user` scope) on a remote
  host via WinRM + PowerShell. Uses the `.NET Microsoft.Win32.Registry` API for
  type-safe `REG_SZ` / `REG_EXPAND_SZ` storage (ADR-EV-1). Broadcasts
  `WM_SETTINGCHANGE` after every mutation so newly started processes inherit the
  change without a reboot; broadcast failure is non-fatal (ADR-EV-2). Reads
  always use `DoNotExpandEnvironmentNames` for stable drift detection with raw
  `%VAR%` tokens (ADR-EV-5). Import ID format: `<scope>:<name>` (e.g.
  `machine:JAVA_HOME`). Scope `machine` requires Local Administrator; `user`
  requires no elevation. The data source returns a Terraform error for
  non-existent variables (no silent empty state).

- Add 7 data sources mirroring resources: `windows_feature`, `windows_hostname`,
  `windows_local_group`, `windows_local_group_member`, `windows_local_user`,
  `windows_registry_value`, and `windows_service`. Each data source is read-only
  (no Create/Update/Delete/ImportState), uses Required or Optional+ExactlyOneOf
  lookup keys, returns all other attributes as Computed, and raises an explicit
  `AddError` diagnostic when the target object is not found (no silent empty
  state). Write-only or input-only attributes (`password`, `service_password`,
  `status`, `restart`, `source`) are intentionally absent. Full schema
  documentation generated in `docs/data-sources/`.

- `windows_registry_value` resource: manages a single named value (or the
  unnamed **Default** value) inside a Windows registry key on a remote host via
  WinRM + PowerShell, using the `.NET Microsoft.Win32.Registry` API directly
  for type-safe, robust access across all seven Windows registry value kinds
  (`REG_SZ`, `REG_EXPAND_SZ`, `REG_MULTI_SZ`, `REG_DWORD`, `REG_QWORD`,
  `REG_BINARY`, `REG_NONE`). Missing parent keys are created automatically and
  recursively at Create time; only the targeted value is removed at Delete time.
  `REG_DWORD` and `REG_QWORD` are expressed as decimal strings to avoid uint32
  overflow and `float64` precision loss (ADR-RV-3). `REG_BINARY` and `REG_NONE`
  use lowercase hex without separators (ADR-RV-4). `REG_EXPAND_SZ` reads raw
  `%VAR%` tokens by default (`expand_environment_variables = false`) for stable
  drift detection (ADR-RV-5). The resource ID is a composite
  `HIVE\PATH\NAME`; the Default value (`name = ""`) has a trailing-backslash
  ID. `hive` input is case-insensitive and normalised to uppercase (ADR-RV-6).
  Three-method client interface (`Set`/`Read`/`Delete`) with a type-conflict
  guard at both plan and runtime layers (ADR-RV-7, EC-3). All PowerShell
  parameters are psQuote-escaped; no user data is raw-concatenated into scripts.
  Structured error classification: `type_conflict`, `not_found`,
  `permission_denied`, `invalid_input`, `unknown`. Import supported via
  `terraform import windows_registry_value.<name> 'HIVE\PATH\NAME'`.

- `windows_local_user` resource: manages a Windows local user account (SAM
  database) on a remote host via WinRM and PowerShell
  (`Microsoft.PowerShell.LocalAccounts`, Windows Server 2016 / Windows 10+).
  The Terraform resource ID is the user **SID** (stable across renames);
  changing `name` issues `Rename-LocalUser -SID` in place — no resource
  replacement (ADR-LU-1). Supports `full_name`, `description` (48-char
  Windows limit, EC-8), `enabled`, `password_never_expires`,
  `user_may_not_change_password`, `account_never_expires`, and
  `account_expires` (RFC3339, future-only at Create, EC-13). Password is
  **Sensitive-only** in TPF 1.13.0 (write-only migration path documented for
  TPF ≥ 1.14.0); plaintext injected via stdin — never in
  `-EncodedCommand` payloads or WinRM trace logs (ADR-LU-3). Password
  rotation driven by `password_wo_version` counter (EC-6). Built-in accounts
  (RID 500/501/503/504) protected against deletion with a hard error
  (ADR-LU-2, EC-2). `password_last_set` is read-only and does not drive
  autonomous drift (ADR-LU-4). Import accepts SID (starts with `S-`) or SAM
  name; post-import `password` is null (EC-11). Structured error
  classification: `not_found`, `already_exists`, `builtin_account`,
  `rename_conflict`, `password_policy`, `permission_denied`, `invalid_name`,
  `unknown`. Adds `ResolveLocalUserSID` helper (symmetric to `ResolveGroup`
  in `local_group_helpers.go`) for resolving a SAM name or SID string to a
  canonical `*UserState` — available for future resources that need local
  user identity resolution without duplicating PowerShell logic.

- `windows_local_group_member` resource: non-authoritative single-membership
  management for Windows local groups (companion to `windows_local_group`).
  Each Terraform resource instance represents one `(group, member)` pair;
  out-of-band memberships are left undisturbed (EC-12). Composite resource ID
  is `"<group_sid>/<member_sid>"` — both SIDs are stable across renames.
  Supports all Windows identity formats for `member` (`DOMAIN\user`, UPN,
  local username, direct SID string). Implements three-tier orphaned-AD-SID
  fallback (`Get-LocalGroupMember` → `Win32_GroupUser` WMI → `net localgroup`)
  for groups containing stale AD SIDs (EC-6). BUILTIN groups (`Administrators`,
  `Remote Desktop Users`, etc.) are explicitly supported as primary targets
  (EC-9). Import accepts `"<group>/<member>"` with name or SID on either side.
  Structured error classification: `group_not_found`, `member_already_exists`,
  `member_unresolvable`, `member_not_found`, `permission_denied`, `unknown`.

- `windows_local_group` resource: manages a Windows local group (Local Users
  and Groups) on a remote host via WinRM and PowerShell
  (`Microsoft.PowerShell.LocalAccounts`, Windows Server 2016 / Windows 10+).
  The Terraform resource ID is the group **SID** (stable across renames);
  changing `name` issues `Rename-LocalGroup` in place — no resource
  replacement. Built-in groups (SID prefix `S-1-5-32-*`) are protected against
  deletion with a hard error. Membership management is out of scope (delegated
  to the future `windows_local_group_member` resource). Supports import by
  group name **or** SID (auto-detected by `S-` prefix). Structured error
  classification: `not_found`, `already_exists`, `builtin_group`,
  `permission_denied`, `name_conflict`, `invalid_name`, `unknown`.

- `windows_hostname` resource: manage the NetBIOS computer name of a remote
  Windows host over WinRM via `Rename-Computer`. Renames are asynchronous —
  the resource never reboots on its own and surfaces `current_name`,
  `pending_name` and `reboot_pending` to drive downstream reboot
  orchestration. The Terraform ID is anchored on `MachineGuid` so it
  survives renames and detects machine replacement out-of-band. Supports
  case-insensitive idempotency, NetBIOS validation (length, charset,
  leading/trailing hyphen, purely numeric), `force`, structured error
  classification (`invalid_name`, `permission_denied`, `domain_joined`,
  `unreachable`, `machine_mismatch`, `concurrent_modification`), and
  import by `MachineGuid`. Workgroup machines only in v1; domain-joined
  hosts are rejected. Destroy is a no-op (a Windows host cannot exist
  without a hostname).
- `windows_feature` resource: install/uninstall a Windows Server role or
  feature over WinRM via `Get-/Install-/Uninstall-WindowsFeature`
  (ServerManager). Supports `include_sub_features`,
  `include_management_tools`, offline `source` (SxS/WIM), `restart`,
  drift detection (`install_state`, `installed`), pending-reboot signalling
  (`restart_pending`), import by feature name, and structured error
  classification (not_found, source_missing, dependency_missing,
  unsupported_sku, permission_denied, timeout).
- `windows_service` resource: full lifecycle management of Windows services
  over WinRM (create, read, update, delete, import). Supports start type,
  runtime status control (Running/Stopped/Paused), custom service account
  with write-only password semantics, dependencies, and cross-field
  validation (EC-4, EC-11).
