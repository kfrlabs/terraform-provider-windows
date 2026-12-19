# Acceptance maturity matrix — `windows_*` resources

Date: 2026-12-19. Sources: merged PRs (`/terraform/acc-cycles` campaigns,
aggressive CLI salvos LAB 201 → LAB 203, unit fixes), `test/acc/` scenarios,
lanes in `.github/testacc-groups.json`, matrix `2612111544`
(`iis_binding` 2 cycles + `file` 2 cycles, PRs #476 and #477 merged),
campaign `2612112151` (`iis_binding` 10 aggressive cycles, F16+F17 fixed,
PR pending), replay `2612131324` (`iis_app_pool` lifecycle/idempotence/import,
6/6 pass, 0 findings), `ssh_server` cycles `2612181735`+`2612181945`
(2 clean cycles after fix loops, F05–F18 fixed live, 0 open), `capability`
cycles `2612182255` (3 cycles, F05/F06 fixed live, 0 open, branch
`feat/windows-capability-2612182145`).

## Scale

| Level | Meaning |
|---|---|
| **Mature** | Multi-cycle live campaign (or intensive multi-bug salvo): bugs reproduced minimally, fixed, **re-verified live**, regressions locked (`test/acc/<r>/` or unit tests). |
| **Partial** | At least 1 bug found and fixed via live Terraform CLI (LAB 201 → LAB 203), but no dedicated multi-cycle campaign. |
| **Standard CI** | `*_acc_test.go` tests + `testacc-windows.yml` lanes (blocking gate, `password`/`publickey` matrix) only, never exercised in a dedicated live campaign. |

`docs/` is generated (`make docs`, blocking drift gate): this matrix lives here, not in `docs/`.

## Overview (37 resources)

Mature: 35 · Partial: 1 · Standard CI: 1.

### Mature (35)

| Resource | Evidence | Details |
|---|---|---|
| `firewall_rule` | PR #436, 7+ cycles, 8 findings, 9 `regress-*` | F01–F04 (cycle 2), F08 (cycle 4), F10/F11 (cycle 6), F14/F15. Deepest campaign. 0 open. |
| `iis_app_pool` | PR #438 + cycles 2612130554 (5 cycles, STOP_WHEN_CLEAN=2: cycles 4–5, F10+F01/F02 fixed, `regress-F11`) + replay 2612131324 (lifecycle/idempotence/import, 6/6 pass, 0 findings, 0 residue) | F01/F02 validators (periodic 432000, schedule HH:MM:00), F05/F06/F07 `periodicRestart` read via `Get-WebConfiguration`, F08 concurrent-write retry. Campaign 2612130554: F10 stale `periodicRestart` read-back → server-side stabilization; F01 brace names plan-rejected (winclient+provider+schema, docs regen); F02 quoted delete verified. Replay 2612131324 closes the original cycle-1 `blocked` reserve (base lifecycle re-exercised cleanly). 0 open. |
| `iis_site` | PR #433 + salvos #423/#424, F01–F03, 3 `regress-*` | F01 ignored max `site_id` → NRE on destroy, F02 apostrophe breaking MWA XPath, F03 `site_id` conflict. |
| `file_acl` | PR #434, cycles 1–2, F01+F02, 2 `regress-*` | F01 non-empty import plan (SID identity + preserve + computed), F02 case-insensitive rights validator. |
| `directory` | PR #435, cycles 1–2, F01, 1 `regress-*` | F01 canonical `attributes` order + validators. |
| `scheduled_task` | PR #432 + salvo #425, F01, 1 `regress-*` | F01 `logon_type` import. Salvo #425: `StopExisting` plan-rejected (narrowed OneOf). |
| `legacy_package` | Salvos #426/#427/#428/#430, 6+ live bugs | Uppercase checksum, import defaults (`display_name_match`, `keep_log`), `valid_exit_codes` range, empty phantom hive (high), silent EXE residue (high), parallel-download collision, unquoted args (high). |
| `winget_package` | Salvos #423/#426–#429, 4+ live bugs | Silent upgrade no-op → `upgrade_not_converged` (fixed lying state), import trim, honest DS `not_found`, pin/upgrade/downgrade verified E2E. |
| `ntp` | 4 cycles (`STOP_WHEN_CLEAN=2`), F01, 1 `regress-*` | F01 (high): `0X1`-style flags accepted then invalid plan → strict `^0x[1-9a-f]$` validator (clean plan-time rejection), re-verified live. 0 open. |
| `timezone` | 4 cycles (`STOP_WHEN_CLEAN=2`), PR #444 merged, F01, 1 `regress-*` | F01 (high): `utc` vs live `UTC` casing → `inconsistent result after apply` (tainted) → plan-spelling preserving `modelFromTimezoneState` when `timezoneIDsEqual`, re-verified live. 0 open. |
| `service` | 5 cycles (`STOP_WHEN_CLEAN=2`, cycles 4–5), 7 findings (F06–F09, F11–F13), 8 `regress-*` | F06 (high) EC-14 outer quotes → plan-reject validator; F07/F08 (high) `if ($desc)` + `Optional+Computed`; F09 (medium) F04 fail-closed WO-safe; F11 (high) `": "` strip; F12 (high) whitespace validator; F13 (high) unknown-WO skip. Re-verified live. 0 open (F10 expected limitation/wontfix). |
| `power_plan` | 5 cycles (`STOP_WHEN_CLEAN=2`, cycles 4–5), F01–F03, 3 `regress-*` | F01 (high) missing DC baseline skipped → `Remove-ItemProperty` + `restore_warnings`; F02 (high) per-entry `PlanGUID` + per-plan replay; F03 (high) target snapshot via `ReadPlan`. Re-verified live. 0 open. |
| `dsc_resource` | 5 cycles (`STOP_WHEN_CLEAN=2`, cycles 4–5), F01–F03, 3 `regress-*` + datasource campaign 2612140944 (3 cycles, `STOP_WHEN_CLEAN=2`: cycles 2–3, F04, `regress-F04`) | F01 (high) stdin cp850 Unicode mojibake → pinned UTF-8 `[Console]::InputEncoding` + two-statement `StreamReader`; F02 (high) parallel `Invoke-DscResource` collision → per-host mutex + `engine_busy` retry (2s/5s/10s); F03 (high) external-drift `inconsistent result after apply` → `current_state_json` unknown-on-update. Datasource campaign 2612140944 (this PR): 26 scenarios (datasource/idempotence + inputs/negative + adversarial/drift), F04 (medium) gone module/resource swallowed to `(nil,nil)` losing the kind → typed propagation + resource `RemoveResource` mapping, datasource surfaces `Kind:`; `regress-F04`. Re-verified live. 0 open. |
| `registry_value` | 4 cycles (`STOP_WHEN_CLEAN=2`, cycles 3–4), F01–F03, 3 `regress-*` | F01 (high) lowercase hive → `Provider produced invalid plan` → case-sensitive uppercase-only validator; F02 (high) same latent pattern on `registry_key` (fixed together); F03 (high) expand `inconsistent result after apply` → raw `DoNotExpandEnvironmentNames` read-back on `Set`. Re-verified live. 0 open. |
| `local_group` | 4 cycles (`STOP_WHEN_CLEAN=2`, cycles 3–4), F01, 1 `regress-*` | F01 (high) clearing `description=""` on update rejected at binding while schema promises a valid clear → Go-side clear via ADSI when empty, `Set-LocalGroup` otherwise. Re-verified live. 0 open. |
| `local_user` | 4 cycles (`STOP_WHEN_CLEAN=2`, cycles 3–4), F01–F02, 2 `regress-*` | F01 (medium) `description` length counted Go bytes instead of characters → `UTF8LengthBetween(0,48)`; F02 (high) set-then-omitted `account_expires` (`never_expires=true`) → `ModifyPlan` reconciliation. Re-verified live. 0 open. |
| `firewall_profile` | 5 cycles (`STOP_WHEN_CLEAN=2`, cycles 4–5), F01–F02, 2 `regress-*` | F01 (high) alias duplicates differing only by case/spacing → `inconsistent result after apply` → state-only projection on canonical equivalence; F02 (medium) `log_file_name` with slashes accepted at plan then rejected on host → plan-time hardening. Re-verified live. 0 open. |
| `net_ip_address` | 4 cycles (`STOP_WHEN_CLEAN=2`, cycles 3–4), F01, 1 `regress-*` | F01 (high) non-canonical `ip_address` (`"  192.0.2.51  "`) accepted at plan then canonical state written → `inconsistent result after apply` → plan-time `canonical form` rejection. Re-verified live. TEST interface only, MGMT `risk: forbidden`. 0 open. |
| `dns_client` | 4 cycles (`STOP_WHEN_CLEAN=2`, cycles 3–4), F01–F02, 2 `regress-*` | F01 (high) mixed v4+v6 single-call write → NUL-padded `NameServer` REG_SZ, unparsable re-read → single-family write + NUL split/strip; F02 (high) plan modifier canonicalizing known config → `Provider produced invalid plan` → modifier removed + `canonical form` validator. Re-verified live. TEST interface only, MGMT `risk: forbidden`. 0 open. |
| `environment_variable` | 2 cycles (`STOP_WHEN_CLEAN=2`), 0 `provider_bug`, no commit | Full CRUD (REG_SZ/REG_EXPAND_SZ in-place, ForceNew name+scope, import + invalid IDs rejected), bounds/Unicode/hostile literals/expand transitions. 0 open. |
| `eventlog` | 4 cycles (`STOP_WHEN_CLEAN=2`, cycles 3–4), F01, 1 `regress-*` | F01 (high) 1 MiB floor accepted at plan but host rounds to 1052672 (+4 KiB) → asymmetric verify, normalized restore, state=plan + warnings, already-converged plan modifier. Re-verified live. Singleton (`restore_on_destroy`, baseline verified after each destroy). 0 open. |
| `local_group_member` | 4 cycles (`STOP_WHEN_CLEAN=2`, cycles 3–4), F01, 1 `regress-*` | F01 (high) well-formed but nonexistent SID accepted at create then ghost state at refresh (Windows clamps subauthorities) → Go-side syntax + `Translate([NTAccount])` existence probe (pre-Add EC-3 rejection) + hard error on nil post-Add `Get`. Re-verified live. 0 open. |
| `net_route` | 4 cycles (`STOP_WHEN_CLEAN=2`, cycles 3–4), F01–F02, 2 `regress-*` | F01 (high) padded `destination_prefix` accepted at plan then canonical state → `inconsistent result after apply` → plan-time `canonical form` rejection; F02 (medium) host-bits import silently normalized → `Invalid import ID` rejection naming the canonical form. Re-verified live. TEST interface only, MGMT `risk: forbidden`. 0 open. |
| `registry_key` | 4 cycles (`STOP_WHEN_CLEAN=2`, cycles 3–4), F01, 1 `regress-*` | F01 (medium) whitespace-only `path` accepted at plan then parasite at HKCU root on apply → plan-time `TrimSpace` rejection in `validateRegistryPathString` + unit cases. Re-verified live. 0 open. |
| `smb_share` | 8 cycles (`STOP_WHEN_CLEAN=2`, cycles 7–8), 9 findings (F01–F04, F09–F13), 9 `regress-*` | F01 `LengthAtMost(256)` bytes vs runes → `utf8.RuneCountInString`; F02 trailing-backslash normalization vs plan → preserve plan spelling in `applySmbShareInfo`; F03 `concurrent_user_limit=4294967295` host-clamped to 0 → plan-time max→0 normalization; F04 wrong `everyone→S-1-1-1` (true `S-1-1-0` proven live) + SID grant rejection → `Resolve-SmbShareDisplayName`; F09 partial failure without persisted state → `smbSharePartialState` follow-up Read (ADR-0012 tainted branch); F10 DS rejecting `C$` → `ValidateSmbShareReadName` (relaxed read); F11 BranchCache error misclassified → combined-fields guard; F12 `Revoke-SmbShareAccess` ignoring Deny → `Unblock` by observed level; F13 unmapped SID → honest `principal_not_found`. Re-verified live. 0 open. |
| `certificate` | 4 cycles (`STOP_WHEN_CLEAN=2`, cycles 3–4), F15/F22/F23, 9 `regress-*` | F15 (high) destroy after external key deletion → `Confirm-CertificateKeyAbsent`; F22 (high) trailing-space `store_name` → plan-time rejection; F23 (medium) LF store → `unicode.IsControl` plan-time rejection + winclient defense in depth. Re-verified live. 0 open. |
| `partition` | 8 cycles (`STOP_WHEN_CLEAN=2`, cycles 7–8), 11 findings, 11 `regress-*` | Space-probe, offset, orphan `assign_letter` rollback, `access_paths` unknown, letter+hidden flags ordering, NUL `drive_letter`, style mismatch, sub-MiB plan-time validator, hidden+letter `ConfigValidator`, removal no-op. Re-verified live, E: restored, 0 residue. Explicit authorization, secondary disk only. 0 open. |
| `feature` | 6 cycles total (`STOP_WHEN_CLEAN=2` each), 0 `provider_bug`, 0 `regress-*` | Lifecycle + inputs/negative on SNMP-Service/Internet-Print-Client/TFTP-Client/Telnet-Client. Host facts: clean SNMP install only with no pending reboot; SNMP uninstall always requires reboot (3010). 0 open. |
| `disk` | 2 cycles (`STOP_WHEN_CLEAN=2`), 0 `provider_bug`, 0 `regress-*` | Adoption-only on secondary 20 GB GPT disk (boot/system disk 0 never touched). 0 open. Explicit authorization. |
| `volume` | 5 cycles (`STOP_WHEN_CLEAN=2`, cycles 4–5), F01/F03, 2 `regress-*` | F01 (high) non-canonical `file_system` spelling stored verbatim → perpetual drift → spelling-preserving echo + canonical-vs-canonical comparator; F03 (high) external `file_system_label`/`allocation_unit_size` drift invisible to Read → echo-if-equal/surface-if-different. Re-verified live, E: restored, 0 residue. Secondary disk 1 only, explicit authorization. 0 open. |
| `hostname` | 3 cycles + 2 completion cycles (`STOP_WHEN_CLEAN=2`), PR #472 merged, F01–F03, 3 `regress-*` | F01 (high) plan casing → `hostnameNameValue` custom type (Equal + EqualFold) + `ModifyPlan` fold + `force`/live-pending guards; F02 (high) non-empty post-import plan → fixed via F01; F03 (medium) invalid PS 5.1 hashtable masking rename errors. Re-verified live, origin `WIN-G6T8CUJDV62` restored and verified, 0 residue. Explicit authorization. 0 open. |
| `file` | 11 cycles total, PR #453 merged (F03, commit `c6c59c9`) + PR #477 merged (matrix docs), 3 `regress-*` | #422 ghost DOS names (`NUL.txt`, `COM1`, trailing space) → `validateFinalPathSegment` plan guard, re-verified live on 7 novel spellings. F03 (high) `content_base64` adoption: non-empty plan + silently cleared `archive` bit → `UseStateForUnknown` on `attributes` + `fileUpdateIsNoop` + unknown-marking, re-verified live (bytes intact, `Archive` kept, mtime unbumped, empty re-plan). Regressions: `regress-F01` (hidden/readonly/archive transition with `-Force` controls), `regress-F02` (`content_wo`/encoding gates without secret leak), `regress-F03` (`content_base64` adoption without rewrite). Decisions 2026-12-11: F01 `Hidden not enforced` closed as `scenario_error`/`wontfix` and monitored (origin check without `-Force` is blind under PS 5.1, 4/4 clean replays, green rechecks); F02/F04/F05 confirmed `scenario_error`/`wontfix` (core echoes, authoring bugs). 0 residue. Promoted to Mature (matrix 2612111544). |
| `language_pack` | PR #513 (resource + twin datasource) + cycles 2612141352 (3 cycles resource-only, F01/F02/F05, 4 `regress-*`) + replay 2612151325 (2 cycles, `STOP_WHEN_CLEAN=2` cycles 1–2, 18 scenarios, 0 findings) | F01 (high) null-plan echo-back → plan-value preservation; F02 (high) 4-tilde FoD names → 3-tilde spelling; F05 (high) `Get-Culture` drift blindness → `LocaleName` registry read. All fixed + re-verified live (rechecks in replay cycles 1–2). Twin datasource (language + 11 live fields + `timeouts`; input mirrors dropped per review) proven live: resource↔data 11-field equality, `not_found` hard error, BCP-47 plan rejection, `timeouts = {}` attribute syntax. F03 wontfix (FoD install E_ACCESSDENIED on 203, raw-reproducible). 0 open, 0 residue, 203 never rebooted. |
| `ssh_server` | Cycles 2612181735 (cycle 2: regress-F02/F01 + lifecycle/idempotence/import/datasource/drift, 7/7 PASS after fix loops) + 2612181945 (cycle 3: inputs/negative/adversarial/drift + delete-twin, 11/11 PASS after fix loop; `STOP_WHEN_CLEAN=2` cycles 2–3), branch `feat/windows-ssh_server-2612151840`, F05–F08/F12/F14–F18 fixed, `regress-F01`/`F02`/`F16`/`F17`/`F18` | Singleton managing the lab's own SSH transport — connection-safe levers only (port 22/pubkey pinned, sshd never stopped, baseline verified after every scenario). F01/F06 (critical) `administrators_authorized_keys` lockouts → marker-gated strip + strict ACL/`/setowner` repair + real-CRLF joins (literal `\r\n` glue removed) + parenthesized marker emission; F07 detached sshd restart → CIM `Win32_Process.Create` spawn with PID/log-landed proof; F08 config ACL repair after `Move-Item` + trailing-blank trims; F12 `config_hash` plan-modifier removed; F16 empty-map `MapValEmpty` hint projection; F17 ASCII-only `authorized_keys` validation; F18 marker-line rejection + parser guard. Twin datasource (`windows_ssh_server.live`) proven in cycle 2 (hash/id/config equality + ds-only read). All fixes re-verified live. 0 open, 0 residue. |
| `capability` | Cycles 2612182255 (3 cycles: lifecycle/idempotence/import, inputs/negative, adversarial/drift; `STOP_WHEN_CLEAN=2` not met consecutively — cycle 2 reset by findings), branch `feat/windows-capability-2612182145`, F05/F06, 2 `regress-*` | Resource + twin datasource (same type name) delivered together. F05 (high) data source fabricated `id=<bogus>, installed=false` for catalog-absent names → hard `Data source not found`; F06 (medium) bogus-name apply misclassified `download_failed`/postcheck → typed `not_found`/`precheck` before Add. Both fixed + re-verified live (`regress-F05`/`regress-F06`). Proven live: installed no-op/idempotence, import + empty plan, in-place source updates, validators, injection inertness, catalog-absent errors, drift surfaces. Real Add/Remove lifecycle NOT live-proven on 203 (CBS `0x80070005` denies even raw elevated `Add-WindowsCapability`; documented env skip, cf. `language_pack` F03). 0 open, 0 residue. |

### Partial (1) — open findings, no fix

| Resource | Evidence |
|---|---|
| `iis_binding` | 6 aggressive cycles TS `2612121819` (F19 FIXED + `regress-F19`, F34 mitigated + `regress-F34`, PR pending, STOP_WHEN_CLEAN=2: cycles 5–6 clean) + 10 cycles TS `2612112151` (F16/F17 FIXED, 2 `regress-*`, PR #481 merged) + prior 10 cycles 22 findings/12 `regress-*`, replays, F24, matrix 2612111544 | F19 (medium) fixed: `protocol`/`certificate_store_name` OneOf strict vs case-insensitive Canonicalize → case-insensitive validators + plan-spelling preservation (`StateToModel`, `InPlaceChanged` canonical) + unit test, verified live (HTTP→http, double empty plan, `regress-F19`); F34 (medium) mitigated: 5-parallel burst starves on global IIS write lock (3/5 timeouts under defaults) → actionable lock-wait diagnostic (`-parallelism=1`, `timeouts = { }`), message captured 3× live, 0 corruption, `regress-F34`. OPEN with no fix: F14 timeouts (transient SSH stalls + 1 apply hang >600 s, retries green, no repro), F15 read-retry (refresh→re-import→destroy green but dedicated destroy-refresh coverage still thin), F18 session-leak (repeated apply/plan cycles, 0 orphans observed, no close hook). Stays Partial (F14/F15/F18 open). |

### Standard CI (1) — acc tests + lanes, no live campaign

| Resource | Note |
|---|---|
| `domain_membership` | Skeletons removed (#276), reboot caveat (#415), import added (#374). Write forbidden without explicit authorization (`risk: forbidden`). |

Collection data sources (`os_info`, `installed_software`, `local_users`, `local_groups`,
`network_adapters`, `domain_membership` DS): Standard CI only.

## Priority gaps

1. `iis_binding`: the only non-mature resource — F16/F17/F19 fixed, F34 mitigated (campaign 2612121819); remaining path: F14 (dedicated hang repro with TTFB/heartbeat still needed), F15 (dedicated destroy-after-external-delete refresh coverage), F18 (session close via future TPF hook).
2. `domain_membership`: `risk: forbidden` — documented scenarios never executed, explicit authorization required. Stays Standard CI otherwise.

## How to promote a resource to Mature

```
/terraform/acc-resource RESOURCE=windows_<name>
```

then cycles (`CYCLES=10`, `STOP_WHEN_CLEAN=2`) until 2 consecutive cycles with no
new `provider_bug`, with `test/acc/<r>/regress-Fxx/` committed per finding.
