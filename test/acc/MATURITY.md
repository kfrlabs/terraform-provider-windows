# Matrice de maturité acceptance — ressources `windows_*`

Date : 2026-12-06. Source : PR mergées (campagnes `/terraform/acc-cycles`,
salvos CLI agressifs LAB 201 → LAB 203, fixes unitaires), scénarios `test/acc/`,
lanes `.github/testacc-groups.json`, campagne `test/acc-cycles-iis_binding-2611281403` (10 cycles, PR à venir),
rejou `test/acc-cycles-iis_binding-2612052105` (2 cycles, `STOP_WHEN_CLEAN=2`, sans commit),
campagne `test/acc-cycles-service-2612012136` (4 cycles, PR #442 mergée),
campagne `test/acc-cycles-service-2612030431` (5 cycles, `STOP_WHEN_CLEAN=2` atteint cycles 4–5, PR à venir),
campagne `test/acc-cycles-ntp-2612021418` (4 cycles, PR à venir),
campagne `test/acc-cycles-timezone-2612021827` (4 cycles, PR #444 mergée),
campagne `test/acc-cycles-power_plan-2612030724` (5 cycles, `STOP_WHEN_CLEAN=2` atteint cycles 4–5, PR à venir),
campagne `test/acc-cycles-certificate-2612052105` (10 cycles, PR à venir),
campagne `test/acc-cycles-file-2612052105` (2 cycles, `STOP_WHEN_CLEAN=2` atteint, PR à venir),
campagne `test/acc-cycles-dsc_resource-2612052105` (5 cycles, `STOP_WHEN_CLEAN=2` atteint cycles 4–5, PR à venir),
campagne `test/acc-cycles-registry_value-2612052105` (4 cycles, `STOP_WHEN_CLEAN=2` atteint cycles 3–4, PR à venir),
campagne `test/acc-cycles-local_group-2612052105` (4 cycles, `STOP_WHEN_CLEAN=2` atteint cycles 3–4, PR à venir),
campagne `test/acc-cycles-firewall_profile-2612052105` (5 cycles, `STOP_WHEN_CLEAN=2` atteint cycles 4–5, PR à venir),
campagne `test/acc-cycles-net_ip_address-2612052105` (4 cycles, `STOP_WHEN_CLEAN=2` atteint cycles 3–4, PR à venir),
campagne `test/acc-cycles-feature-2612052105` (2 cycles, `STOP_WHEN_CLEAN=2` atteint cycles 1–2, 0 bug, sans commit),
campagne `test/acc-cycles-dns_client-2612052105` (4 cycles, `STOP_WHEN_CLEAN=2` atteint cycles 3–4, PR à venir),
campagne `test/acc-cycles-environment_variable-2612052105` (2 cycles, `STOP_WHEN_CLEAN=2` atteint cycles 1–2, 0 bug, sans commit).

## Échelle

| Niveau | Signification |
|---|---|
| **Mûre** | Campagne live multi-cycles (ou salvo intensif multi-bugs) : bugs reproduits au minimal, corrigés, **re-vérifiés live**, régressions verrouillées (`test/acc/<r>/` ou tests unitaires). |
| **Partielle** | Au moins 1 bug trouvé et corrigé en live Terraform CLI (LAB 201 → LAB 203), mais pas de campagne multi-cycles dédiée. |
| **Standard CI** | Tests `*_acc_test.go` + lanes `testacc-windows.yml` (gate blocking, matrice `password`/`publickey`), jamais exercée en campagne live dédiée. |

`docs/` est généré (`make docs`, drift gate blocking) : cette matrice vit ici, pas dans `docs/`.

## Vue d'ensemble (34 ressources)

Mûres : 20 · Partielles : 5 · Standard CI : 9.

### Mûres (20)

| Ressource | Preuve | Détails |
|---|---|---|
| `firewall_rule` | PR #436, 7+ cycles, 8 findings, 9 `regress-*` | F01–F04 (cycle 2), F08 (cycle 4), F10/F11 (cycle 6), F14/F15 ; régressions F01,F02,F03,F04,F08,F10,F11,F14,F15. Campagne la plus poussée. |
| `iis_app_pool` | PR #438, cycles 3–5, 7 findings, 4 `regress-*` | F01/F02 validateurs (periodic 432000, schedule HH:MM:00), F05/F06/F07 lecture `periodicRestart` via `Get-WebConfiguration`, F08 retry écriture concurrente. Réserve : cycle 1 `blocked` (lab-runner sans capacité d'exécution), base lifecycle non rejouée. |
| `iis_site` | PR #433 + salvos #423/#424, F01–F03, 3 `regress-*` | F01 `site_id` max ignoré → NRE destroy, F02 apostrophe casse XPath MWA, F03 conflit `site_id`. Cycle 1 : 8/8 pass. |
| `file_acl` | PR #434, cycles 1–2, F01+F02, 2 `regress-*` | F01 plan import non vide (identité SID + preserve + computed), F02 validateur droits insensible à la casse. Cycle 1 : 7/7 après 3 tentatives. |
| `directory` | PR #435, cycles 1–2, F01, 1 `regress-*` | F01 ordre canonique `attributes` + validateurs. Cycle 1 : 7/7 sans bug (clean-streak 1/2). |
| `scheduled_task` | PR #432 + salvo #425, F01, 1 `regress-*` | F01 import `logon_type` ; cycle 1 : 5/5, cycle 2 : 15/15. Salvo #425 : `StopExisting` rejeté au plan (OneOf réduit). |
| `legacy_package` | Salvos #426/#427/#428/#430, 6+ bugs live | Checksum uppercase, import defaults (`display_name_match`, `keep_log`), range `valid_exit_codes`, phantom hive vide (high), résidu EXE silencieux (high), collision downloads parallèles, args non quotés (high). |
| `winget_package` | Salvos #423/#426–#429, 4+ bugs live | Upgrade silencieux no-op → `upgrade_not_converged` (state mensonger soigné), import trim, DS `not_found` honnête, pin/upgrade/downgrade vérifiés E2E. |
| `ntp` | Campagne `test/acc-cycles-ntp-2612021418` cycles 1–4 (`STOP_WHEN_CLEAN=2` atteint, PR à venir), 1 finding (F01), 1 `regress-*` | F01 (high) flags `0X1` acceptés puis invalid-plan → validateur strict `^0x[1-9a-f]$` (refus plan-time propre), re-vérifié live (regress-F01 + rechecks cycles 3–4, 0 crash). Cycle 1 : 4/4, cycle 2 : 9/10, cycle 3 : 8/8, cycle 4 : 6/6. 02/03 cycle 4 = scenario_error outputs-staleness documentés (pas provider). |
| `timezone` | Campagne `test/acc-cycles-timezone-2612021827` cycles 1–4 (`STOP_WHEN_CLEAN=2` atteint, PR #444 mergée), 1 finding (F01), 1 `regress-*` | F01 (high) casse `utc` vs live `UTC` → `inconsistent result after apply` (tainted) → `modelFromTimezoneState` préserve l'orthographe planifiée si `timezoneIDsEqual`, re-vérifié live (regress-F01 + rechecks cycles 3–4, plans vides). Cycle 1 : 4/4, cycle 2 : 7/9 initial puis 4/4 rerun, cycle 3 : 8/8, cycle 4 : 5/5. 0 ouvert. |
| `service` | Campagne `test/acc-cycles-service-2612030431` cycles 1–5 (`STOP_WHEN_CLEAN=2` atteint cycles 4–5, PR à venir), 7 findings (F06–F09,F11–F13), 8 `regress-*` | F06 (high) EC-14 outer-quotes → validateur plan-reject ; F07/F08 (high) `if ($desc)` + `Optional+Computed` ; F09 (medium) F04 fail-closed WO-safe ; F11 (high) `": "` strip ; F12 (high) whitespace validator ; F13 (high) unknown-WO skip. Re-vérifiés live (reruns verts + rechecks cycles 4–5). Cycle 1 : 6/10 puis 9/11, cycle 2 : 8/9 puis 4/4, cycle 3 : 4/6 puis 4/4, cycle 4 : 4/4 + 2 scenario_error, cycle 5 : 6/6. 0 ouvert (F10 expected_limitation/wontfix, F14/F15 scenario_error). |
| `power_plan` | Campagne `test/acc-cycles-power_plan-2612030724` cycles 1–5 (`STOP_WHEN_CLEAN=2` atteint cycles 4–5, PR à venir), 3 findings (F01–F03), 3 `regress-*` | F01 (high) baseline DC absente skippée → `Remove-ItemProperty` + `restore_warnings` ; F02 (high) `PlanGUID` par entrée + replay per-plan ; F03 (high) snapshot cible via `ReadPlan`. Re-vérifiés live (reruns verts + rechecks cycles 4–5). Cycle 1 : 4/4, cycle 2 : 9/11 puis 4/4, cycle 3 : 4/9 puis 7/7, cycle 4 : 6/6, cycle 5 : 2/5 (F06 limitation ACL/wontfix, F07/F08 scenario_error). 0 bug provider ouvert. |
| `dsc_resource` | Campagne `test/acc-cycles-dsc_resource-2612052105` cycles 1–5 (`STOP_WHEN_CLEAN=2` atteint cycles 4–5, PR à venir), 3 findings (F01–F03), 3 `regress-*` | F01 (high) mojibake Unicode stdin cp850 → pin `[Console]::InputEncoding` UTF-8 sans BOM + two-statement `StreamReader` ; F02 (high) collision `Invoke-DscResource` en parallèle → mutex per-host + retry `engine_busy` (2s/5s/10s) ; F03 (high) `inconsistent result after apply` sur drift externe → `current_state_json` unknown-on-update. Re-vérifiés live (reruns verts + rechecks cycles 4–5 : Unicode strict `-ceq`, N=4 parallèle, drift + plans vides). Cycle 1 : 6/6, cycle 2 : 22/23 puis 24/24, cycle 3 : 7 pass + 6/6 rerun, cycle 4 : 12/15 (F04 limitation moteur/wontfix, F05/F06 scenario_error), cycle 5 : 5/11 joués (6 scenario_error harness). 0 bug provider ouvert. Contexte antérieur : #425 (exemple `Target` invalide + doc hôte moteur DSC), #391 findings. |
| `registry_value` | Campagne `test/acc-cycles-registry_value-2612052105` cycles 1–4 (`STOP_WHEN_CLEAN=2` atteint cycles 3–4, PR à venir), 3 findings (F01–F03), 3 `regress-*` | F01 (high) hive minuscule → `Provider produced invalid plan` (plan modifier sur attribut Required-only) → validateur case-sensitive uppercase-only + diagnostic explicite ; F02 (high) même motif latent sur `registry_key` (fixé ensemble, régression relocalisée `test/acc/registry_value/regress-F02`) ; F03 (high) `inconsistent result after apply` expand → `Set` read-back raw `DoNotExpandEnvironmentNames`. Re-vérifiés live (reruns verts + rechecks cycles 3–4 : bad-hive plan-reject, injection round-trip, drift converge, DS cohérente, imports + plans vides). Cycle 1 : 6/7 puis 7/7, cycle 2 : 10/11 puis 11/12 (F04 limitation/wontfix — diff plan post-expand documentée), cycle 3 : 9/9, cycle 4 : 10/10. 0 bug provider ouvert. Contexte antérieur : #422 + #392 (`REG_SZ` vide), secrets via stdin JSON (#408). |
| `local_group` | Campagne `test/acc-cycles-local_group-2612052105` cycles 1–4 (`STOP_WHEN_CLEAN=2` atteint cycles 3–4, PR à venir), 1 finding (F01), 1 `regress-*` | F01 (high) clearing `description=""` à l'update rejeté au binding (`Set-LocalGroup -Description ''` → `ParameterArgumentValidationErrorEmptyStringNotAllowed`, kind `invalid_parameter`) alors que le schéma promet `""` valide qui efface (asymétrie : `New-LocalGroup -Description ''` au create passe) → branche Go-side : clear via ADSI (`WinNT://./<nom>,group` + `SetInfo()`) quand vide, `Set-LocalGroup` sinon. Re-vérifié live (rerun vert 5/5 + rechecks cycles 3–4 : rename+clear combiné, reflet DS, plans vides). Cycle 1 : 7/7, cycle 2 : 6/9 puis 5/5 rerun (F02/F03 scenario_error — sonde 64 chars > cap 48, HCL invalide), cycle 3 : 9/9, cycle 4 : 7/7. 0 bug provider ouvert. Contexte antérieur : #422 (cap description 48 + `invalid_parameter`). |
| `local_user` | Campagne `test/acc-cycles-local_user-2612052105` cycles 1–4 (`STOP_WHEN_CLEAN=2` atteint cycles 3–4, PR à venir), 2 findings (F01–F02), 2 `regress-*` | F01 (medium) `description` `LengthBetween(0,48)` comptait des octets Go → rejet plan d'une description 39 runes / 49 octets UTF-8 → `UTF8LengthBetween(0,48)` (limite Windows en caractères, ADR-LU-9/EC-8) ; F02 (high) transition `account_expires` renseignée → omise (`never_expires=true`) : plan conservait la date via `UseStateForUnknown` alors que l'apply effaçait l'expiry → `inconsistent result after apply` → réconciliation `ModifyPlan` (plan nullé quand config omet `expires` et `never_expires` effectif vrai). Re-vérifiés live (rerun vert 4/4 + rechecks cycles 3–4 : injection 42r/51o littérale, expiry-unset, reflet DS jumelle/collection, plans vides). Cycle 1 : 4/4, cycle 2 : 4/8 puis 4/4 rerun (F03/F04 scenario_error — regex scénario, EC-13 apply-time par design), cycle 3 : 7/7, cycle 4 : 8/8. 0 bug provider ouvert. Contexte antérieur : #422 (`invalid_parameter`) + fixture acc (#65). |
| `firewall_profile` | Campagne `test/acc-cycles-firewall_profile-2612052105` cycles 1–5 (`STOP_WHEN_CLEAN=2` atteint cycles 4–5, PR à venir), 2 findings (F01–F02), 2 `regress-*` | F01 (high) doublons d'aliases ne différant que par casse/espaces → `inconsistent result after apply` (plan non normalisé vs envoi dédupliqué) → projection state-only (état == déclaré si équivalence canonique `Upper(TrimSpace)`, plan == config toujours ; 2 tentatives plan-side `ModifyPlan`/planmodifier rejetées par Terraform core, stashées) ; F02 (medium) `log_file_name` avec slashes (`C:/`, `%systemroot%/`) accepté au plan puis refus host (`The parameter is incorrect`) → durcissement validateur (rejet plan-time). Re-vérifiés live (reruns verts + rechecks cycles 4–5 : DS jumelle, lifecycle, inputs, drift, imports + plans vides). Cycle 1 : 7/7, cycle 2 : 9/10 puis 2/4 + 2/4 (F01), cycle 3 : 6/8 puis 4/4 (F02 fixée), cycle 4 : 8/8, cycle 5 : 8/10 puis 4/4 (F01 fixée). 0 ouvert (07 scenario_error destroy-config-invalide). Contexte antérieur : #384 (create config partielle) + #385 (GpoBoolean quotés). |
| `net_ip_address` | Campagne `test/acc-cycles-net_ip_address-2612052105` cycles 1–4 (`STOP_WHEN_CLEAN=2` atteint cycles 3–4, PR à venir), 1 finding (F01), 1 `regress-*` | F01 (high) `ip_address` non canonique (`"  192.0.2.51  "`) acceptée au plan (validateur `TrimSpace`) puis état canonique écrit → `inconsistent result after apply` → durcissement validateur (rejet plan-time `canonical form` nommant la forme attendue, sans planmodifier invalide sur core v1.16.5). Re-vérifié live (rerun vert 6/6 + rechecks cycles 3–4 : Create/Update/Import paddés rejetés, import tolérant, DS cohérente, plans vides). Cycle 1 : 6/6 (recheck #423 `-SkipAsSource` OK), cycle 2 : 10/11 puis 6/6 rerun, cycle 3 : 8/9 (43 scenario_error regex import hostile), cycle 4 : 7/7 (72 scenario_error `depends_on` designer). 0 bug provider ouvert. Contexte antérieur : #423 (`-SkipAsSource $true` obligatoire au create). Interface TEST uniquement, MGMT `risk: forbidden` (scénarios documentés jamais exécutés). |
| `dns_client` | Campagne `test/acc-cycles-dns_client-2612052105` cycles 1–4 (`STOP_WHEN_CLEAN=2` atteint cycles 3–4, PR à venir), 2 findings (F01–F02), 2 `regress-*` | F01 (high) écriture mixte v4+v6 (`Set-DnsClientServerAddress -ServerAddresses` unique) → `NameServer` REG_SZ bourrées de NULs, relecture `unparsable` → state jamais sauvé + destroy bloqué → écriture mono-famille + split NUL PS et strip NUL Go (sans drop silencieux) ; F02 (high) plan modifier canonicalisant une config connue → `Provider produced invalid plan` (core v1.16.5) → suppression du modifier + validateur `canonical form` `got/want` (style `net_ip_address` F01). Re-vérifiés live (reruns verts + rechecks cycles 3–4 : adversarial/drift 9/9, DS/idempotence/import 5/5). Cycle 1 : 5/9 puis 4/4, cycle 2 : 12/14 puis 2/2 (+16 reclassifié nouveau-contrat), cycle 3 : 9/9, cycle 4 : 5/5 + 3 scenario_error (outputs-staleness harness, pas provider). 0 bug provider ouvert. Contexte antérieur : tests scindés (#265), jamais de salvo. Interface TEST uniquement, MGMT `risk: forbidden` (scénarios documentés jamais exécutés). |
| `environment_variable` | Campagne `test/acc-cycles-environment_variable-2612052105` cycles 1–2 (`STOP_WHEN_CLEAN=2` atteint cycles 1–2, 0 `provider_bug`, 0 `regress-*`, sans commit) | Cycle 1 `lifecycle,idempotence,import` 5/5 (CRUD REG_SZ/REG_EXPAND_SZ in-place, ForceNew name+scope, import OK + 4 IDs invalides rejetés) ; cycle 2 `inputs,negative` 8/8 (valeur vide, littéraux hostiles PS, Unicode, bornes 255/1024/4096, transitions expand, espaces verbatim, 10 combos invalides rejetés au plan). 0 finding ouvert. |

### Partielles (5) — 1+ bug live corrigé, pas de campagne dédiée

| Ressource | Preuve |
|---|---|
| `iis_binding` | Campagne `test/acc-cycles-iis_binding-2611281403`, 10 cycles, 22 findings, 14 `regress-*` (PR à venir) : F01–F04 race/IPv6/store/wording, F06 backtick, F08 verrou XML, F09 detach, F10 orphelin, F11 `$(`/`${}`, F12/F20 hostile-SNI (plan-reject + ForceNew), F13 scan, F19 SNI-sans-host fixés ; ouverts : F14/F15 timeouts, F16 race sites, F17 hang detach, F18 session-leak (sans fix) ; F07 flaky, F05/F21/F22 wontfix. Rejou `test/acc-cycles-iis_binding-2612052105` (cycles 1–2, `STOP_WHEN_CLEAN=2` atteint, 19/22 pass, 0 nouveau bug, ex-F02/F06/F11/F12/F19/F20 re-vérifiés) — sans commit (aucun fix). Reste « Partielle » (findings ouverts). |
| `certificate` | #422 (import rewrap DER-identique forçait un replace, modifier `certificatePEMRequiresReplace`) + campagne `test/acc-cycles-certificate-2612052105`, 10 cycles, 7 findings, 7 `regress-*` (PR à venir) : F08 (create/import PEM re-wrappé → `inconsistent result`, orthographe planifiée préservée), F12 (exportable+PEM non rejeté au plan stores omis, defaults substitués), F13 (DER tronqué classé `store_not_found`, InnerException 0x80092009 → `corrupt_certificate`), F14 (destroy CurrentUser+PFX orphelin silencieux → kind `key_delete_failed` fail-closed), F16 (BOM UTF-8 rejeté, strip dans `ParseCertificatePEM`), F18 (import `store_name` non canonisé → `CanonicalCertificateStoreName`) fixés re-vérifiés live ; ouvert : F15 (destroy après suppression externe de clé, tentatives épuisées, fix dans le stash `acc-certificate-cycle7-unvalidated`) ; F17/F19/F20 scenario_error/wontfix. Reste « Partielle » (F15 ouvert). |
| `file` | #422 : fichiers fantômes via noms DOS réservés (`NUL.txt`, `COM1`, espace final) → `validateFinalPathSegment` au plan ; campagnes `test/acc-cycles-file-2611190546` (2 cycles, `STOP_WHEN_CLEAN=2`, 0 bug) + `test/acc-cycles-file-2612052105` (2 cycles, `STOP_WHEN_CLEAN=2`, 0 `provider_bug`, 2 `regress-*`, PR à venir) : cycle 1 `lifecycle,idempotence,import` 7/7, cycle 2 `inputs,negative` 12/14 (F01 scenario_error open `reproduced: false` — check `-Force` manquant + miss transitoire Hidden, 4/4 replays verts ; F02 scenario_error wontfix — écho terraform-core). |
| `partition` | #387 (alias type, disque secondaire lab) + #423/#424 (contrat import `use_maximum_size`). |
| `feature` | #423/#424/#425 (retouches) + lanes dédiées `feature-basic`/`feature-import` (DISM) + campagne `test/acc-cycles-feature-2612052105` (2 cycles, `STOP_WHEN_CLEAN=2` atteint cycles 1–2, 0 `provider_bug`, 0 `regress-*`, sans commit : cycle 1 `lifecycle,idempotence,import` 7/7, cycle 2 `inputs,negative` 10/11, 2 `scenario_error` authoring). |

### Standard CI (9) — acc tests + lanes, aucune campagne live

| Ressource | Note |
|---|---|
| `disk` | Évoqué en #423 (missing coverage) sans fix dédié ; lab disque secondaire (#387) côté partition. |
| `domain_membership` | Squelettes retirés (#276), caveat reboot (#415), import ajouté (#374). Écriture interdite sans autorisation (`risk: forbidden`). |
| `eventlog` | Singleton (`restore_on_destroy`), rien en live. |
| `hostname` | Import ajouté (#374) ; écriture interdite sans autorisation. |
| `local_group_member` | Lane `identity-net`, rien en live. |
| `net_route` | Fixtures réparées (#275) ; interface TEST uniquement en live. |
| `registry_key` | Rien en live (cf. `registry_value` partielle). |
| `smb_share` | Fix 32-bit (#252), rien en live. |
| `volume` | Canonicalisation `partition_id` (#389), pas de live dédié. |

Data sources de collection (`os_info`, `installed_software`, `local_users`, `local_groups`,
`network_adapters`, `domain_membership` DS) : Standard CI uniquement.

## Lacunes à combler en priorité

1. `service` : campagne `test/acc-cycles-service-2612030431` terminée (cycles 1–5, `STOP_WHEN_CLEAN=2` atteint cycles 4–5, PR à venir) — promue « Mûre » (F06–F09,F11–F13 fixés re-vérifiés live, 0 ouvert ; F10 wontfix, F14/F15 scenario_error). Ancienne campagne `2612012136` (PR #442) : stashes `acc-service-cycle2-unvalidated` désormais mergés via F06–F09. (`iis_binding` : campagne 10 cycles terminée 2026-11-30 + rejou 2 cycles 2026-12-05 (`STOP_WHEN_CLEAN=2`, 0 nouveau bug), reste « Partielle » — F14/F15/F16/F17/F18 ouverts).
2. Singleton `eventlog` : aucun live ; campagne à faible risque (`restore_on_destroy`, vérification état d'origine). (`firewall_profile` : campagne 5 cycles terminée 2026-12-07, promue « Mûre » — 0 bug provider ouvert ; `net_ip_address` : campagne 4 cycles terminée 2026-12-07, promue « Mûre » — 0 bug provider ouvert ; `power_plan` : campagne 5 cycles terminée 2026-12-05, promue « Mûre » — 0 bug provider ouvert ; `ntp` : campagne 4 cycles terminée 2026-12-02, promue « Mûre » — 0 finding ouvert ; `timezone` : campagne 4 cycles terminée 2026-12-02, promue « Mûre » — 0 finding ouvert).
3. `domain_membership`, `hostname`, `disk`, `partition`, `volume` : `risk: forbidden` — scénarios documentés non exécutés, autorisation explicite requise.
4. `iis_app_pool` : rejouer un cycle `lifecycle,idempotence,import` (le cycle 1 d'origine était `blocked`).

## Comment faire passer une ressource à « mûre »

```
/terraform/acc-resource RESOURCE=windows_<nom>
```
puis cycles (`CYCLES=10`, `STOP_WHEN_CLEAN=2`) jusqu'à 2 cycles consécutifs sans
nouveau `provider_bug`, avec `test/acc/<r>/regress-Fxx/` commis par finding.
