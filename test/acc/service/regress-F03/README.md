# regress-F03 — tout `Update` d'un service sans description échoue

## Contexte

F03 (run 2612012236, scénario `07-inputs-account-deps-transitions` step 2,
commit `3040dc8`) : créer un service **sans jamais** définir `description`,
puis appliquer un changement qui ne touche pas à la description
(`service_account` LocalSystem → `NT AUTHORITY\NetworkService` +
`dependencies = ["LanmanServer"]`) faisait échouer `apply` (exit 1) avec :

> `Update windows_service failed ... Cannot validate argument on parameter`
> `'Description'. The argument is null or empty.`

Le step 3 (`dependencies = []`) échouait de même. `destroy` passait
(exit 0, 203 propre).

Cause (même racine que F02) : voir regress-F02 — `Update`
(`internal/winclient/service.go:515`, `if ($desc -ne $null)`) envoie
`Set-Service -Description ''` dès que le plan ne contient pas de description
(provider : `resource_windows_service.go:540`, `ValueString()` → `""` pour
null ; `psquote.go:45`, `psQuote("")` → `''`), et Windows refuse la chaîne
vide. Tout `Update` d'un service sans description est donc impossible,
quelle que soit la nature du changement demandé.

Repro minimale : `work/acc/service/2612012236/repro/F03/` (`step1.tf` sans
description → `APPLY1_EXIT=0`, `step2.tf` account+deps → `APPLY2_EXIT=1` +
extrait `Cannot validate argument`, `DESTROY_EXIT=0`, 1060 sur 203).

## Fix recommandé

Identique à F02 (racine commune) : `if ($desc)` dans le script Update
(`service.go:515`). Les deux régressions F02/F03 sont vertes avec le même
changement d'une ligne ; les garder comme deux scénarios car elles couvrent
deux transitions opérateur distinctes (retrait vs absence initiale).

## Étapes (post-fix)

1. `terraform init`
2. Lignes `service_account`/`dependencies` commentées, `apply` → exit 0.
3. Décommenter les deux lignes, `apply` → attendu exit 0 (avant fix :
   exit 1 `Cannot validate argument on parameter 'Description'`).
4. `terraform plan -detailed-exitcode` → attendu exit 0.
5. Re-commenter `dependencies` en `dependencies = []`, `apply` → exit 0
   (clear explicite via `sc.exe depend= /`), puis `destroy` → exit 0,
   203 propre (`sc.exe query '<prefix>-acct'` → 1060).

## Bilan run 2612030432 attempt 2 — FIXED (confirmé)

Binaire avec garde `if ($desc)` (même fix partagé F02/F03) : step2
(account+deps) et step3 (deps `[]` via `sc.exe depend= /`) `apply` exit 0
sur service sans description, plans de suivi exit 0 (`No changes`),
`destroy` exit 0, 203 propre (1060). Aucune action restante.

## Notes

- Service jetable, jamais démarré ; compte built-in `NetworkService`
  (passwordless via `sc.exe obj=`, EC-4/EC-11 non concernés) ; aucun secret,
  aucun state versionné. Préfixe paramétrable via `var.name_prefix`
  (défaut `tfacc-f03`).

## Bilan attempt 2 (run 2612012236) — FIXED

Le garde `if ($desc)` (`winclient/service.go:524`) corrige la cause racine :
scénario 07 vert de bout en bout (account change + deps set + deps cleared,
plans post-apply vides) et regress-F03 vert avec transitions réelles
prouvées par les logs. Aucune action restante ; garder ce scénario comme
garde non-régression des `Update` sans description.
