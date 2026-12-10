# regress-F03: rename failures must surface the real error (no `try` masking)

## Contexte

F03 (run 2612100741, attempt 2, scenarios 03/regress) : le bloc catch du
script de rename (`internal/winclient/hostname.go:249`) construit le
contexte `Emit-Err` avec `(try { ... } catch { '' })` en **valeur de
hashtable**. `try`/`catch` est une instruction PowerShell, pas une
expression : sur PS 5.1 (203), des qu'un rename echoue reellement, le bloc
catch leve lui-meme `The term 'try' is not recognized...`, le vrai message
de `Rename-Computer` (`$msg`) est perdu, et le provider remonte
`Kind: unreachable` (erreur transport) au lieu du vrai Kind.

Preuve : `work/acc/hostname/2612100741/logs/03-r2-1-apply.log` (+ retry
identique) — le stderr contient le texte `try ... not recognized` pointe
sur le fragment `(try { (Get-Item...`, et le diagnostic affiche
`Kind: unreachable` + `Cause: winclient: powershell script raised an
uncaught error` au lieu du refus reel de `Rename-Computer`.

## Pourquoi pas de scenario lab destructif

Le chemin defectueux n'est atteignable que via un **echec reel** de
`Rename-Computer` sur 203 (refus same-as-current, acces refuse, etc.).
Provoquer volontairement un tel echec sur le lab ajoute du churn/risque
sans signal supplementaire : la preuve lab existe deja (logs ci-dessus,
echec deterministe x2). La regression automatisee est donc un **test
unitaire** winclient (faux transport), pas une mutation lab.

## Regression automatisee (ajoutee attempt 3, a valider par quality-gate)

- Test `TestHostnameRenameScript_NoTryExpression_F03` (ajoute) :
  le script de rename ne doit contenir aucun `(try` en position
  d'expression ; le correctif calcule `observed_pending` en
  instructions avant `Emit-Err`, par ex. :
  ```powershell
  } catch {
    $msg = $_.Exception.Message
    $obs = ''
    try { $obs = (Get-ItemProperty -Path 'HKLM:\...' -Name ComputerName -ErrorAction Stop).ComputerName } catch { $obs = '' }
    Emit-Err (Classify-Hostname $msg) $msg @{ desired = '...'; observed_pending = $obs }
  }
  ```
- Test faux-transport `TestHostnameCreate_RenameFailureSurfacesRealError_F03`
  (ajoute) : simuler un echec `Rename-Computer` et verifier que
  le `HostnameError` remonte le message reel (pas de `try ... not
  recognized`, Kind != `unreachable`).
- Les deux tests vivent dans
  `internal/winclient/hostname_client_impl_test.go` (non commite au moment
  du run) ; le fix est dans `internal/winclient/hostname.go:249`.
  Validation `make test` / `go vet` a confirmer par provider-coder /
  quality-gate avant merge.

## Lab attempt 3 (run 2612100741, CLOS wiring)

- `terraform apply` (rename valide `tfacc-f03a`) → exit 0
  (`work/acc/hostname/2612100741/logs/F03-r3-1-apply.log`,
  `VERIFY_OK_F03 pending=TFACC-F03A`), destroy exit 0, full 4-key reset
  verifie. Aucun echec provoque sur le lab (le path d'erreur est couvert
  par les tests unitaires ci-dessus).

## Etapes lab (verification manuelle, optionnelle)

1. `terraform init -input=false`
2. `terraform apply -auto-approve -input=false -no-color` (config ci-dessous)
   → **attendu : exit 0** (`Creation complete`, warning `Reboot pending`).
3. `terraform destroy -auto-approve -input=false -no-color` → exit 0.
4. Restaurer le pending d'origine sur 203 (reset registre 4 cles verifie
   en campagne) puis verifier `pending == active == WIN-G6T8CUJDV62`.

## Attendu

- Aucun echec provoque ; aucun secret ; aucun state versionne ici.
- `var.name_prefix` (defaut `tfacc-f03`) parametre le prefixe (`tfacc-` requis).
