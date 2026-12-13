# regress-F11 — brace / single-quote pool names (findings F01, F02)

Source: `work/acc/iis_app_pool/2612130612` scenario `08-adv-injection-names`.

## Steps
1. Copy this directory to `LAB_DIR\regress-F11\` on LAB 201 (controller),
   with the built provider in `bin\` and `terraform.rc` dev-overrides.
2. `terraform init`, `terraform validate` (expect exit 0).
3. `terraform apply -auto-approve -input=false`:
   - EXPECTED AFTER FIX: the quote pool is created literally; a brace
     name (`{b}`) is rejected at plan time with "must not contain any of
     / \ [ ] : ; , ? * \" < > | { }" (try `terraform plan` with a brace
     name added to confirm the diagnostic).
   - BUG (before fix): `already_exists` on the `{b}` pool plus
     `Set-ItemProperty ... 'Input string was not in a correct format'`;
     orphan left behind.
4. `terraform plan -detailed-exitcode` (expect 0 if pools were created).
5. `terraform destroy -auto-approve -input=false` (expect exit 0, no hang;
   F02 hung >600s on the quote pool and had to be guard-killed).
6. Verify on 203: `Get-ChildItem 'IIS:\AppPools'` shows no
   `<prefix>-inj-*` pools; orphans (if any) are removable via
   `appcmd delete apppool /apppool.name:<name>`.

## Expected
- No `FormatException`, no `already_exists` on own orphan, no destroy hang.
- No secrets used; pool names use the `prefix` variable (default `tfacc-F11`).
- No state files are committed.
