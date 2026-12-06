# regress-F01 — clearing `description` breaks `Update`

## Context

F01 (run 2612062132, scenario `09-input-desc-transitions` step 3, commit
`817fcb3`) : create with a 48-char description, then apply
`description = ""` fails (exit 1) with :

> `Error: Update windows_local_group failed ... Cannot bind argument to
> parameter 'Description' because it is an empty string ... Kind:
> invalid_parameter`

The follow-up `plan` still reports a diff (detailed-exit 2) : the state never
converges. `destroy` passes (exit 0, 203 clean).

Cause : `Update` always emits `Set-LocalGroup -Description ...`, even for `""`
(`internal/winclient/local_group.go:470`). `Set-LocalGroup` rejects an empty
string at PowerShell parameter-binding time
(`ParameterArgumentValidationErrorEmptyStringNotAllowed`, confirmed natively
on 203), while the schema documents `""` as valid and clearing
(`internal/provider/resource_windows_local_group.go:274-277`). Same defect
class as the `windows_service` F02 (`Set-Service -Description ''`).

Note the asymmetry : `New-LocalGroup -Description ''` (create path, schema
default when `description` is omitted) succeeds — only the update path is
broken.

Minimal repro : `work/acc/local_group/2612062132/repro/F01/` (step1 create
with description, step2 clear to `""`; native 203 confirmation in its
`README.md`).

## Steps

1. `terraform init`, apply step 1 (`description` set, 48 chars) — exit 0.
2. Set `description = ""`, apply — must exit 0 (fails with exit 1 before fix).
3. `terraform plan -detailed-exitcode` — must exit 0 (no changes).
4. `terraform destroy` — exit 0 ; no `tfacc-f01-desc` group left on 203.

All group names carry the `tfacc-` prefix (paramétrable via `name_prefix`).
No secret, no state file committed.
