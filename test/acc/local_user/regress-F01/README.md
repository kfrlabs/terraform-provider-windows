# regress-F01 — `description` length validator counts bytes, not characters

## Context

F01 (run 2612070102, scenario `03-inputs-unicode`, commit `ee2f6a5`) :
`validate` exits 1 with

> `Attribute description string length must be between 0 and 48, got: 49`

for a 39-CHARACTER / 49-byte UTF-8 description
(`déscription été çà ünïcodé ✓ 2612070102`), while the schema documents a
**48-character** limit (EC-8, ADR-LU-9,
`internal/provider/resource_windows_local_user.go:358-364`).

Cause : the schema uses `stringvalidator.LengthBetween(0, 48)`, which counts
`len(value)` i.e. BYTES (its own docstring says "single-byte character
length" and points to `UTF8LengthBetween` for multi-byte). Any non-ASCII
description under 48 characters but over 48 bytes is wrongly rejected at
plan time. Replayed live on 201 during triage (`LAB_DIR\repro-F01\`,
validate-only, no object on 203) : `init` 0, `validate` 1, same message.
Minimal repro : `work/acc/local_user/2612070102/repro/F01/`.

Fix direction : `UTF8LengthBetween(0, 48)` (available in
terraform-plugin-framework-validators v0.19.0) for `description`
(and audit `full_name` 256 / `name` 1..20, same byte-counting pattern —
`name` additionally constrained by the SAM byte/regex rules, change with
care). Alternatively document a byte limit — but that contradicts the
48-characters Windows wording.

## Steps

Password via `TF_VAR_password` in the remote session only (16+ chars,
upper+lower+digit+symbol, no 3+ char substring of the full_name tokens);
name prefix paramétrable via `name_prefix` (default `tfacc-f01`,
`tfacc-f01-i1` fits the 20-char SAM limit). No secret, no state committed.

1. `terraform init`, `validate` — exit 0 (fails with exit 1 before fix).
2. `apply` — exit 0 ; probe 203 : `Get-LocalUser tfacc-f01-i1` exists with
   the exact unicode description (no corruption).
3. `plan -detailed-exitcode` — exit 0 (no changes).
4. `destroy` — exit 0 ; no `tfacc-f01-i1` left on 203.
