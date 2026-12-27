# regress-F27 — email_address length must be plan-validated at the AD `mail` limit (256 runes), without any format/ASCII restriction

## Context

Cycle 5 (run `2612270400`, scenario `09-inputs-plain-string-battery-email-edge`)
assumed the AD `mail` attribute is IA5String (ASCII-only) and expected a
non-ASCII café email to be rejected at apply. Live pinning on LAB-AD-01 (204)
disproved the premise (see finding F26): `mail` is DirectoryString
(`attributeSyntax=2.5.5.12`, `oMSyntax=64`, single-valued,
`attributeID=0.9.2342.19200300.100.1.3`), so AD accepts café/unicode-domain,
spaces/brackets, missing-`@`, multiple-`@`, empty local/domain and
trailing-dot forms verbatim (raw `Set-ADUser`/`New-ADUser` battery,
`work/acc/ad_user/2612270400/repro/F26/probes/`). No format validator is
wanted: the sibling `user_principal_name` regex (`^[^@\s]+@[^@\s]+$`,
`internal/provider/resource_windows_ad_user.go:165`) must **not** be copied
to `email_address` — it would reject AD-legal values (e.g. the campaign's
spaces/brackets email) and would still accept café.

The same pin showed the one hard gate AD does enforce: `mail`
`rangeUpper=256` (characters/runes, not UTF-8 bytes: a 249-rune
`é`×240+`@lab.priv` value — 489 UTF-8 bytes — is accepted verbatim, while
257 runes are rejected "not in the acceptable range"). The provider schema
for `email_address` (`resource_windows_ad_user.go:658-663`) has **no
Validators at all**, so a 257-rune value passes `validate`/`plan` and fails
only at apply (`Kind=invalid_input`, acceptable range, no partial object).
That is the F10/F20 class (hard AD `rangeUpper` known, validator missing →
medium, missing validation), recurring on the one contact attribute this
cycle pinned. Fix direction: add
`stringvalidator.UTF8LengthAtMost(256)` to `email_address` only (rune-count,
mirroring title/description/UPN and the F20 sweep; permits `""` so `-Clear
mail` semantics are unaffected). No charset/format validator.

Pre-fix provider repro (201 → 204, run `2612270400` triage,
`work/acc/ad_user/2612270400/repro/F27/`): 257-rune config — validate 0,
plan detailed-exitcode 2, apply 1 (`Kind=invalid_input` acceptable range),
user absent on 204. 256-rune control — apply 0, detailed plan 0, exact
256-char read-back on 204, destroy 0. Café control in F26 repro — apply 0,
detailed plan 0, exact read-back, destroy 0.

## Steps

All legs: `password_not_required` fixture (no secret, no state in repo),
names via the `prefix` variable (`tfacc-<run_id>-`, sAM ≤ 20 chars).
Run on LAB 201 against LAB-AD-01 204 with the dev-override provider binary,
`-input=false` throughout.

1. **Negative leg** (`main.tf` at root, 257-rune email):
   `terraform validate -no-color` and
   `terraform plan -input=false -no-color` →
   **expected after the fix: exit 1** with an "Invalid Attribute Value
   Length" diagnostic for `email_address` stating the 256 limit.
   Before the fix validate exits 0, plan exits 2 and apply exits 1 —
   that apply-time-only failure is the bug. Confirm on 204 that no
   `tfacc-<run_id>-r27` user exists (Get-ADUser not-found).
2. **Café control** (`step2/`, short non-ASCII email
   `tfacc-<run_id>-r27-café@lab.priv`): apply exit 0, detailed plan exit 0
   (empty), external `Get-ADUser -Properties EmailAddress` exact (`-ceq`)
   read-back on 204, destroy exit 0, absent afterwards. Guards against an
   over-tightened fix (ASCII/format validation) that would regress F26.
3. **At-limit control** (`step3/`, exactly 256-rune email): apply exit 0,
   detailed plan exit 0, external exact 256-char read-back, destroy exit 0,
   absent afterwards.

Expected outcome after the fix: leg 1 plan-rejects naming `email_address`/256
with nothing created in AD; legs 2–3 converge with empty plans and are
destroyed clean. Before the fix leg 1 fails this regression at the
validate/plan steps.
