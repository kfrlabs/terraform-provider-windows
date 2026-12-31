# regress-F04 — scope conversions in place, always via Universal

## Context

F04 (run `2612301832`, scenario `05-scope-change` step 6): the
campaign sequence was Global (step1) → refused Global→Universal while
nested (step2) → Global (step3) → Universal (step4) → **Global
(step5)** → DomainLocal (step6). Step 6 was therefore a *direct*
Global→DomainLocal conversion, which Active Directory refuses with
`The request is not supported` — Microsoft Learn (*Changing a Group's
Scope or Type*) allows Global↔DomainLocal only through Universal.
The campaign assertion text miscalls step 6 "Universal->DomainLocal";
the provider behaved correctly (typed error carrying the verbatim AD
message, observed state persisted, GUID/SID stable, no replacement —
replacement would change the SID). Triage re-proved live on LAB-AD-01:
direct Global→DomainLocal fails with scope unchanged, while
Global→Universal→DomainLocal→Universal→Global all succeed on the
same empty group. **No provider change is prescribed for F04**; the
fix is scenario-side (this corrected chain). See
`work/acc/ad_group/2612301832/findings.yaml` (F04).

## Steps

In this folder (isolated state, no secrets; object names use the
parameterizable `prefix` variable, sAMAccountName ≤ 20 chars). Single
empty, unnested group — no parent fixture needed. External check
after every apply on LAB-AD-01: `Get-ADGroup -Identity '<prefix>scp'
-Properties GroupScope` must show the step's scope with GUID/SID
equal to the `group_id`/`group_sid` outputs:

1. `terraform init -input=false -no-color`, then apply `main.tf`
   (Global) → **expected: exit 0**; record `group_id`/`group_sid`;
   empty plan afterwards.
2. `Copy-Item step2\main.tf .` then apply (Universal) →
   **expected: exit 0**; ids unchanged; empty plan.
3. `Copy-Item step3\main.tf .` then apply (DomainLocal, via
   Universal) → **expected: exit 0**; ids unchanged; empty plan.
4. `Copy-Item step4\main.tf .` then apply (Universal) →
   **expected: exit 0**; ids unchanged; empty plan.
5. `Copy-Item step5\main.tf .` then apply (Global) →
   **expected: exit 0**; ids unchanged; empty plan.
6. `terraform destroy -auto-approve -input=false -no-color` →
   **expected: exit 0**. Verify on LAB-AD-01 that the group is absent.

Optional refusal leg (not a pass/fail apply): from Global, plan a
direct DomainLocal config → **expected: apply exit 1** with verbatim
AD text `The request is not supported`, `Kind: unknown` (the shared
AD classifier has no scope-conversion pattern; do not branch on the
kind), scope/GUID/SID unchanged on LAB-AD-01, no replacement. Then
revert the config to Global and apply → exit 0, empty plan.

No state file is versioned.
