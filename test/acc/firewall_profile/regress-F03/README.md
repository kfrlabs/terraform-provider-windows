# Regression F03 — lockout guard: zero enabled inbound Block rules must not refuse tightening

## Context

Finding F03 (run `2612272147`, scenario `05-allowside-legacy-sshd-admits`, attempt 2,
tested_commit `657d23bf38be4f357470960be1b580ed270b70f9`): tightening the SSH-carrying
profile Public to `default_inbound_action = "Block"` is refused with `would_lock_out`
even though a covering Allow exists and no Block rule exists at all:

```
Refusing to tighten firewall profile Public: ... inbound Allow coverage for the SSH port
could not be verified (No matching MSFT_NetFirewallRule objects found by CIM query ...
((Action = 4)). Verify query parameters and retry.). Nothing was applied.
```

Cause (`internal/winclient/firewall_profile.go`, fpGuardFragment, @657d23b): the Allow
enumeration (line 586) finds coverage, then the Block enumeration (line 594,
`Get-NetFirewallRule -Enabled True -Direction Inbound -Action Block -ErrorAction Stop`)
throws a terminating ObjectNotFound on a host with zero matching rules (CIM filtered
queries error instead of returning empty; live probe on LAB 203 PS 5.1:
Category `ObjectNotFound`, FQID `CmdletizationQuery_NotFound,Get-NetFirewallRule`;
the Allow query returns 118 rules). The outer catch (lines 602-603) mislabels the
throw as unverified Allow coverage and refuses — fail-closed, so nothing is applied
and SSH survives, but the certify path of the guard is unreachable on any
zero-Block host. Pre-existing since #589 (commit `0dfa423`); present verbatim on
main `3dfe45ad` (lines 459, 467-468); NOT introduced by the #685 diff `e261c151`.

Prescribed fix shape: per-enumeration nested catch that treats ONLY the no-match
record (Category ObjectNotFound / FQID `*NotFound*` / message
`No (matching )?MSFT_NetFirewallRule objects found`, cf. the
`List-NetworkAdapters` precedent in `internal/winclient/network_adapter.go:140-160`)
as an empty list, and rethrows anything else into the fail-closed outer catch.
Never `-ErrorAction SilentlyContinue` on the whole query (that would fail open).

## Steps (LAB 201 -> LAB 203; `step1/` and `step2/` share one state)

Prefix: `<prefix>` below is the `name_prefix` variable value (default `tfacc`;
pass e.g. `-var name_prefix=tfacc-<run_id>` under the lab runner and substitute
the same value in the external commands). No secret, no versioned state.

Safety: the covering Allows (system `sshd` rule Profile Any/Service Any, plus the
tfacc fixture below scoped Service=sshd/Program Any/TCP 22) really admit sshd
traffic, so even a wrongly certified tightening leaves SSH alive. Singleton:
`restore_on_destroy = true` everywhere; restore Allow immediately after asserting.

1. Precondition on 203 (external, read-only): assert zero enabled inbound Block
   rules: `@(Get-NetFirewallRule -Enabled True -Direction Inbound -Action Block -ErrorAction SilentlyContinue).Count -eq 0`
   (SilentlyContinue is for this probe only). Abort if not 0 — this scenario is
   specifically the zero-Block host shape.
2. `terraform -chdir=<work> init -input=false -no-color` with `step1/` files — exit 0.
3. Apply `step1/` (Public explicit Allow) — exit 0.
4. External on 203: create the legacy-service covering Allow fixture
   (NOTE `-DisplayName`, mandatory since forever; run 2612272147 originally omitted it):

   ```powershell
   $ErrorActionPreference = 'Stop'
   Remove-NetFirewallRule -Name '<prefix>-regress-f03-allow' -ErrorAction SilentlyContinue
   New-NetFirewallRule -Name '<prefix>-regress-f03-allow' -DisplayName '<prefix>-regress-f03-allow' -Direction Inbound -Action Allow -Enabled True -Profile Public -Protocol TCP -LocalPort 22 -Program Any -Service sshd | Out-Null
   ```

5. Apply `step2/` (Public `default_inbound_action = "Block"`, same state) —
   EXPECTED AFTER FIX: exit 0. Before fix: exit 1, `would_lock_out` with the
   Action=4 "could not be verified" text above.
6. External on 203 over a NEW SSH connection: assert Public
   `DefaultInboundAction = Block` and SSH alive.
7. Immediately re-apply `step1/` (restore Allow) — exit 0.
8. External on 203: `Remove-NetFirewallRule -Name '<prefix>-regress-f03-allow' -ErrorAction SilentlyContinue`.
9. `terraform destroy` (step1 config) — exit 0; verify on 203: all profiles at
   baseline Allow/Allow Enabled, no `<prefix>-regress-f03-*` rule remains.

## Expected outcome

Step 5 certifies (exit 0) on a zero-Block host with covering Allow; a genuine
query failure (non-NotFound) must still refuse fail-closed (unit-level pin:
exeunt pwsh test stubbing `Get-NetFirewallRule` to throw ObjectNotFound for Block
while returning a covering Allow — see findings.yaml F03).
