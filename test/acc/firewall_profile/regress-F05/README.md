# Regression F05 — corrected live probed-exclusion certifies (run 2612272147 scenario 04)

## Context

Run `2612272147` scenario `04-live-probed-exclusion-certifies` (criterion C1,
exclusion side) ended in `scenario_error`: its designer fixture commands omitted
the mandatory `-DisplayName` from every `New-NetFirewallRule` call (LAB 203 PS 5.1
probe: `DisplayName IsMandatory=True`), so neither the covering Allow nor the
Block fixture was created and the step4 tightening was refused by the unrelated
zero-Block enumeration throw (regress-F03, Action=4 message) instead of being
certified. The #685 probed-name exclusion was therefore not proven live by this
scenario (the axis itself is proven by run scenario 06 on-host PS 5.1 and by the
CI extraction tests). This versioned scenario is the corrected trace; it needs
no provider change and is runnable on commit
`657d23bf38be4f357470960be1b580ed270b70f9`.

Only change vs the run's scenario 04: `-DisplayName '<same name>'` added to all
three `New-NetFirewallRule` commands (Allow, Block sshd2, Block wuauserv fallback).

## Steps (LAB 201 -> LAB 203; `step1/` and `step2/` share one state)

Prefix: `<prefix>` below is the `name_prefix` variable value (default `tfacc`;
pass e.g. `-var name_prefix=tfacc-<run_id>` under the lab runner and substitute
the same value externally). No secret, no versioned state.

Safety stacking (safe under guard regression both ways): the Block fixture is
Service=sshd2 (or wuauserv fallback) + InterfaceType=Wireless on a wired MGMT
adapter (asserted below), so it can never match the real sshd session; the
covering Allows (system `sshd` rule + tfacc Allow below) really admit sshd
traffic. If the guard wrongly refused, nothing is written; if it wrongly
certified, SSH still lives. `restore_on_destroy = true`; restore Allow
immediately after asserting. Pair counterpart regress-F04 differs ONLY in the
Block Service value (sshd) and must refuse.

1. Apply `step1/` (Public explicit Allow) — exit 0.
2. External on 203: create covering Allow fixture (Service Any), as in regress-F04
   step 2 but named `<prefix>-regress-f05-allow-any` (`-Name` and `-DisplayName`
   both that string; Inbound/Allow/Enabled True/Profile Public/TCP/LocalPort 22/
   Program Any/Service Any).
3. External on 203: create Block fixture Service=sshd2, InterfaceType=Wireless,
   with the wuauserv fallback if the host rejects unknown service names:

   ```powershell
   $ErrorActionPreference = 'Stop'
   $mgmt = Get-NetAdapter -Name 'MGMT' -ErrorAction Stop
   if ([string]$mgmt.MediaType -notmatch '802\.3') { throw 'MGMT adapter is not wired Ethernet; aborting fixture creation' }
   Remove-NetFirewallRule -Name '<prefix>-regress-f05-blk' -ErrorAction SilentlyContinue
   try {
     New-NetFirewallRule -Name '<prefix>-regress-f05-blk' -DisplayName '<prefix>-regress-f05-blk' -Direction Inbound -Action Block -Enabled True -Profile Public -Protocol TCP -LocalPort 22 -Program Any -Service sshd2 -InterfaceType Wireless | Out-Null
     Write-Output 'blk created service=sshd2'
   } catch {
     Write-Output ('host rejected Service=sshd2; falling back to wuauserv (identical axis semantics)')
     Remove-NetFirewallRule -Name '<prefix>-regress-f05-blk' -ErrorAction SilentlyContinue
     New-NetFirewallRule -Name '<prefix>-regress-f05-blk' -DisplayName '<prefix>-regress-f05-blk' -Direction Inbound -Action Block -Enabled True -Profile Public -Protocol TCP -LocalPort 22 -Program Any -Service wuauserv -InterfaceType Wireless | Out-Null
     Write-Output 'blk created service=wuauserv (fallback)'
   }
   ```

4. Apply `step2/` (Public `default_inbound_action = "Block"`) — EXPECTED: exit 0,
   certified. The only Block is excluded solely via the probed session service
   name (`sshd` != `sshd2`/`wuauserv`, #685 C1). A refusal here (especially the
   Action=4 "could not be verified" text) means the fixture was not staged or
   regress-F03 fired — check step 3 output first.
5. External on 203 over a NEW SSH connection: assert Public
   `DefaultInboundAction = Block` while tightened, SSH alive.
6. Immediately re-apply `step1/` (restore Allow, minimise time tightened) — exit 0.
7. External on 203 (only after Allow restored): remove the Block fixture, then
   the Allow fixture (`Remove-NetFirewallRule -Name '<prefix>-regress-f05-*' -ErrorAction SilentlyContinue` each).
8. `terraform destroy` (step1 config) — exit 0; verify on 203: baseline
   Allow/Allow Enabled everywhere, no `<prefix>-regress-f05-*` rule remains.

## Expected outcome

C1 exclusion side proven live: a specific-service Block provably unrelated to
the probed session service does not defeat covering-Allow certification, while
its regress-F04 twin (Service=sshd) does.
