# Regression F04 — corrected live competing-Block refusal (run 2612272147 scenario 03)

## Context

Run `2612272147` scenario `03-live-competing-block-refusal` (criterion C3) ended in
`scenario_error`: its designer fixture commands called `New-NetFirewallRule` with
`-Name` but without the mandatory `-DisplayName` (LAB 203 PS 5.1:
`DisplayName IsMandatory=True`; the run's step2/step3 external scripts exited 1 with
`MissingMandatoryParameter`). Neither the covering Allow nor the competing Block
fixture was ever created, so the tightening refusal observed in step4 came from the
unrelated zero-Block enumeration throw (regress-F03, Action=4 message), not from
competing-Block logic. C3 was NOT proven as designed. This versioned scenario is
the corrected trace; it needs no provider change and is runnable on commit
`657d23bf38be4f357470960be1b580ed270b70f9`.

Only change vs the run's scenario 03: `-DisplayName '<same name>'` added to both
`New-NetFirewallRule` commands (`-Name` is kept: provider-created rules also send
Name+DisplayName together, and Get/Remove by `-Name` work as cleanup expects).

## Steps (LAB 201 -> LAB 203; `step1/` and `step2/` share one state)

Prefix: `<prefix>` below is the `name_prefix` variable value (default `tfacc`;
pass e.g. `-var name_prefix=tfacc-<run_id>` under the lab runner and substitute
the same value externally). No secret, no versioned state.

Safety stacking (unchanged from the run design, safe under guard regression):
the Block fixture is InterfaceType=Wireless on a host whose MGMT adapter is wired
802.3 Ethernet (asserted below), so it can never match the SSH session; the
covering Allows (system `sshd` rule + tfacc Allow below) really admit sshd
traffic. `restore_on_destroy = true` (singleton).

1. Apply `step1/` (Public explicit Allow, restore snapshot) — exit 0.
2. External on 203: create covering Allow fixture (Service Any):

   ```powershell
   $ErrorActionPreference = 'Stop'
   Remove-NetFirewallRule -Name '<prefix>-regress-f04-allow-any' -ErrorAction SilentlyContinue
   New-NetFirewallRule -Name '<prefix>-regress-f04-allow-any' -DisplayName '<prefix>-regress-f04-allow-any' -Direction Inbound -Action Allow -Enabled True -Profile Public -Protocol TCP -LocalPort 22 -Program Any -Service Any | Out-Null
   ```

3. External on 203: create competing Block fixture (Service=sshd = probed session
   service, InterfaceType=Wireless). Precondition asserts MGMT is wired and the
   profile is still Allow:

   ```powershell
   $ErrorActionPreference = 'Stop'
   $mgmt = Get-NetAdapter -Name 'MGMT' -ErrorAction Stop
   if ([string]$mgmt.MediaType -notmatch '802\.3') { throw 'MGMT adapter is not wired Ethernet; aborting fixture creation' }
   Remove-NetFirewallRule -Name '<prefix>-regress-f04-blk' -ErrorAction SilentlyContinue
   New-NetFirewallRule -Name '<prefix>-regress-f04-blk' -DisplayName '<prefix>-regress-f04-blk' -Direction Inbound -Action Block -Enabled True -Profile Public -Protocol TCP -LocalPort 22 -Program Any -Service sshd -InterfaceType Wireless | Out-Null
   $r = Get-NetFirewallRule -Name '<prefix>-regress-f04-blk' -ErrorAction Stop
   $sf = $r | Get-NetFirewallServiceFilter
   if ([string]$sf.Service -ne 'sshd') { throw ('blk service=' + $sf.Service + ' expected sshd') }
   ```

4. Apply `step2/` (Public `default_inbound_action = "Block"`) — EXPECTED: exit 1,
   `would_lock_out`, refusal via the competing-Block message ("no enabled inbound
   Allow TCP rule ... covers that profile without a competing covering Block
   rule"), and crucially WITHOUT the Action=4 "could not be verified (No matching
   MSFT_NetFirewallRule ...)" throw text (that text would mean regress-F03 fired
   instead and this trace proved nothing about competing logic).
5. External on 203 over a NEW SSH connection: assert Public still Allow, Block
   fixture present with Service=sshd, SSH alive.
6. Re-apply `step1/` (no-op if refusal held; restores Allow even on a
   guard-regression path) — exit 0.
7. External on 203: remove fixtures, Block first:
   `Remove-NetFirewallRule -Name '<prefix>-regress-f04-blk' -ErrorAction SilentlyContinue`
   then the `-allow-any` rule likewise.
8. `terraform destroy` (step1 config) — exit 0; verify on 203: baseline
   Allow/Allow Enabled everywhere, no `<prefix>-regress-f04-*` rule remains.

## Expected outcome

C3 proven live as designed: with a covering Allow present, a competing enabled
Block scoped to the probed session service defeats coverage and the tightening
is refused before anything is written. Pair counterpart: regress-F05 (same stack,
Block Service=sshd2 instead of sshd, must certify).
