# regress-614-dual-ace-sync

`Sync-SmbShareAccess` must converge a share whose trustee holds **both**
an Allow ACE and a Deny ACE (#614). The old SID → single-level observed
map kept only one ACE, so the hidden one survived forever.

## Fixture (host-side, target machine)

```powershell
New-Item -ItemType Directory -Force -Path C:\tfacc614
Set-Content C:\tfacc614\test.txt 'tfacc614-dual-ace-fixture'
New-SmbShare -Name tfacc614-main -Path C:\tfacc614 -FullAccess 'BUILTIN\Administrators'
Grant-SmbShareAccess -Name tfacc614-main -AccountName 'BUILTIN\Users' -AccessRight Read -Force
Block-SmbShareAccess -Name tfacc614-main -AccountName 'BUILTIN\Users' -Force
# ACL now: Administrators:Full/Allow, Users:Read/Allow, Users:Deny/Full.
# UNC read of test.txt is denied at this point (deny ACE effective).
```

## Legs

1. **Read desired** (`main.tf`): `terraform import windows_smb_share.main tfacc614-main`,
   then apply → exit 0. Host ACL afterwards: only
   `BUILTIN\Administrators:Full/Allow` + `BUILTIN\Users:Read/Allow`
   (hidden Deny removed, correct Allow untouched). UNC read succeeds.
   Re-plan exit 0.
2. **No desired**: host-side `Block-SmbShareAccess` the trustee again
   (recreate Allow+Deny), change config to
   `no_access = ["BUILTIN\\Users"]` (drop `read_access`), apply → exit 0.
   Host ACL: `Administrators:Full/Allow` + `BUILTIN\Users:Deny/Full`
   only (hidden Allow revoked). Re-plan exit 0.
3. **Removed**: drop the trustee from every set, apply → exit 0.
   Host ACL: `Administrators:Full/Allow` only (Deny unblocked).
   Re-plan exit 0.
4. **Ordinary convergence**: `change_access = ["BUILTIN\\Users"]` apply
   → `Users:Change/Allow`; then back to `read_access` apply →
   `Users:Read/Allow` only. Re-plan exit 0 after each.

## Cleanup

`terraform destroy`; remove the share directory host-side.

## Notes

- Sole-trustee transitions (only ACE is a Deny, desired becomes Allow)
  transiently empty the ACL; Windows materialises its `Everyone:Deny`
  zero-access floor at that instant, and the following Grant clears
  it — one apply converges, no exposure (floor is a deny). Probed
  host-side during the evidence run (evidence-614.yaml).
