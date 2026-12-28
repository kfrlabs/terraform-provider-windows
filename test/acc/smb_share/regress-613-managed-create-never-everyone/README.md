# regress-613-managed-create-never-everyone

A managed `windows_smb_share` create must never expose the share with
`New-SmbShare`'s default `Everyone:Read` grant (#613): trustees are
resolved **before** the share exists, the share is born with the
desired ACL, and a failed create leaves nothing behind.

## Fixture (host-side, target machine)

```powershell
New-Item -ItemType Directory -Force -Path `
  C:\tfacc613\good, C:\tfacc613\bad, C:\tfacc613\empty, C:\tfacc613\unmanaged
```

## Leg 1 — born ACL + polling (C2)

Apply `main.tf`'s `good` resource (SID trustee exercises the
display-name conversion for the born ACL). Concurrently poll from
another session on the target:

```powershell
while ($true) {
  $a = @(Get-SmbShareAccess -Name tfacc613-good -ErrorAction SilentlyContinue)
  if ($a.Count) { $a | Format-Table AccountName, AccessRight, AccessControlType }
  Start-Sleep -Milliseconds 150
}
```

Expected: no sample ever shows an `Everyone` Allow entry; the first
observable ACL is already exactly
`BUILTIN\Administrators:Full/Allow` + `BUILTIN\Users:Read/Allow`;
subsequent `plan -detailed-exitcode` is 0.

## Leg 2 — unresolvable trustee leaves nothing (C3)

Separate lab-copy config (same share name/path):

```hcl
resource "windows_smb_share" "bad" {
  name        = "tfacc613-bad"
  path        = "C:\\tfacc613\\bad"
  read_access = ["tfacc613nonexistent"]
}
```

`apply` fails with `principal_not_found` (provider renders "unknown
trustee"); `Get-SmbShare -Name tfacc613-bad` shows **no share**.
Change the trustee to `BUILTIN\Users` and re-apply: succeeds with no
import/manual cleanup (no `already_exists`).

## Leg 3 — all-empty managed + unmanaged (C4)

Apply `empty` and `unmanaged` from `main.tf`:

- `empty`: apply exit 0, re-plan exit 0. Host ACL is exactly
  `Everyone:Deny` — Windows cannot carry a zero-ACE ACL (revoking the
  last ACE leaves this deny floor; verified host-side), so the
  provider maps the lone floor deny to empty `no_access` state while
  `observed_access` shows `Everyone:No`. Never `Everyone:Read`. The
  effectively-empty shape (`read_access = []` only, other sets omitted)
  converges identically (evidence-613.yaml).
- `unmanaged`: host ACL keeps `Everyone:Read` with the existing
  unmanaged-mode plan/apply warning (unchanged behavior).

## Cleanup

`terraform destroy` all resources; remove `C:\tfacc613` host-side.
