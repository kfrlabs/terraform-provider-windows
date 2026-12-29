# regress-618 — unmanaged-attribute preservation + streaming enumeration (issue #618)

Lab run `2612290005` (LAB 201 controller -> LAB 202 target, binary from
commit `4f6ec20`): 4/4 scenarios pass, `leftovers: []`. Verdicts in
`test/acc/directory/evidence-618.yaml` (`closes_allowed: true`).

- `01-dir-attrs-preserved` (C2): Archive+NotContentIndexed set host-side
  survive `windows_directory` applies with `attributes=[]`, `["hidden"]`,
  `[]` (hidden toggles; unmanaged bits never move). Probed host-side with
  `[System.IO.File]::GetAttributes`, never `Get-Item`.
- `02-file-attrs-preserved` (C4 sibling): same masked RMW in
  `windows_file` (`Set-FileAttrs`); NotContentIndexed also survives a
  content rewrite (temp-Replace step) on Server 2025.
- `03-large-dir-count` (C3): exactly 100000 entries — streaming count
  returns exact `item_count`, timed refresh ~3 s, recursive destroy clean.
  Creation via `helpers/create_bigdir.ps1` (.NET loop, ~60 s).
- `04-delete-not-empty` (C3): destroy without `recursive_delete` fails
  `not_empty` with the directory intact; succeeds once emptied.

Helpers in `helpers/` are run on the target over SSH by the lab runner;
Terraform configs target host `172.18.122.202` in the lab layout (adjust
provider block for replay elsewhere). All objects carry the
`tfacc-2612290005` prefix in the original run — rename consistently on replay.
