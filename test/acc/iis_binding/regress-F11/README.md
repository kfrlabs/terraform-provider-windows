# Regression F11 — destroy fails with raw .NET errors on `$()` / `${}` host headers

## Context

Finding F11 (run `2611281737`, scenario `32-adv-injection-new`): 7 hostile
headers apply verbatim and the post-refresh plan is empty — transport
(`psQuote` single-quote literals) and lookup (`Get-BindingParts` +
`Test-BindingIdentity` parsed-tuple match) are proven sound, with no
expansion and no execution (NOT an injection: `whoami` never ran, values
byte-identical). Only `Delete` fails, deterministically, on the two
bindings whose headers contain PowerShell subexpression/brace-variable
openers:

- `s$(whoami)` — `Error deleting Windows IIS binding [unknown]`: `Value
  does not fall within the expected range.`
- `s${home}` — `Error deleting Windows IIS binding [unknown]`: `Input
  string was not in a correct format.`

The 5 siblings (`%`, `&`, `#`, emoji, RLO) delete first-try, and Refresh
listed both failing bindings, exonerating lookup and transport. The host
needed authoritative `Remove-Website` cleanup (out-of-band); the partial
state (brace/sub/host) in `LAB_DIR` is kept as evidence. Minimal
reproduction in `work/acc/iis_binding/2611281737/repro/F11`.

## Cause (no code changed here — pointer for `provider-coder`)

The WebAdministration cmdlet's own `-HostHeader` handling chokes on literal
`$(` / `${` sequences (`Remove-WebBinding -Name ... -HostHeader
$WantedHost`, `internal/winclient/iis_binding.go` line ~817) — same
cmdlet-internal-match class as the F06 backtick, different trigger
characters. `Update` carries the identical statement (line ~731), so
in-place updates on such headers are presumably affected too.

Suggested fix: extend the F06 `applicationHost.config` XML fallback (lines
~830-866) to these signatures — when `Remove-WebBinding` fails while
`$target` was resolved via the parsed-tuple match, remove the `<binding>`
element by parsed-tuple identity instead of failing, regardless of whether
the cmdlet error reads "Cannot find binding" or these .NET format errors.
Keep the verbatim round-trip guarantee (do NOT narrow the `host_header`
validator: these values are legal and round-trip correctly). Add unit
coverage for Delete/Update script generation with `'$()'`/`'${}'` headers
asserting the fallback trigger set.

## Reproduction steps (LAB 201 -> LAB 203)

Terraform runs on 201 with `TF_CLI_CONFIG_FILE` pointing at the run's
`terraform.rc` (dev_override to the run's provider binary), per
`acc/lab-runner`. The prefix is configurable via
`-var site_prefix=...` (default `tfacc`). Ports 18345-18346 are dedicated
to this scenario (cycle 4 used 18301-18338).

1. `terraform init -input=false -no-color` — expected: exit 0.
2. `terraform apply -auto-approve -input=false -no-color` — expected:
   exit 0, 1 site + 2 bindings with the hostile headers verbatim.
3. `terraform plan -detailed-exitcode -input=false -no-color` — expected:
   detailed-exit 0, "No changes" (proves no expansion/execution).
4. `terraform destroy -auto-approve -input=false -no-color` — expected
   after fix: exit 0, both bindings gone. Before fix: exit 1 with the two
   .NET errors above and a partial state.
5. Verify on 203: `Get-WebBinding -Name '<prefix>-regress-f11'` empty
   (before fix, only `Remove-Website -Name '<prefix>-regress-f11'`
   removes the orphans).

## Expected

- Hostile-but-legal headers round-trip verbatim AND delete first-try: no
  raw .NET errors, no orphans, no out-of-band cleanup.
