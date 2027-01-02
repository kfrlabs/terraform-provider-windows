# Regression regress-615-stall-default-par10 — default-parallelism gate stalls on binding-create stdin delivery (entry-parked husks)

## Context

Issue #615, run `2701011849` (tested commit `422ef9a`, which already
contains the FIFO global IIS lock, bridged lock budgeting, the 60s
one-shot idle watchdog and bootstrap markers). The C3 gate
(scenarios `04-gate-cycles-a` + `05-gate-cycles-b`, this exact stack
shape) produced only **2/10 tf-clean cycles** (cycles 4 and 6);
8/10 cycles aborted at least one operation with the pre-header stall
signature, and `config_locked`/`already_exists` stayed at 0
everywhere — i.e. the queue-amplification fixes work, the underlying
stall does not go away:

```text
Error creating Windows IIS binding [unknown] (27 of 29 aborted ops)
Context: stdout_bytes=0, bytes_before_stall=11, last_phase=absent,
time_to_first_byte_ms≈330, operation=create
Cause: winclient: one-shot aborted (correlation os-…): winclient:
one-shot call idle (no remote byte) for 1m0s: context deadline exceeded
```

(all 29 distinct aborted ops in the run: 27 binding creates, 1 site
read, 1 app-pool read — see `findings.yaml` F06 in run `2701011849`.)

Diagnosis matrix (markers on): every stalled call's bootstrap marker
stopped at `phase=entry` (20/20 husks), CPU delta ≈ 0 (parked, not
spinning), `.phase` files 0, aborted-op ↔ husk correlation 1:1.
Transport-only burst harness (`RunPowerShell5WithInput`, no
Terraform/IIS): trivial scripts 14/14 OK (~1s), trivial +
`Import-Module WebAdministration` 6/6 OK, but a ~101 KB stdin payload
(binding-create sized: the binding-create envelope stdin is ≈100 KB)
stalls intermittently **serially too** (2/5 at 37 KB script text,
4/6 at 48 KB), always entry-parked. Size ladder: 0/5 stalls up to
≈66 KB stdin, rising above that. The same 101 KB payload delivered
by the OpenSSH CLI (same sshd, same bootstrap) succeeded 6/6.
Conclusion: payload-size-dependent stdin-delivery stall in the Go
one-shot transport against Win32-OpenSSH — not parse/AMSI,
not concurrency, not lock queuing. Husks are non-mutating (script
never created/executed) but leak `powershell.exe`+`cmd.exe`+sshd
session processes per abort until reaped.

## Steps

Run against a lab target (`provider.tf` targets 172.18.122.203;
adapt host/port/key for other targets). Objects are `tfacc-`
prefixed via `var.name_prefix` (default `tfacc-615stall`); binding
ports via `var.port_base` (default 18701, stacks use +0..+3).
Do **not** add `-parallelism=` flags or `timeouts{}` overrides —
default parallelism (10) and provider defaults are the point.
Keep `WINDOWS_BOOTSTRAP_MARKERS` / `WINDOWS_MAX_SESSIONS` unset.

1. `terraform init`
2. Repeat 10 times (this is the C3 gate, consecutive):
   - `terraform apply -auto-approve` (expect exit 0, 12 added)
   - `terraform plan -detailed-exitcode` (expect 0, no changes)
   - host check: 4 pools / 4 sites / 4 bindings present (appcmd or
     WebAdministration)
   - `terraform destroy -auto-approve` (expect exit 0)
   - host check: no `tfacc-615stall-*` objects left
3. Scan every cycle log: zero occurrences of `config_locked`,
   `already_exists`, `timed out or was cancelled`, `one-shot aborted`,
   `idle (no remote byte)`, `bytes_before_stall=11`.
4. Census `powershell.exe` on the target before/after: zero ghost
   delta vs the pre-run baseline (an aborted stall leaks one parked
   husk per aborted op pre-fix).

Optional diagnosis variant: set `WINDOWS_BOOTSTRAP_MARKERS=1` for one
cycle; a stall then leaves
`%TEMP%\tfbootstrap-<corr>-<pid>.marker` whose last line is
`phase=entry …` pre-fix and no marker file post-fix. The serial
control (`WINDOWS_MAX_SESSIONS=1`, `-parallelism=1`) is versioned
separately as `regress-615-stall-serial-s1p1` — pre-fix it stalls
too (3/3 cycles in run 2701011849), which is what exonerates
concurrency.

## Expected outcome

- Pre-fix (commit `422ef9a`): intermittent exit-1 cycles; the
  watchdog bounds each stall to ~60s + grace, the stalled binding
  create fails `[unknown]` with `bytes_before_stall=11`,
  `last_phase=absent`; one parked `powershell.exe` husk per aborted
  op remains on the target (non-mutating, `phase=entry` when
  markers are on).
- Post-fix pass criteria: **10/10 consecutive cycles** exit 0 with
  empty plans, clean destroys, zero forbidden log patterns, zero
  ghost-`powershell.exe` delta, zero leftover `.phase`/marker
  files. A single stall signature in any cycle keeps C3 not proven.

## References

- Findings: run `2701011849` `findings.yaml` F06 (root cause,
  burst-harness logs under `repro/F06/logs/`).
- Deep-dive plan: issue #615 comment 8282094462, sections 5.2/5.3/6.
- Older twins (pre-watchdog era, same stack shape):
  `regress-F01-stall`, `regress-F02-stall`.
- No secrets, no state committed; names `tfacc-` prefixed and
  parameterizable via variables.
