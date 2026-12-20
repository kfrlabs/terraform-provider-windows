# regress-F10 — a timeout expiring during the SSH handshake must classify as `timeout`, deterministically

Run `2612201206`, scenario `12-adversarial-interrupted-apply-tiny-timeout`
(step1 apply), on commit `8114663`. The apply exited 1 and wrote nothing,
but the diagnostic was

```
Error: Error reading pre-existing windows_pagefile state [unknown]
SSH transport error during "read"
Cause: winclient: ssh handshake: ssh: handshake failed: write tcp
172.18.122.201:65464->172.18.122.203:22: i/o timeout
Kind: unknown
```

instead of the timeout diagnostic
(`operation "read" timed out or was cancelled`, `Kind: timeout`).

Minimal triage repro (`work/acc/pagefile/2612201206/repro/F10/`, this
config without a datasource): the **same** 1 ms apply back-to-back gave
apply1 = `Kind: unknown` (plain handshake wrap), apply2/apply3 =
`Kind: timeout` (correct); destroy exit 0; 203 pending verified original
afterwards. Combined with the run's own apply, 2 of 4 attempts were
misclassified. So the pre-fix failure is **intermittent by scheduling,
deterministic in mechanism** — see below. Exit code, no-write and
recovery semantics were correct in every attempt; only the diagnostic
Kind/message varied.

## Mechanism

Create wraps its context with the configured create timeout
(`internal/provider/resource_windows_pagefile.go:892`) and, because
`restore_on_destroy=true`, first Reads the pre-existing state (`:896`).
That Read reaches `Client.dial` (`internal/winclient/client.go:690-743`)
through `runEnvelope` (`internal/winclient/envelope.go:272-418`).

`dial` bounds the handshake by `min(cfg.Timeout, ctx deadline)`: it sets
the socket deadline to the **ctx deadline itself** (`:702-706`) and also
closes the conn from a `context.AfterFunc` watcher (`:716-722`). When the
ctx deadline expires:

- if the context timer marks the context done first, `ctx.Err()` is
  non-nil at `:727`, dial wraps both errors (`:731`), `errors.Is(err,
  context.DeadlineExceeded)` holds, and `runEnvelope` classifies the
  `timeout` stage — correct;
- if the netpoller socket deadline fires first, `NewClientConn` returns
  `ssh: handshake failed: write tcp ... i/o timeout`, `ctx.Err()` is
  still nil at `:727`, dial takes the plain wrap (`:733`), and
  `runEnvelope` sees neither a done ctx nor a `context.DeadlineExceeded`
  in the chain (a net `i/o timeout` wraps `os.ErrDeadlineExceeded`, not
  `context.DeadlineExceeded`) — so it emits the transport stage, which
  the pagefile client maps to `Kind: unknown`
  (`internal/winclient/pagefile.go:416-421`).

Two timers set to the same instant race; which one is observed first is
scheduling-dependent. That is the whole bug.

Scope, honestly: timeouts expiring **mid-script** (session already
established) take a different path — `persistentSession.run` returns
`ctx.Err()` via its `ctx.Done` select (`client.go:850,879-880,913`) — and
classify as timeout reliably. The race only bites when the ctx deadline
expires **during connect/handshake**, at any configured value (a 10 s
create timeout against a stalled sshd hits the same boundary; 1 ms just
makes it reproducible on demand). Impact is a misleading diagnostic
only: no wrong exit code, no host write, no state damage — hence
severity `medium`, not `high`.

Existing unit coverage misses exactly this shape:
`TestDialStalledHandshakeBoundedByTimeout` (`transport_test.go:1425`)
covers the cfg-timeout-only case (background ctx, plain handshake error
expected), and `TestDialStalledHandshakeAbortedByContextCancel`
(`:1454`) covers explicit **cancel** mid-handshake (ctx has no deadline,
so the socket deadline is the cfg one and the cancel path wins cleanly).
Neither covers **ctx deadline < cfg timeout**, which is the racy shape.

## Preconditions

- LAB 201 is the Terraform controller, LAB 203 the target (see
  `.opencode/docs/acc-lab.md`); `TF_CLI_CONFIG_FILE` points at a
  `terraform.rc` with `dev_overrides` for `kfrlabs/windows` to the
  provider binary under test.
- 203 is in the original pending state
  (`Auto=True PagingFiles=?:\pagefile.sys Settings=0
  Active=C:\pagefile.sys:1280`). Probe it first (step 5 script).
- **Never reboot 203.** Assert the *pending* configuration only.
- `restore_on_destroy = true` is set in `main.tf` (shipped config uses
  the 1 ms create timeout for phase A).

## Steps

### Phase A — tiny-timeout applies (config as shipped in `main.tf`)

1. `terraform init -input=false -no-color` — expected exit 0.
2. `terraform validate -no-color` — expected exit 0.
3. `terraform apply -auto-approve -input=false -no-color` — **expected
   exit 1 on every attempt, with exactly this diagnostic shape:**
   - log contains `operation "read" timed out or was cancelled`;
   - log contains `[timeout]` and `Kind: timeout`;
   - log does **not** contain `Kind: unknown` with the plain
     `ssh handshake: ssh: handshake failed: ... i/o timeout` cause.

   Before the fix this was intermittent: 2 of 4 observed attempts showed
   `Kind: unknown` instead. Repeat the apply up to 5 times (a failed
   Create records no state and writes nothing, so attempts can be
   repeated directly; run `terraform destroy` between attempts only if
   state somehow exists — expected: nothing to destroy). **Post-fix
   gate: every attempt must show the timeout form above.** A single
   correct-looking attempt does not close this finding; the repetition
   is the point, because the pre-fix race passes sometimes.
4. Pending-state probe on 203 (step 5 script) — expected unchanged:
   `PENDING Auto=True PagingFiles=?:\pagefile.sys Settings=0
   Active=C:\pagefile.sys:1280`.

### Phase B — recovery with a sane timeout (edit `main.tf`: `create = "10m"`)

5. `terraform apply -auto-approve -input=false -no-color` — expected
   exit 0 (the interrupted config now applies; proves the phase-A
   failures left neither state nor host damage to recover from).
6. `terraform apply -auto-approve -input=false -no-color` again
   (converge) — expected exit 0.
7. `terraform plan -detailed-exitcode -input=false -no-color` —
   **expected exit 0.**
8. Pending-state probe — expected `PENDING Auto=False
   PagingFiles=C:\pagefile.sys 800 1600 Settings=1
   Active=C:\pagefile.sys:1280` (active size is host-specific — assert
   unchanged from the pre-run probe).
9. `terraform destroy -auto-approve -input=false -no-color` — expected
   exit 0; destroy restores the Create-time automatic snapshot.
10. Repeat the probe — expected: `PENDING Auto=True
    PagingFiles=?:\pagefile.sys Settings=0 Active=C:\pagefile.sys:1280`.

Probe script (PowerShell on 203, read-only):

```powershell
$cs = Get-CimInstance Win32_ComputerSystem
$pf = @((Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' -Name PagingFiles).PagingFiles)
$u = @(Get-CimInstance Win32_PageFileUsage)
Write-Output ("PENDING Auto=" + $cs.AutomaticManagedPagefile + " PagingFiles=" + ($pf -join '|') + " Settings=" + (@(Get-CimInstance Win32_PageFileSetting).Count) + " Active=" + (($u | ForEach-Object { $_.Name + ':' + $_.AllocatedBaseSize }) -join '|'))
```

## Expected outcome

- Phase A: every apply exit 1 with `Kind: timeout` /
  `operation "read" timed out or was cancelled`, never `Kind: unknown`;
  host pending untouched throughout.
- Phase B: apply/converge/plan-empty/destroy all exit 0, original
  pending restored by the provider snapshot.
- No reboot, no active-pagefile change, no leftover objects on 203 (the
  pagefile is a singleton; `name_prefix` exists only to keep the
  versioned-scenario shape uniform). Remove the run folder on 201
  afterwards.
- If a probe ever diverges, restore the original pending state before
  leaving the lab and re-probe:

  ```powershell
  $mmPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management'
  $cs = Get-CimInstance Win32_ComputerSystem
  $cs.AutomaticManagedPagefile = $true
  Set-CimInstance -InputObject $cs
  @(Get-CimInstance Win32_PageFileSetting -ErrorAction SilentlyContinue) | ForEach-Object { Remove-CimInstance -InputObject $_ -ErrorAction SilentlyContinue }
  Set-ItemProperty -Path $mmPath -Name PagingFiles -Type MultiString -Value @('?:\pagefile.sys')
  ```

## Targeted remediation (constraints for the fix, not implemented here)

The classification must be deterministic when the ctx deadline is the
bound that fired. Any approach must satisfy:

- **ctx-deadline-during-handshake ⇒ timeout, always:** if the handshake
  socket deadline was derived from the ctx deadline and the handshake
  fails at/after that deadline (including `os.ErrDeadlineExceeded` from
  the netpoller winning the race against the ctx timer), the returned
  error must match `errors.Is(err, context.DeadlineExceeded)` so
  `runEnvelope` emits the timeout stage. One concrete route: in
  `Client.dial`, track whether `handshakeDeadline` came from the ctx
  and, on handshake error, treat `!time.Now().Before(ctxDeadline)` (or
  `errors.Is(err, os.ErrDeadlineExceeded)` under that flag) as the ctx
  error and wrap it. Another acceptable route: stop setting the socket
  deadline to the ctx deadline at all when earlier than the cfg
  timeout, relying solely on the existing `context.AfterFunc` conn
  close (`client.go:716-722`), which is already the mechanism that
  makes the cancel case deterministic.
- **cfg-timeout-only unchanged:** with no ctx deadline, a stalled
  handshake still fails as the plain `ssh handshake: ... i/o timeout`
  transport error after `cfg.Timeout`
  (`TestDialStalledHandshakeBoundedByTimeout` must keep passing — do
  not reclassify a pure connect-budget expiry as an operation timeout).
- **cancel unchanged:** `TestDialStalledHandshakeAbortedByContextCancel`
  must keep passing.
- **mid-script timeouts unchanged:** the persistent-session `ctx.Done`
  path already classifies correctly; do not disturb it.

Unit test required (this is the gap that shipped F10): dial against
the stalled-handshake (silent listener) fixture with a **short ctx
timeout and a long cfg timeout**, repeated (e.g. 20 iterations), always
asserting `errors.Is(err, context.DeadlineExceeded)` — a single-shot
assertion would pass ~half the time pre-fix. Plus this live scenario
(phase A repeated) as the end-to-end gate.

Do **not** "fix" this by weakening the scenario expectation to "any
error": exit 1 with no write was already correct pre-fix; the contract
being pinned is precisely that the diagnostic says `timeout`.
