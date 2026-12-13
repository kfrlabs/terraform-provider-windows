# Regression F34 — 5 parallel same-site creates starve on the global IIS write lock

## Context

Run `2612121822`, scenario `52-adv-f14-burst-loop`: 5 `windows_iis_binding`
on one site (`tfacc-2612121822-p52`, ports 18452–18456), default timeouts
(create 10m). Result: 2/5 created (b3, b5), 3/5 failed with:

```text
operation "create" timed out or was cancelled while waiting for the global
IIS write lock — Cause: context deadline exceeded
```

`terraform plan` then exits 2 (3 bindings left to create); `destroy` exits 0,
no leftovers, no corruption — the F16 mutex does its serialization job, but
waiters burn their own operation-timeout budget polling every 20 ms
(`internal/winclient/iis_common.go`, `iisLockGlobalWrite`), so a burst of N
same-site creates needs ~N x single-create time and fails under defaults.

## Steps

1. `terraform init` (provider `kfrlabs/windows`, see `provider.tf`).
2. `terraform apply -auto-approve` — expected after fix: exit 0, 6 added.
3. `terraform plan -detailed-exitcode` — expected: exit 0, No changes.
4. `terraform destroy -auto-approve` — expected: exit 0, nothing left on 203
   (`Get-WebBinding -Name 'tfacc-<suffix>'` empty).

## Pass criteria

All 5 bindings exist after one apply with default timeouts, or the provider
emits an actionable diagnostic (serialize via `depends_on` / `-parallelism=1`
/ raised `timeouts = { create }`). No orphan, no partial state.

## Workaround (if contention persists)

Chain the bindings with `depends_on`, run with `-parallelism=1`, or raise
`timeouts = { create = "30m" }`.

## References

- Lock: `internal/winclient/iis_common.go` (`iisLockGlobalWrite`, 20 ms poll,
  `ctx.Done()` bound to the operation timeout).
- Run evidence: `work/acc/iis_binding/2612121822/logs/52-adv-f14-burst-loop/`.
- Minimal repro: `work/acc/iis_binding/2612121822/repro/F34/`.
- No secrets, no state committed; names `tfacc-` prefixed.
