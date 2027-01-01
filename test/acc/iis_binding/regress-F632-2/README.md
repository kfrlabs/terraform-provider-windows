# Regression F632-2 — CCS update read-back (sslFlags 2 -> 3, resolved require_sni=true)

Minimal reproduction of the provider bug triaged from run `2612312353`
(scenario `02-c3-nil-sni-bitpreserve`, tested commit `c885d2c`), finding
`F632-2` in that run's `findings.yaml`, as re-adjudicated in run
`2701010047` (`findings.yaml` F632-2/F632-3/F632-6 at tested commit
`59259f1`). The `F632-` prefix keeps these ids apart from the older
per-run `regress-F01`…`regress-F41` dirs.

## What is being exercised

Issue #632: under CCS bit 1 (SslFlags bit 1 set out-of-band, so the host
binding reads `sslFlags=2`), IIS returns an empty `certificateHash` for
the binding. A certificate rotation A -> B in place must still complete
cleanly. As re-adjudicated by F632-6, this sequence proves exactly two
things:

- **F632-2 (read-back projection):** the nil-labelled step2 apply
  completes with exit 0 and no inconsistent-result; Terraform state
  holds `certificate_thumbprint=certB`.
- **Bit-1 preservation under resolved `require_sni=true`:** the step2
  expression resolves to known `true` before the Update RPC (see
  below), so the correct managed result is host `TFACC_SSLFLAGS=3`
  (bit 1 preserved, bit 0 set per the resolved value) with Terraform
  state `require_sni=true` and `certificate_thumbprint=certB`.

Explicit non-goals (F632-6, do not reintroduce the old premise):

- This scenario is **not C3 host proof** and must not be cited as host
  proof of the nil contract. In step2, `require_sni` is unknown only at
  plan time: `windows_iis_site.src` is created earlier in the same apply
  (a freshly created site is `Stopped`), so
  `windows_iis_site.src.state == "Stopped"` resolves to known `true`
  before the binding Update, and the winclient receives that known
  `true`, not the unmanaged sentinel. The nil contract remains pinned
  at unit level only (e.g.
  `TestIISBindingUpdate_NilRequireSNILeavesFlagsUntouched`,
  `TestModelToIISBindingUpdateInput_RequireSNINilContract`); any
  proven-unit upgrade is the evidence verifier's call.
- The plan guard text `require_sni = false -> (known after apply)` is
  kept **only as plan-shape documentation**: it proves plan-time
  unknown, nothing about the value delivered at apply time.
- No bind side effect is claimed here. Host `sslFlags=3` in this
  sequence is the correct managed derivation
  `(2 -band ~1) -bor 1 = 3` for the resolved `true` input (bit 1
  preserved, bit 0 set), held by the post-bind re-assertion and
  read-back gate that fixed the managed explicit true/false legs
  (lab-proven separately by scenario `01-c2-sslflags-cert-rotation`
  step3, not by this scenario). A discriminating
  `state == "Started"` variant (expect host `TFACC_SSLFLAGS=2`) would
  confirm that resolution drives bit 0; it is not part of this
  scenario.

## Steps (LAB 201 -> LAB 203, isolated folder, `tfacc-<run_id>` names)

Versioned files take `variable "run_id"` (default `"regress"`) and
interpolate it as `tfacc-${var.run_id}-*`; supply
`-var run_id=<run_id>` so the objects become `tfacc-<run_id>-*`.

1. On 203, mint certA/certB self-signed with private key
   (`CN=tfacc-<run_id>-c3a.example.com` / `…-c3b.example.com`, Exportable,
   in `Cert:\LocalMachine\My`). No secrets in any `.tf` file.
2. Copy `step1/` to the scenario dir as `main.tf` (+ `provider.tf`), apply.
   Expect: host `sslFlags=1`, `certificateHash=certA`.
3. Out-of-band precondition on 203: set the binding's `sslFlags="2"` in
   `C:\Windows\System32\inetsrv\config\applicationHost.config` (parsed-tuple
   match on site/protocol/bindingInformation `*:18646:tfacc-<run_id>-c3.example.com`),
   then poll `Get-WebBinding` until `sslFlags=2` is visible (fail loud if
   never). Note `certificateHash` reads empty from here on — that is IIS CCS
   semantics, not a missing certificate.
4. Copy `step2/` over `main.tf`, `terraform plan -detailed-exitcode`.
   Expect the guard text `require_sni = false -> (known after apply)`
   **as plan-shape documentation only** (plan-time unknown; see the
   non-goals above — it does not prove the apply-time delivered value),
   and the `certificate_thumbprint` rotating `certA -> certB` (before the
   F632-4 fix, refresh additionally cleared the prior thumbprint
   under CCS, so the plan showed a bare `+ certificate_thumbprint`).
5. `terraform apply -auto-approve`.
   - **Before the F632-2 fix:** exit 1, inconsistent-result on
     `certificate_thumbprint` (`Provider produced inconsistent result
     after apply ... was cty.StringVal("…"), but now null`).
     `certificateHash` reads empty under CCS throughout.
   - **After the fix:** exit 0, no inconsistent-result (no
     inconsistent result after apply); host `TFACC_SSLFLAGS=3`
     (bit 1 preserved under resolved `require_sni=true`, so bit 0 is
     set — do **not** expect host `sslFlags=2` here); Terraform state
     `certificate_thumbprint=certB` and `require_sni=true`. Do **not**
     assert host `certificateHash=certB` — under CCS the hash is
     unobservable host-side by design; assert flags host-side
     (`TFACC_SSLFLAGS=3`) and thumbprint/`require_sni` in Terraform
     state (`terraform show -json`).
6. Destroy, then remove the two minted certificates by FriendlyName/subject.

State files and secrets never belong in this directory.
