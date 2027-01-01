# Regression F632-2 / F632-3 — nil-SNI update on a CCS binding (sslFlags=2)

Minimal reproduction of the two provider bugs triaged from run `2612312353`
(scenario `02-c3-nil-sni-bitpreserve`, tested commit `c885d2c`), findings
`F632-2` and `F632-3` in that run's `findings.yaml`. The `F632-` prefix keeps
these ids apart from the older per-run `regress-F01`…`regress-F41` dirs.

## What is being exercised

Issue #632: Update must preserve unmanaged SslFlags bits. Here bit 1 (central
certificate store) is set out-of-band (`sslFlags=2`), `require_sni` is UNKNOWN
at plan so the winclient receives nil, and the certificate rotates A → B in
place. Two independent defects fire in this one sequence:

- **F632-2 (read-back projection):** under the CCS bit, IIS returns an empty
  `certificateHash` for the binding, so the Update live read-back projects an
  empty thumbprint and the provider turns the planned certB into `null`:
  `Provider produced inconsistent result after apply ... .certificate_thumbprint:
  was cty.StringVal("…"), but now null`.
- **F632-3 (bind side effect):** the final host `sslFlags` is `3`, not `2` —
  bit 0 is manufactured after the (correct) `$NewFlags=2` re-add, by
  elimination at the `AddSslCertificate` call in the bind block. The nil
  sentinel derivation itself is correct; preservation does not survive the
  whole script.

## Steps (LAB 201 → LAB 203, isolated folder, `tfacc-<run_id>` names)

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
   Expect the guard text: `require_sni = false -> (known after apply)`
   (proves the nil path is actually taken) and the
   `certificate_thumbprint` rotating `certA -> certB` (before the
   F632-4 fix, refresh additionally cleared the prior thumbprint
   under CCS, so the plan showed a bare `+ certificate_thumbprint`).
5. `terraform apply -auto-approve`.
   - **Before the fix:** exit 1, inconsistent-result on
     `certificate_thumbprint` (F632-2); host verify shows `sslFlags=3`
     (F632-3), `certificateHash` empty.
   - **After the fix:** exit 0; host `sslFlags=2` bit-for-bit; state
     `certificate_thumbprint=<certB>`. Do **not** assert host
     `certificateHash=certB` — under CCS the hash is unobservable host-side by
     design; assert flags host-side and the thumbprint in Terraform state.
6. Destroy, then remove the two minted certificates by FriendlyName/subject.

State files and secrets never belong in this directory.
