# Regression F632-4 — refresh clears certificate_thumbprint under CCS (sslFlags bit 1)

Minimal reproduction of finding `F632-4` triaged from run `2612312353`
(scenario `05-datasource-sslflags-observe`, tested commit `c885d2c`),
with expectations corrected per F632-7 (run `2701010047`, tested
commit `59259f1`).

## What is being exercised

The resource models only SslFlags bit 0 (`require_sni`). Setting bit 1
(central certificate store) out-of-band makes IIS return an empty
`certificateHash` for the binding. Resource refresh projects that empty
value as "no certificate", so state loses `certificate_thumbprint`, the
next plan invents `+ certificate_thumbprint = <planned>` (perpetual diff),
and the `depends_on`-deferred data-source read is pushed to apply — the
DS `ssl_flags=3` output is never reached. The data-source code itself is
innocent: given a read it would report `ssl_flags=3`, `certificate_hash=""`.

Post-fix (F632-4/F632-7), the same out-of-band set-3 must instead yield
an **output-only** plan: the resource stays blind to unmanaged bit 1
(bit 0 still matches `require_sni=true`, so zero resource changes and
no `+certificate_thumbprint`), while the data source reads at plan and
the `ssl_flags` output transitions 1 -> 3. That legitimate output
transition forces `plan -detailed-exitcode` to 2 — an exit-0 /
"No changes" plan expectation here would prove the DS did *not*
observe bit 1.

## Steps (LAB 201 -> LAB 203, isolated folder, `tfacc-<run_id>` names)

Versioned files take `variable "run_id"` (default `"regress"`) and
interpolate it as `tfacc-${var.run_id}-*`; supply
`-var run_id=<run_id>` so the objects become `tfacc-<run_id>-*`.

1. On 203, mint the DS certificate self-signed with private key
   (`CN=tfacc-<run_id>-ds.example.com`, Exportable, `Cert:\LocalMachine\My`).
2. Apply. Expect host `sslFlags=1`, `terraform output -json ssl_flags` = 1.
3. Out-of-band on 203: set the binding's `sslFlags="3"` in
   `applicationHost.config` (site `tfacc-<run_id>-ds`, bindingInformation
   `*:18649:tfacc-<run_id>-ds.example.com`), poll `Get-WebBinding` until
   `sslFlags=3`; observe `certificateHash` empty.
4. `terraform plan -detailed-exitcode`.
   - **Before the fix:** exit 2 — `~ windows_iis_binding.main { ~
     binding_information -> (known after apply); + certificate_thumbprint =
     <planned> }`, DS `<= read during apply`, output `1 -> (known after apply)`.
   - **After the fix:** detailed-exit=2 with contains
     `ssl_flags = 1 -> 3` (DS `Read complete` at plan; the output is
     `data.windows_iis_binding.obs.ssl_flags` verbatim); assert **zero
     resource changes** — no `windows_iis_binding.main` block, no
     `binding_information` known-after-apply, no `+certificate_thumbprint`.
     Detailed-exit 2 is forced by the output-only transition (any
     non-empty plan, including output-only changes, returns 2), not by
     any resource diff; do **not** expect exit 0 / "No changes" here.
5. No-op `terraform apply` (saves the new output value without changing
   any real infrastructure; apply itself exits 0), then assert
   `terraform output -json ssl_flags` == 3 and host `TFACC_SSLFLAGS=3`.
6. Destroy; remove the minted certificate.

State files and secrets never belong in this directory.
