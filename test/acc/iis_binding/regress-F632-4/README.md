# Regression F632-4 — refresh clears certificate_thumbprint under CCS (sslFlags bit 1)

Minimal reproduction of finding `F632-4` triaged from run `2612312353`
(scenario `05-datasource-sslflags-observe`, tested commit `c885d2c`).

## What is being exercised

The resource models only SslFlags bit 0 (`require_sni`). Setting bit 1
(central certificate store) out-of-band makes IIS return an empty
`certificateHash` for the binding. Resource refresh projects that empty
value as "no certificate", so state loses `certificate_thumbprint`, the
next plan invents `+ certificate_thumbprint = <planned>` (perpetual diff),
and the `depends_on`-deferred data-source read is pushed to apply — the
DS `ssl_flags=3` output is never reached. The data-source code itself is
innocent: given a read it would report `ssl_flags=3`, `certificate_hash=""`.

## Steps (LAB 201 → LAB 203, isolated folder, `tfacc-<run_id>` names)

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
   - **After the fix:** exit 0, "No changes" (bit 0 still matches
     `require_sni=true`; unmanaged bit 1 is invisible to the resource).
5. No-op `terraform apply`, then `terraform output -json ssl_flags` must be 3.
6. Destroy; remove the minted certificate.

State files and secrets never belong in this directory.
