# regress-F05 — Depth>1 embedded WO refusal loses the "one nesting level" guidance

## Context

F02 (run 2612281555, scenario `08-c1-embedded-gating` step2, commit
`e4b9108`): an embedded value deeper than one level
(`AdditionalParameters.Outer.PrivateKey`) supplied through
`properties_wo_object` was refused with exit 1 before any host call and
without leaking the marker — but the diagnostic was only

```
DSC property "AdditionalParameters" supplied through properties_wo_object
failed validation.
Kind: invalid_value
```

The scenario expected the structural diagnostic that the plain-properties
path produces (`supports one nesting level: nested object "Outer" ...`,
context `property = AdditionalParameters.Outer`). The nested key name
`Outer` and the remedy (flatten to one level) were lost.

Root cause: `coerceDSCPropertiesCore` replaces every write-only coercion
error with that generic message (`internal/winclient/dsc_resource_schema.go:620-632`),
a no-echo guard written for scalar ValueMap errors that can echo the
offending value. The embedded structural errors from
`coerceDSCEmbeddedMap` (`:752-806`, message at `:767`) contain only the
property name, the nested KEY name and type names — never values — so
they are safe to surface. The plain path already returns them verbatim
(`:669-672`); `addDSCDiag` in the provider prints message and context
faithfully, so the loss is in the winclient WO branch, not the envelope.

Minimal live repro: this scenario (`apply` exit 1 with the generic
message above, nothing created on the host).

## Steps

Prefix parameterizable via `var.key_prefix` (default `tfacc-f05`); the
marker value is supplied only as `TF_VAR_dsc689_str_marker` (set it in
the calling shell environment; never in a `.tf` file). No versioned
state.

1. `terraform init` → expect exit 0.
2. `terraform apply -auto-approve -input=false -no-color` → expect exit 1
   and the error output matching both `one nesting level` and `Outer`,
   with `Kind: invalid_value` (before fix: generic `failed validation`
   only, no `one nesting level`, no `Outer`).
3. Verify the marker value does not appear anywhere in the apply output
   (search the output for the exact `TF_VAR` value; expect no hit) and
   that nothing was created on 203 (the `PackageManagement` resource is
   `Ensure = "Absent"` and the refusal happens before any host call).
4. `terraform destroy -auto-approve -input=false -no-color` → expect
   exit 0, nothing to destroy.

## Fix approach (for provider-coder)

In the write-only branch of `coerceDSCPropertiesCore`
(`internal/winclient/dsc_resource_schema.go:620-632`), preserve the
underlying message and context for embedded structural errors (the
value-free messages from `coerceDSCEmbeddedMap` and the embedded
branches of `coerceDSCValue`), e.g. via a safe-error marker on those
errors; keep the generic replacement for scalar errors that can echo
values (ValueMap / range checks). Update
`TestCoerceDSCPropertiesWO_ValueErrorsNeverEcho`
(`internal/winclient/dsc_resource_test.go:1846-1902`) deep-embedded
cases to expect the structural message while keeping the assertions
that marker VALUES never appear.
