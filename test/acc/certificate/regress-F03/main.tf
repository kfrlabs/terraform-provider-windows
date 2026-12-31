# Regression F03 (lab run 2612311617, scenario
# 09-c2d-distinct-name-cng-vs-legacy, commit d9896c4): destroying the
# SURVIVOR of two distinct-thumbprint certificates that share one key
# pair but sit on DISTINCT physical containers must succeed once the
# survivor's own container is deleted, even though the first destroy
# left the target's container behind as a same-modulus orphan.
#
# Fixtures are minted host-side at run time (see README): target A
# over a genuine native-CNG container X (file in Crypto\Keys only),
# survivor B over a distinct legacy RSA keyset file Y (file in
# MachineKeys only) under the Software-KSP label, same keypair.
# cert-target.pem / cert-survivor.pem are the PUBLIC certificates
# exported host-side into the lab copy of this scenario (generated
# lab-side, never committed, no key material, no state). Thumbprints
# are variables for the same reason; the fixture subject prefix is
# var.cert_prefix (host-side script uses the same value, e.g.
# tfacc-<run_id>).
#
# Expected sequence (README): import both; destroy target -> exit 0
# WITH "Private key kept on destroy: still in use" naming
# <B>|LocalMachine|My, B still keyed over Y and able to sign/verify,
# both container files present; destroy survivor -> exit 0 WITHOUT
# the warning, B absent from My, container Y gone, orphan X kept.

variable "target_thumb" {
  type        = string
  description = "Thumbprint of fixture certificate A (lab-generated, genuine-CNG-container leg)."
}

variable "survivor_thumb" {
  type        = string
  description = "Thumbprint of fixture certificate B (lab-generated, legacy-file-container leg)."
}

variable "cert_prefix" {
  type        = string
  default     = "tfacc"
  description = "Prefix for fixture certificates on the target (host-side fixture script; use tfacc-<run_id> in the lab)."
}

resource "windows_certificate" "target" {
  store_location  = "LocalMachine"
  store_name      = "My"
  certificate_pem = file("${path.module}/cert-target.pem")
}

resource "windows_certificate" "survivor" {
  store_location  = "LocalMachine"
  store_name      = "My"
  certificate_pem = file("${path.module}/cert-survivor.pem")
}
