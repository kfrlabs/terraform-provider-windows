# regress-F13: WO password via variable (unknown at plan) must not trip the
# F04 fail-closed guard; wo_version with NO password must still fail closed.
# Plan-only: nothing is ever created on 203, no secret in any file.
# Shape A (default, this file): wo + version on a custom account with the
# password fed ONLY via TF_VAR_svc_pw_wo is a LEGITIMATE rotation config ->
# plan must show 1-to-add with NO "no password supplied" diagnostic.
# (Pre-fix F13: plan exits 1 with the fail-closed false positive.)
# Shape B (true positive, must stay red): move this file aside and plan
# shape-b.tf.example renamed to .tf (no password set) -> plan must exit 1
# with "service_password_wo_version is set but no password supplied".
variable "name_prefix" {
  type    = string
  default = "tfacc-f13"
}

variable "svc_pw_wo" {
  type      = string
  sensitive = true
  # No default: feed via env TF_VAR_svc_pw_wo (never commit a secret).
}

resource "windows_service" "wo" {
  name                        = "${var.name_prefix}-wo"
  binary_path                 = "C:\\Windows\\System32\\cmd.exe"
  start_type                  = "Manual"
  service_account             = "TESTLAB\\svc-dummy"
  service_password_wo         = var.svc_pw_wo
  service_password_wo_version = 7
}
