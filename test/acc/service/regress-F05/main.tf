# regress-F05: wo_version plan guard must not false-positive on WO-configured
# shapes, and Conflicting must still fire when both passwords are set.
# Plan-only: nothing is ever created on 203, no secret in any file.
# Shape A (default, this file): wo + version=1 alone on a custom account is a
# LEGITIMATE rotation config -> plan must NOT mention "no password supplied".
# (Pre-fix: F04 false positive blocks the plan.)
# Shape B: uncomment both password lines -> plan must fail ONLY with the
# Conflicting diagnostic ("cannot be configured together", TPF wording), NOT
# with "no password supplied". (Pre-fix: F04-only, Conflicting suppressed.)
variable "name_prefix" {
  type    = string
  default = "tfacc-f05"
}

variable "svc_pw_wo" {
  type      = string
  sensitive = true
  # No default: feed via env TF_VAR_svc_pw_wo (never commit a secret).
}

resource "windows_service" "wook" {
  name                        = "${var.name_prefix}-wook"
  binary_path                 = "C:\\Windows\\System32\\cmd.exe"
  start_type                  = "Manual"
  service_account             = "TESTLAB\\svc-dummy"
  service_password_wo         = var.svc_pw_wo
  service_password_wo_version = 1
  # Shape B: also set the legacy password to assert Conflicting still fires:
  # service_password = var.svc_pw_wo
}
