# regress-F04: wo_version without any password must fail CLOSED AT PLAN.
# No secret involved: neither service_password nor service_password_wo is set.
# Post-fix: plan exits 1 with "service_password_wo_version is set but no
# password supplied". Nothing is ever created on 203.
variable "name_prefix" {
  type    = string
  default = "tfacc-f04"
}

resource "windows_service" "failclosed" {
  name                        = "${var.name_prefix}-fc"
  binary_path                 = "C:\\Windows\\System32\\cmd.exe"
  start_type                  = "Manual"
  service_account             = "TESTLAB\\svc-dummy"
  service_password_wo_version = 1
}
