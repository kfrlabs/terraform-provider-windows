terraform {
  required_providers {
    windows = { source = "kfrlabs/windows" }
  }
}

provider "windows" {
  host             = "172.18.122.203"
  port             = 22
  username         = "adminlocalecritel"
  private_key_path = "C:/Users/adminlocalecritel/.ssh/id_lab203_rsa"
}

variable "drive_letter" {
  type    = string
  default = "I"
}

# Lettre de drift externe (doit etre libre sur 203, constate cycle 3 : J).
# Le drift est applique HORS Terraform (Set-Partition manuel, voir README).
variable "drift_letter" {
  type    = string
  default = "J"
}
