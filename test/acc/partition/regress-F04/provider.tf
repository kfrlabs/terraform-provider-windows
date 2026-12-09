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

# ATTENTION : le declencheur de F04 est une lettre DEJA PRISE sur 203.
# Defaut E: (volume TFDATA vivant). Ne changer que si E: n'existe plus,
# et uniquement vers une autre lettre prise (jamais C:, jamais une lettre
# de test libre : la creation reussirait et le destroy la retirerait).
variable "drive_letter" {
  type    = string
  default = "E"
}
