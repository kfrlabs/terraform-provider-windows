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

variable "name_prefix" {
  description = "Prefix for test objects (unused: BCP-47 tags cannot carry the tfacc prefix)."
  type        = string
  default     = "tfacc"
}

# Regression for F05: external regional-format drift must be detected and reconciled.
# en-US is pre-installed on 203, so apply needs no FoD payload and is deterministic.
resource "windows_language_pack" "regress" {
  language        = "en-US"
  regional_format = "fr-FR"
}
