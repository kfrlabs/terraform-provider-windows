terraform {
  required_providers {
    windows = { source = "kfrlabs/windows" }
  }
}

variable "run_tag" {
  type        = string
  description = "Parameterizable tfacc-<run_id> prefix, e.g. tfacc-2612290500."
  default     = "tfacc-2612290500"
}

variable "target_host" {
  type        = string
  description = "Windows target host (LAB 202 for the #623 rerun; LAB 203 per acc-lab.md default)."
  default     = "172.18.122.202"
}

variable "ssh_private_key_path" {
  type        = string
  description = "Private key path on the Terraform controller (LAB 201). No key material in this file."
  default     = "C:/Users/adminlocalecritel/.ssh/id_lab203_rsa"
}

variable "ssh_username" {
  type        = string
  default     = "adminlocalecritel"
}

variable "work_dir_on_target" {
  type        = string
  description = "Run-scoped scenario directory ON THE TARGET host. Must be a disposable folder created for this regression run only; never a pre-existing/system/user path."
  default     = "C:\\Users\\adminlocalecritel\\AppData\\Local\\Temp\\tfacc-2612290500\\s02"
}

provider "windows" {
  host             = var.target_host
  port             = 22
  username         = var.ssh_username
  private_key_path = var.ssh_private_key_path
}
