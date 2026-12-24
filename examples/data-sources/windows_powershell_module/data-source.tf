terraform {
  required_providers {
    windows = {
      source  = "kfrlabs/windows"
      version = "~> 0.1"
    }
  }
}

provider "windows" {
  host     = var.windows_host
  username = var.windows_username
  password = var.windows_password
}

# Look up the observed AllUsers-scope state of the Pester module without
# managing it. Set `version` to require an exact pinned version; when it is
# unset, the highest installed AllUsers version is reported.
data "windows_powershell_module" "example" {
  name = "Pester"
}

output "powershell_module_info" {
  value = data.windows_powershell_module.example
}
