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

# Read the observed state of an HTTP binding (read-only, no lifecycle).
data "windows_iis_binding" "example" {
  site_name           = "Default Web Site"
  binding_information = "*:80:example.com"
}

output "iis_binding_info" {
  value = data.windows_iis_binding.example
}
