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

# Read the live state of a machine-scope environment variable through the
# inbox Environment DSC resource (Test/Get, never Set).
data "windows_dsc_resource" "example" {
  module_name   = "PSDesiredStateConfiguration"
  resource_name = "Environment"

  properties = {
    Ensure = "Present"
    Name   = "FOO"
    Value  = "bar"
  }
}

output "dsc_resource_info" {
  value = data.windows_dsc_resource.example
}
