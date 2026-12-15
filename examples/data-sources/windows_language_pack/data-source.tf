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

# Look up the installed French language pack state.
data "windows_language_pack" "example" {
  language = "fr-FR"
}

output "language_pack_info" {
  value = data.windows_language_pack.example
}
