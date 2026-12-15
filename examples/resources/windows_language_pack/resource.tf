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

# Minimal example: install the French language pack via Features on Demand.
resource "windows_language_pack" "fr" {
  language = "fr-FR"
}

# Full example: install the Japanese pack with system/user UI language,
# an input method, regional format, and optional handwriting support.
resource "windows_language_pack" "ja" {
  language                  = "ja-JP"
  set_as_system_ui_language = true
  set_as_user_ui_language   = true
  add_input_method          = true
  input_method              = "ja-JP-MS-IME"
  regional_format           = "ja-JP"
  install_handwriting       = true
}

# DISM .cab example: install from a local cabinet when the FoD payload
# is unavailable (no Windows Update / FoD ISO access).
resource "windows_language_pack" "de" {
  language               = "de-DE"
  install_via_capability = false
  source                 = "D:\\LangPacks\\de-DE.cab"
}
