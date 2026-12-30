# Regression scenario for finding F01 (#623, run 2612290500): a pre-existing
# <log_path>.out sibling must trip the log-ownership guard before the installer runs.
# See README.md in this directory for setup/verify steps and the expected outcome.
locals {
  name       = "${var.run_tag}-s02"
  dir        = var.work_dir_on_target
  marker     = "${local.dir}\\install-marker.txt"
  log_path   = "${local.dir}\\install.log"
  reg_key    = "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\${local.name}"
  ps_exe     = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
  install_ps = "$ErrorActionPreference='Stop'; Set-Content -LiteralPath '${local.marker}' -Value '${local.name}-v1-installed' -NoNewline; Write-Output '${local.name}-v1-installed-stdout'; New-Item -Path '${local.reg_key}' -Force | Out-Null; New-ItemProperty -Path '${local.reg_key}' -Name 'DisplayName' -Value '${local.name}' -PropertyType String -Force | Out-Null; New-ItemProperty -Path '${local.reg_key}' -Name 'DisplayVersion' -Value '1.0.0' -PropertyType String -Force | Out-Null; New-ItemProperty -Path '${local.reg_key}' -Name 'Publisher' -Value '${var.run_tag}' -PropertyType String -Force | Out-Null; New-ItemProperty -Path '${local.reg_key}' -Name 'InstallDate' -Value '20261229' -PropertyType String -Force | Out-Null; New-ItemProperty -Path '${local.reg_key}' -Name 'UninstallString' -Value '${local.ps_exe}' -PropertyType String -Force | Out-Null"
}

resource "windows_legacy_package" "main" {
  name                 = local.name
  installer_type       = "exe"
  source_path          = local.ps_exe
  display_name_pattern = local.name
  display_name_match   = "exact"

  install_args = [
    "-NoProfile",
    "-NonInteractive",
    "-Command",
    local.install_ps,
  ]

  uninstall_command = local.ps_exe
  uninstall_args = [
    "-NoProfile",
    "-NonInteractive",
    "-Command",
    "$ErrorActionPreference='Stop'; Set-Content -LiteralPath '${local.dir}\\uninstall-marker.txt' -Value '${local.name}-uninstalled' -NoNewline; Remove-Item -Path '${local.reg_key}' -Recurse -Force",
  ]

  working_directory = local.dir
  timeout_seconds   = 120
  log_path          = local.log_path
  keep_log          = false
}
