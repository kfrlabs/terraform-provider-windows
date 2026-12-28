# S4 (#617 C4): windows_legacy_package installer download that redirects
# CROSS-HOST (originA /setup-start.exe -> 302 -> http://lab201:18172/setup.exe)
# still succeeds end-to-end (install, registry read-back, idempotent plan,
# destroy via uninstall_command). windows_legacy_package has no headers
# attribute; psInvokeDownload is shared with windows_file, so the manual
# redirect loop must not break header-less installer downloads.
#
# The source path ends in .exe on purpose: the provider derives the
# downloaded TEMP file name from the source_url path
# (lpCreateBody: GetFileName(AbsolutePath)), and Start-Process needs the
# .exe suffix on that TEMP copy.
#
# checksum placeholder: the tiny setup.exe is generated ON LAB 201 by
# servers/gen-setup-exe.ps1 (Add-Type output is not byte-deterministic).
# The runner substitutes __SETUP_EXE_SHA256__ below with the hex from
# LAB_DIR\servers\setup.exe.sha256.txt on the UPLOADED copy before apply
# (see scenarios.yaml runner_setup step 4 / substitute_checksum step).
# The exe self-registers under HKLM Uninstall as
# "tfacc-2612282230-legacy" and copies itself to
# C:\tfacc-2612282230-legacy\setup.exe, which is the fixed path
# uninstall_command references at destroy time.
resource "windows_legacy_package" "setup" {
  name                 = "tfacc-2612282230-legacy"
  installer_type       = "exe"
  source_url           = "http://172.18.122.201:18171/setup-start.exe"
  checksum             = "sha256:__SETUP_EXE_SHA256__"
  display_name_pattern = "tfacc-2612282230-legacy"
  display_name_match   = "exact"
  uninstall_command    = "\"C:\\tfacc-2612282230-legacy\\setup.exe\" /uninstall"
  valid_exit_codes     = [0]
  timeout_seconds      = 120
}
