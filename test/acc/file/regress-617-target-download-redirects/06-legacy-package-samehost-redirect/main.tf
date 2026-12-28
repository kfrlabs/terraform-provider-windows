# S6 (#617 C4, legacy same-host sub-claim): windows_legacy_package (exe)
# installer download that redirects SAME-HOST still succeeds end-to-end.
# originA /setup-same.exe answers 302 with a RELATIVE Location
# ("/setup.exe"), resolving to http://172.18.122.201:18171/setup.exe -
# numeric IP host and port 18171 on both hops, no hosts entry involved,
# no headers (windows_legacy_package has no headers attribute; the
# shared psInvokeDownload manual loop follows the relative redirect).
#
# Mirrors S4 (04-legacy-package-redirect) exactly except identity: the
# tiny setup.exe is argument-parameterized (/name=, /dir=; defaults are
# the S4 identity), S6 passes its distinct identity via install_args,
# and uninstall_command carries the same pair so destroy targets the
# same dir/key. The exe self-registers under HKLM Uninstall as
# "tfacc-2612282230-legacy-same", copies itself to
# C:\tfacc-2612282230-legacy-same\setup.exe, and writes installed.txt
# there ("tfacc-2612282230-legacy-same-installed").
#
# The source path ends in .exe on purpose: the provider derives the
# downloaded TEMP file name from the source_url path
# (lpCreateBody: GetFileName(AbsolutePath)), and Start-Process needs the
# .exe suffix on that TEMP copy.
#
# checksum placeholder: setup.exe is generated ON LAB 201 by
# servers/gen-setup-exe.ps1 (Add-Type output is not byte-deterministic,
# and the generator changed for S6 parameterization). The runner MUST
# regenerate setup.exe with the current generator, recompute its
# SHA-256 at run time (Get-FileHash on LAB_DIR\servers\setup.exe or
# setup.exe.sha256.txt - never the old S4-recorded hash blindly), and
# substitute __SETUP_EXE_SHA256__ below on the UPLOADED copy before
# apply (see scenarios.yaml runner_setup steps 2/4). An exe built by
# the pre-S6 generator ignores /name=/dir= and would register the S4
# identity, failing this scenario's exact read-back loudly.
resource "windows_legacy_package" "setup" {
  name                 = "tfacc-2612282230-legacy-same"
  installer_type       = "exe"
  source_url           = "http://172.18.122.201:18171/setup-same.exe"
  checksum             = "sha256:__SETUP_EXE_SHA256__"
  display_name_pattern = "tfacc-2612282230-legacy-same"
  display_name_match   = "exact"
  install_args         = ["/name=tfacc-2612282230-legacy-same", "/dir=C:\\tfacc-2612282230-legacy-same"]
  uninstall_command    = "\"C:\\tfacc-2612282230-legacy-same\\setup.exe\" /uninstall /name=tfacc-2612282230-legacy-same /dir=C:\\tfacc-2612282230-legacy-same"
  valid_exit_codes     = [0]
  timeout_seconds      = 120
}
