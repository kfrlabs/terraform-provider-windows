# Import an existing module by its bare name (AllUsers scope).
# Format: <name>
# A module installed only for the current user, or an inbox module under
# $PSHOME, is reported not found on the following read.
terraform import windows_powershell_module.pswindowsupdate PSWindowsUpdate
