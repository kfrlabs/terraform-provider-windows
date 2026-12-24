# windows_powershell_profile is imported by composite ID
# "<edition>:<profile_type>" — the profile path is resolved host-side, so
# the ID stays stable across host-side path changes.
#
# Profiles under 1 MiB have their content read back during the import, so
# the first plan is clean when your configuration matches what is already
# on the host. Above 1 MiB the content attribute stays empty (with a
# warning) and the first apply rewrites the file.
terraform import windows_powershell_profile.machine_wide 'pwsh:all_users_all_hosts'
