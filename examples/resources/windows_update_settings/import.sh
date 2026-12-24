# Import the live client-side Windows Update configuration of the target
# Windows host. The configuration is a singleton managed via the
# WindowsUpdate.admx policy registry keys, so the import ID must be the
# fixed marker "windows_update_settings" exactly.
terraform import windows_update_settings.this windows_update_settings
