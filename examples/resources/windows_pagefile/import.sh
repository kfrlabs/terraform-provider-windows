# Import the live pending pagefile configuration of the target Windows host.
# The pagefile configuration is a singleton, so any non-empty import ID is
# accepted and ignored: the live pending configuration is adopted and becomes
# the snapshot for a later restore_on_destroy.
terraform import windows_pagefile.this current
