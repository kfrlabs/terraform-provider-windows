#!/usr/bin/env sh
# Import an existing windows_ad_organizational_unit by objectGUID or
# distinguished name. After a successful import the resource ID is
# always the objectGUID as an unbraced lowercase GUID string, stable
# across renames and moves.

# By objectGUID (most stable: immune to renames and moves; braced form accepted)
terraform import windows_ad_organizational_unit.sales 3f6d2b8a-9c4e-4a1b-8d2f-5e6a7b8c9d0e

# By distinguished name
terraform import windows_ad_organizational_unit.sales "OU=Sales,OU=People,DC=example,DC=com"
