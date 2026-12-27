#!/usr/bin/env sh
# Import an existing windows_ad_user by objectGUID, distinguished name,
# or sAMAccountName. After a successful import the resource ID is always
# the objectGUID as an unbraced lowercase GUID string, stable across
# renames and moves. password_wo and password_wo_version start null:
# set password_wo together with a fresh password_wo_version in HCL
# before the next apply.

# By objectGUID (most stable: immune to renames and moves; braced form accepted)
terraform import windows_ad_user.jdoe 3f6d2b8a-9c4e-4a1b-8d2f-5e6a7b8c9d0e

# By distinguished name
terraform import windows_ad_user.jdoe "CN=Jane Doe,OU=People,DC=example,DC=com"

# By sAMAccountName
terraform import windows_ad_user.jdoe jdoe
