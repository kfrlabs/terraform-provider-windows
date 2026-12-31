#!/usr/bin/env sh
# Import an existing windows_ad_group by objectGUID, distinguished name,
# sAMAccountName or SID. After a successful import the resource ID is always
# the objectGUID as an unbraced lowercase GUID string, stable across
# renames and moves.

# By objectGUID (most stable: immune to renames and moves; braced form accepted)
terraform import windows_ad_group.developers 3f6d2b8a-9c4e-4a1b-8d2f-5e6a7b8c9d0e

# By distinguished name
terraform import windows_ad_group.developers "CN=Developers,OU=Groups,DC=example,DC=com"

# By sAMAccountName
terraform import windows_ad_group.developers developers

# By SID
terraform import windows_ad_group.developers "S-1-5-21-111-222-333-1109"
