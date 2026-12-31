#!/usr/bin/env sh
# Import an existing windows_ad_group_membership by objectGUID, distinguished
# name, sAMAccountName or SID of the managed group. After a successful import
# the resource ID is always the group objectGUID as an unbraced lowercase GUID
# string, and members are the group's observed member DNs — review the
# planned changes before applying.
#
# Creating the resource for a group that already has members fails with a
# group_not_empty error, so import is the way to bring an existing membership
# under management.

# By objectGUID (most stable: immune to renames and moves; braced form accepted)
terraform import windows_ad_group_membership.app_admins 3f6d2b8a-9c4e-4a1b-8d2f-5e6a7b8c9d0e

# By distinguished name
terraform import windows_ad_group_membership.app_admins "CN=AppAdmins,OU=Groups,DC=example,DC=com"

# By sAMAccountName
terraform import windows_ad_group_membership.app_admins appadmins

# By SID
terraform import windows_ad_group_membership.app_admins "S-1-5-21-111-222-333-1109"
