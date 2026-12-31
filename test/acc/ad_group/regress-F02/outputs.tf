output "group_id" { value = windows_ad_group.test.id }
output "group_sid" { value = windows_ad_group.test.sid }
output "group_managed_by" { value = windows_ad_group.test.managed_by }
output "manager_sam_account_name" { value = windows_ad_user.manager.sam_account_name }
output "manager_distinguished_name" { value = windows_ad_user.manager.distinguished_name }
