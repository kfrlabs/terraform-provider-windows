terraform {
  required_providers {
    windows = {
      source  = "kfrlabs/windows"
      version = "~> 0.1"
    }
  }
}

provider "windows" {
  host     = var.windows_host
  username = var.windows_username
  password = var.windows_password
}

# Look up a partition by its GUID without managing it.
data "windows_partition" "example" {
  disk_unique_id = "SCSI\\DISK&VEN_MSFT&PROD_VIRTUAL_DISK&REV_1.0"
  guid           = "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"
}

output "partition_info" {
  value = data.windows_partition.example
}
