terraform {
  required_providers {
    windows = {
      source  = "kfrlabs/windows"
      version = "~> 0.8"
    }
  }
}

# Recommended: public-key authentication, with the server's identity verified
# against the local known_hosts file (the default).
provider "windows" {
  host             = var.windows_host
  username         = var.windows_username
  private_key_path = "~/.ssh/id_ed25519"
}

# In CI or Terraform Cloud there is usually no known_hosts file, so pin the
# server key directly. Obtain it with `ssh-keyscan <host>` and verify the
# fingerprint out of band before trusting it.
provider "windows" {
  alias = "ci"

  host        = var.windows_host
  username    = var.windows_username
  private_key = var.windows_private_key
  host_key    = var.windows_host_key # "ssh-ed25519 AAAAC3Nz..."
}

# Password authentication remains supported, and host verification still
# applies. Prefer keys where the target allows it.
provider "windows" {
  alias = "password"

  host             = var.windows_host
  username         = var.windows_username
  password         = var.windows_password
  known_hosts_path = "/etc/ssh/known_hosts"
}

# Active Directory second hop (ADR-0015): needed by the windows_ad_*
# resources whenever the SSH target is a member server rather than a
# domain controller, because a public-key SSH session carries no
# network credentials. The target also needs the RSAT-AD-PowerShell
# module. The password is sent on stdin only, never stored in state.
provider "windows" {
  alias = "ad"

  host             = var.windows_host
  username         = var.windows_username
  private_key_path = "~/.ssh/id_ed25519"

  active_directory {
    server   = "dc01.example.test"
    username = "EXAMPLE\\svc-terraform"
    password = var.windows_ad_password
  }
}
