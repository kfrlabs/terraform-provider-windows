terraform {
  required_providers {
    windows = { source = "kfrlabs/windows" }
  }
}

# Lab copy: set host to the actual target (LAB 203 for run 2612311507).
# Do not relax host-key verification — pin the target's key or use
# known_hosts via the provider defaults of the lab run folder.
provider "windows" {
  host             = "172.18.122.203"
  port             = 22
  username         = "adminlocalecritel"
  private_key_path = "C:/Users/adminlocalecritel/.ssh/id_lab203_rsa"
}
