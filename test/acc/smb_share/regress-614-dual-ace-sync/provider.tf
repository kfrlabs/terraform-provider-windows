terraform {
  required_providers {
    windows = { source = "kfrlabs/windows" }
  }
}

# Lab copy: set host/host_key to the actual target (evidence-614.yaml
# was gathered on LAB 202). Do not relax host-key verification.
provider "windows" {
  host             = "172.18.122.202"
  port             = 22
  username         = "adminlocalecritel"
  private_key_path = "C:/Users/adminlocalecritel/.ssh/id_lab203_rsa"
  host_key         = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDjxsJzTxGj3zBAAjuTnft29zV1kPi9oJeVsepMRwlRl"
}
