# regress-F10: a create timeout that expires while the SSH handshake is in
# flight must be classified as a timeout, deterministically.
#
# The shipped config uses timeouts.create = "1ms" with
# restore_on_destroy = true, so Create's first remote call is the
# pre-existing snapshot Read (internal/provider/resource_windows_pagefile.go
# Create), which dials SSH under the 1ms context.
#
# Pre-fix (run 2612201206, commit 8114663): the same apply intermittently
# exits 1 with "Error reading pre-existing windows_pagefile state [unknown]"
# and Cause "winclient: ssh handshake: ssh: handshake failed: write tcp ...
# i/o timeout" (Kind: unknown) instead of the timeout diagnostic.
# Observed 2 of 4 attempts (the run's step1 apply, plus 1 of 3 triage-repro
# applies); the other attempts correctly showed Kind: timeout. Exit code,
# no-write and recovery were correct in every attempt — only the diagnostic
# classification raced (socket deadline set to the ctx deadline in
# internal/winclient/client.go dial, lines 702-706; ctx.Err() sampled at
# line 727; envelope classification in internal/winclient/envelope.go).
#
# Post-fix contract (asserted exactly, not weakened to "any error"):
# every tiny-timeout apply exits 1, the log contains
#   operation "read" timed out or was cancelled
# and
#   [timeout] ... Kind: timeout
# and never the plain-handshake Kind: unknown form; the host pending
# configuration is untouched (probe in README). Recovery phase: edit
# timeouts.create to "10m", apply/converge/plan-empty/destroy (README).
#
# NEVER reboot 203; assert pending state only.
variable "name_prefix" {
  description = "Prefix for test objects (unused: windows_pagefile is a singleton, nothing is provisioned)."
  type        = string
  default     = "tfacc"
}

resource "windows_pagefile" "this" {
  automatic_managed  = false
  restore_on_destroy = true

  volumes = [
    {
      drive_letter    = "C:"
      initial_size_mb = 800
      maximum_size_mb = 1600
    },
  ]

  timeouts = {
    create = "1ms"
    read   = "10m"
    update = "10m"
    delete = "10m"
  }
}
