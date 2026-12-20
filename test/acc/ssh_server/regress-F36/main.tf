# regress-F36: hostile match criteria/directive values must terminate
# LOUDLY and bounded (post-fix: candidate sshd -t validation timeout
# 30s -> invalid_config, live config untouched, no orphan processes).
# Regressed @cd8ea02: this exact shape hung Create >600s (lab ceiling
# kill, exit -9) — the candidate `sshd -t -f` invocation blocked
# forever at ~0 CPU and orphaned a remote pwsh + sshd -t pair.
# Seed: RUN 2612200339 scenario 05-adversarial-inject-criteria step1
# (the payload that hung), run-id parameterized via var.run_id.
# All payloads target a nonexistent principal / inert %TEMP% files.
variable "run_id" {
  type    = string
  default = "2612200339"
}

resource "windows_ssh_server" "this" {
  port                    = 22
  password_authentication = true
  pubkey_authentication   = true
  permit_empty_passwords  = false
  strict_modes            = true
  service_startup         = "Automatic"
  service_state           = "running"
  firewall_enabled        = true

  extra_config_lines = [
    "# tfacc-${var.run_id}-F36 $(New-Item -ItemType File -Force -Path $env:TEMP\\tfacc-${var.run_id}-05-pwned-extra.txt) `; 'sq' \"dq\" $env:OS $(whoami)",
    "AllowAgentForwarding no",
  ]

  match_blocks = [
    {
      criteria = "User tfacc'$(New-Item$${env:TEMP}\\tfacc-${var.run_id}-05-pwned-crit.txt)"
      directives = {
        authorized_keys_file = "$(New-Item -ItemType File -Force -Path $env:TEMP\\tfacc-${var.run_id}-05-pwned-ak.txt) .ssh/authorized_keys"
        accept_env           = "tfacc$(whoami)"
        log_level            = "ERROR"
      }
    },
  ]
}
