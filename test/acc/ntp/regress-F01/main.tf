# Regression F01 : un seul peer suffit, flags majuscule 0X1.
# Fix retenu (validateur minuscules strictes) : plan/apply exit 1 avec une
# erreur plan-time propre ("must be hex 0x1-0xF"), jamais de crash
# "Provider produced invalid plan". Hote intouche (rejet avant tout appel SSH).
variable "peer_prefix" {
  type        = string
  default     = "tfacc"
  description = "Prefixe des peers NTP crees par ce scenario."
}

resource "windows_ntp" "this" {
  type = "NTP"

  servers = [
    { address = "${var.peer_prefix}-regress-f01.example.com", flags = "0X1" },
  ]

  special_poll_interval_seconds = 7200
  resync_on_apply               = false
  restore_on_destroy            = true
}
