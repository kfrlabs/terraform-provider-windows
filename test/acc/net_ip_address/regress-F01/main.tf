# Regression scenario for F01 (contrat B+) : une orthographe non canonique
# de `ip_address` (espaces autour, ex. "  192.0.2.54  ") doit etre REJETEE
# AU PLAN avec un diagnostic explicite nommant la forme canonique
# ("192.0.2.54"), au lieu d'echouer avec
# "Provider produced inconsistent result after apply".
#
# Adresse : 192.0.2.54/24 sur TEST (TEST-NET-1, hors plages des cycles
# inputs/negative : .50-.53, .60, .70, .71, .80). Aucun secret.
variable "name_prefix" {
  type    = string
  default = "tfacc-f01"
}

resource "windows_net_ip_address" "t" {
  interface_alias = "TEST"
  ip_address      = "  192.0.2.54  "
  prefix_length   = 24
}
