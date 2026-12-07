# Regression scenario for F01 : une orthographe non canonique de
# `destination_prefix` (espaces autour, ex. "  203.0.113.80/32  ") doit etre
# REJETEE AU PLAN avec un diagnostic explicite nommant la forme canonique
# ("203.0.113.80/32"), au lieu d'echouer avec
# "Provider produced inconsistent result after apply" apres destruction de
# l'ancienne route.
#
# Adresse : 203.0.113.80/32 sur TEST (TEST-NET-1, hors plages du cycle
# 2612071735 : .10, .11, .20, .30-.33, .40, .50, .60, .70, .71, .99).
# Aucun secret.
variable "name_prefix" {
  type    = string
  default = "tfacc-f01"
}

resource "windows_net_route" "test" {
  interface_alias    = "TEST"
  destination_prefix = "  203.0.113.80/32  "
  next_hop           = "0.0.0.0"
  route_metric       = 256
}
