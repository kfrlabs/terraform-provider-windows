# Regression scenario for F02 : l'import d'un ID dont le prefixe a des host
# bits (`TEST|203.0.113.7/24|0.0.0.0`) doit etre REJETE avec
# "Invalid import ID", comme le plan rejette les host bits pour
# `destination_prefix`, au lieu de normaliser silencieusement via Masked()
# puis d'echouer avec "Persistent route not found".
#
# L'ID incrimine passe sur la ligne de commande `terraform import`, jamais
# dans ce fichier. La ressource cible utilise 203.0.113.82/32 sur TEST
# (TEST-NET-1, hors plages du cycle 2612071735). Aucun secret.
variable "name_prefix" {
  type    = string
  default = "tfacc-f02"
}

resource "windows_net_route" "test" {
  interface_alias    = "TEST"
  destination_prefix = "203.0.113.82/32"
  next_hop           = "0.0.0.0"
  route_metric       = 400
}
