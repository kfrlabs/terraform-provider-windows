# regress-F01 : creation sur disque plein -> Kind `insufficient_space`.
# Disque 1 (data, 20 Go GPT) resolu par data source (pas d'UniqueId en dur).
# `use_maximum_size` contourne volontairement la sonde pre-creation :
# c'est la voie qui expose le message reel de New-Partition au
# Classify-Partition (F01). Ne reference jamais le disque 0 ni E:.
data "windows_disk" "target" {
  number = 1 # disque data secondaire ; le disque 0 (systeme, C:) n'est jamais reference
}

resource "windows_partition" "t" {
  disk_unique_id   = data.windows_disk.target.id
  use_maximum_size = true
  drive_letter     = var.drive_letter
  gpt_type         = "basic_data"
}
