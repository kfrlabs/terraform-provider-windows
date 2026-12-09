# regress-F03 : offset explicite au-dela du disque -> Kind `unknown`.
# Disque 1 (data, 20 Go GPT) resolu par data source (pas d'UniqueId en dur).
# La sonde d'espace libre passe (~2 Gio liberes couvrent 320 Mio) puis
# New-Partition refuse l'offset : le refus est legitime, le Kind `unknown`
# est le bug. Ne reference jamais le disque 0 ni E:.
data "windows_disk" "target" {
  number = 1 # disque data secondaire ; le disque 0 (systeme, C:) n'est jamais reference
}

resource "windows_partition" "t" {
  disk_unique_id = data.windows_disk.target.id
  size_bytes     = 335544320 # 320 MiB
  offset_bytes   = 32212254720 # 30 GiB : au-dela du disque 1 (20 Gio)
  drive_letter   = var.drive_letter
  gpt_type       = "basic_data"
}
