# regress-F04 : echec d'assignation de lettre -> partition orpheline (pas de rollback).
# Disque 1 (data, 20 Go GPT) resolu par data source (pas d'UniqueId en dur).
# La lettre DOIT etre prise sur 203 (defaut E:, volume TFDATA vivant) :
# New-Partition reussit sans lettre puis Set-Partition -NewDriveLetter
# echoue. Ne reference jamais le disque 0 ; ne JAMAIS importer E:.
data "windows_disk" "target" {
  number = 1 # disque data secondaire ; le disque 0 (systeme, C:) n'est jamais reference
}

resource "windows_partition" "t" {
  disk_unique_id = data.windows_disk.target.id
  size_bytes     = 335544320 # 320 MiB, dans les ~2 Gio liberes par le shrink garde
  drive_letter   = var.drive_letter
  gpt_type       = "basic_data"
}
