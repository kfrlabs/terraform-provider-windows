# regress-F08 : mbr_type sur disque GPT -> Kind `unknown` (garde de style).
# Disque 1 (data, 20 Go GPT) resolu par data source (pas d'UniqueId en dur).
# Le garde de style (psPartitionCreateBody) s'execute AVANT la sonde
# d'espace et avant New-Partition : aucun shrink requis, aucune ecriture
# possible meme sur disque plein. Ne reference jamais le disque 0 ni E:.
data "windows_disk" "target" {
  number = 1 # disque data secondaire ; le disque 0 (systeme, C:) n'est jamais reference
}

resource "windows_partition" "t" {
  disk_unique_id = data.windows_disk.target.id
  size_bytes     = 1048576 # 1 MiB
  drive_letter   = var.drive_letter
  mbr_type       = "0x07"
}
