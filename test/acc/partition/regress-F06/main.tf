# regress-F06 : drift lettre+hidden -> correction partielle (lettre non reappliquee).
# Disque 1 (data, 20 Go GPT) resolu par data source (pas d'UniqueId en dur).
# Sequence : create (exit 0) -> Set-Partition I->J + IsHidden true hors
# Terraform -> plan (correction proposee) -> apply (exit 1 tant que F06
# open : hidden corrige MAIS lettre restee J) -> plan (diff perpetuel
# J->I) -> destroy. Ne reference jamais le disque 0 ni E:.
data "windows_disk" "target" {
  number = 1 # disque data secondaire ; le disque 0 (systeme, C:) n'est jamais reference
}

resource "windows_partition" "t" {
  disk_unique_id = data.windows_disk.target.id
  size_bytes     = 335544320 # 320 MiB, dans les ~2 Gio liberes par le shrink garde
  drive_letter   = var.drive_letter
  gpt_type       = "basic_data"
  is_hidden      = false
}
