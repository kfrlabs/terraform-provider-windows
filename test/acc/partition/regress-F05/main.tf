# regress-F05 : drift suppression de lettre -> reassign OK serveur mais
# `inconsistent result` sur access_paths.
# Disque 1 (data, 20 Go GPT) resolu par data source (pas d'UniqueId en dur).
# Sequence : create (exit 0) -> Remove-PartitionAccessPath hors Terraform ->
# plan (reassign proposee) -> apply (exit 1 tant que F05 open) -> plan
# (exit 0, converge) -> destroy. Ne reference jamais le disque 0 ni E:.
data "windows_disk" "target" {
  number = 1 # disque data secondaire ; le disque 0 (systeme, C:) n'est jamais reference
}

resource "windows_partition" "t" {
  disk_unique_id = data.windows_disk.target.id
  size_bytes     = 335544320 # 320 MiB, dans les ~2 Gio liberes par le shrink garde
  drive_letter   = var.drive_letter
  gpt_type       = "basic_data"
}
