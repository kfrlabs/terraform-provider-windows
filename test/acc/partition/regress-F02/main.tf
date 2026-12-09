# regress-F02 : create 256 MiB in space freed by a guarded E: shrink.
# Disque 1 (data, 20 Go GPT) resolu par data source (pas d'UniqueId en dur).
# Ne reference jamais le disque 0 ni E: (E: n'est reduite qu'en externe,
# jamais geree par Terraform). Lettre parametrable via `drive_letter`.
data "windows_disk" "target" {
  number = 1 # disque data secondaire ; le disque 0 (systeme, C:) n'est jamais reference
}

resource "windows_partition" "t" {
  disk_unique_id = data.windows_disk.target.id
  size_bytes     = 268435456 # 256 Mio, largement dans les ~2 Gio liberes par le shrink garde
  drive_letter   = var.drive_letter
  gpt_type       = "basic_data"
}
