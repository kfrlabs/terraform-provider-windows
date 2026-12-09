# regress-F07 : partition SANS lettre -> `drive_letter` "\x00" au lieu de null.
# Disque 1 (data, 20 Go GPT) resolu par data source (pas d'UniqueId en dur).
# Create sans lettre (exit 0) puis show/plan : le refresh d'une partition
# sans lettre expose "\x00" (NUL) au lieu de null, et une partition masquee
# expose access_paths[0] == "" (entree vide). Ne reference jamais le
# disque 0 ni E:.
data "windows_disk" "target" {
  number = 1 # disque data secondaire ; le disque 0 (systeme, C:) n'est jamais reference
}

resource "windows_partition" "t" {
  disk_unique_id = data.windows_disk.target.id
  size_bytes     = 335544320 # 320 MiB, dans les ~2 Gio liberes par le shrink garde
  gpt_type       = "basic_data"
}
