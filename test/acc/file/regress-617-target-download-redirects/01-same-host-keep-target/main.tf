# S1 (#617 C4): same-host redirect KEEPS configured headers (target mode).
# originA /start answers 302 -> http://172.18.122.201:18171/final (same
# hostname as the source URL), so the manual redirect loop in
# psInvokeDownload must replay source_url_headers on the /final request.
# SHA-256 below is for the exact ASCII payload "payload-617\n" (12 bytes)
# served by the origin servers (see scenarios.yaml payload section).
resource "windows_file" "payload" {
  path              = "C:\\tfacc-2612282230-s1\\payload.txt"
  source_url        = "http://172.18.122.201:18171/start"
  source_url_sha256 = "485ecdcc63c6c1ad6e0379a9f8e187d76d2c10250a4429edb975cc329e5debb7"
  source_url_headers = {
    "X-Api-Key" = "dummy617token"
  }
  download_on    = "target"
  create_parents = true
  overwrite      = true
}
