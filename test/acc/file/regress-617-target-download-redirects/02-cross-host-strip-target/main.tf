# S2 (#617 C4): cross-host redirect STRIPS configured headers (target mode).
# originA /start-cross answers 302 -> http://lab201:18172/final: the
# hostname changes (172.18.122.201 -> lab201, same physical LAB 201), so
# the manual redirect loop must NOT replay X-Api-Key to origin B. Proof
# is server-side: requests.jsonl must show the 18172 /final request
# WITHOUT the header (see scenarios.yaml log assertions).
resource "windows_file" "payload" {
  path              = "C:\\tfacc-2612282230-s2\\payload.txt"
  source_url        = "http://172.18.122.201:18171/start-cross"
  source_url_sha256 = "485ecdcc63c6c1ad6e0379a9f8e187d76d2c10250a4429edb975cc329e5debb7"
  source_url_headers = {
    "X-Api-Key" = "dummy617token"
  }
  download_on    = "target"
  create_parents = true
  overwrite      = true
}
