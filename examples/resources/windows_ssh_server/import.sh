# windows_ssh_server is a singleton: the only valid import ID is the fixed
# string "sshd" (e.g. terraform import windows_ssh_server.this sshd).
terraform import windows_ssh_server.this sshd
