# Regress F19 — protocol="HTTP" must be accepted and canonicalised to http

Steps:
1. `terraform init`, `terraform apply -auto-approve` (site name prefix
   `tfacc-` paramétrable par variable).
2. Attendu (après fix) : apply exit 0, binding créée avec protocol `http`.
3. `terraform plan -detailed-exitcode` : exit 0 (plan vide).
4. `terraform destroy -auto-approve` : exit 0, aucun résidu sur 203.

État actuel (bug) : plan/apply exit 1 —
`Attribute protocol value must be one of: ["http" "https"], got: "HTTP"`.
Aucun secret, aucun state versionné.
