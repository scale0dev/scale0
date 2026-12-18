#!/usr/bin/env bash
# Fails when tracked files contain things that look like credentials.
# Patterns: AWS access key ids, private key blocks, hard-coded secret assignments, 12-digit ARNs.
set -euo pipefail
cd "$(dirname "$0")/.."

patterns=(
  'AKIA[0-9A-Z]{16}'
  'ASIA[0-9A-Z]{16}'
  '-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----'
  'aws_secret_access_key[[:space:]]*[=:][[:space:]]*[A-Za-z0-9/+=]{30,}'
  'arn:aws:[a-z0-9-]+:[a-z0-9-]*:[0-9]{12}:'
  'ghp_[A-Za-z0-9]{30,}'
  'xox[baprs]-[A-Za-z0-9-]{10,}'
)

status=0
for p in "${patterns[@]}"; do
  # config_tests.rs holds deliberately fake secrets that the validator must reject.
  # --untracked so a new file cannot slip through before its first commit.
  if git grep -nEI --untracked -e "$p" -- . ':(exclude)scripts/secret-scan.sh' ':(exclude)Cargo.lock' ':(exclude)crates/scale0-spec/tests/config_tests.rs'; then
    echo "secret-scan: pattern matched: $p" >&2
    status=1
  fi
done
if [ "$status" -ne 0 ]; then
  echo "secret-scan: FAILED (remove the credential and rotate it if it was real)" >&2
  exit 1
fi
echo "secret-scan: ok"
