#!/usr/bin/env bash
# Fetch the Pebble ACME test CA (Let's Encrypt's official test server) into target/pebble/ for the
# RT-012 test. The linux binary runs inside an `alpine` container; nothing is installed on the host.
set -euo pipefail
cd "$(dirname "$0")/.."
out=target/pebble
if [ -x "$out/pebble" ] && [ -f "$out/cert.pem" ]; then exit 0; fi
mkdir -p "$out"
api=$(curl -fsSL https://api.github.com/repos/letsencrypt/pebble/releases/latest)
# A here-string, not a pipe: `grep -m1` closing early would fail `printf` under pipefail.
tag=$(grep -m1 '"tag_name"' <<<"$api" | cut -d'"' -f4)
echo "fetching pebble $tag"
tmp=$(mktemp)
curl -fsSL "https://github.com/letsencrypt/pebble/releases/download/$tag/pebble-linux-amd64.tar.gz" -o "$tmp"
tar -xzf "$tmp" -C "$out" --strip-components=3 pebble-linux-amd64/linux/amd64/pebble
rm -f "$tmp"
base="https://raw.githubusercontent.com/letsencrypt/pebble/$tag/test"
curl -fsSL "$base/certs/localhost/cert.pem" -o "$out/cert.pem"
curl -fsSL "$base/certs/localhost/key.pem" -o "$out/key.pem"
curl -fsSL "$base/certs/pebble.minica.pem" -o "$out/minica.pem"
cat > "$out/config.json" <<'JSON'
{"pebble":{"listenAddress":"0.0.0.0:14000","managementListenAddress":"0.0.0.0:15000",
"certificate":"/pebble/cert.pem","privateKey":"/pebble/key.pem","httpPort":5002,"tlsPort":5001,
"ocspResponderURL":"","externalAccountBindingRequired":false}}
JSON
chmod +x "$out/pebble"
