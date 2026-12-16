#!/bin/sh
# Generates a self-signed ECDSA P-256 certificate for local HTTPS.
set -eu
out="${1:-packages/api/certs}"
mkdir -p "$out"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout "$out/server.key" -out "$out/server.crt" -days 30 \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" 2>/dev/null
echo "Certificate written to $out"
