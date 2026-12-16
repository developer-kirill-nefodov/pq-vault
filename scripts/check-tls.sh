#!/bin/sh
# Proves the API negotiates the hybrid X25519MLKEM768 group over TLS 1.3.
# Uses OpenSSL 3.5 from an Alpine container because many hosts still ship OpenSSL 3.0.
set -eu
target="${1:-localhost:3000}"
output=$(docker run --rm --network host alpine:3.22 sh -c \
  "apk add --no-cache -q openssl >/dev/null && echo | openssl s_client -connect $target -tls1_3 -groups X25519MLKEM768 -brief 2>&1")
echo "$output"
echo "$output" | grep -q "Negotiated TLS1.3 group: X25519MLKEM768" && echo "OK: X25519MLKEM768 negotiated"
