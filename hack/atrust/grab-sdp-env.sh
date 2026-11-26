#!/bin/bash
# Pull the real client's x-sdp-env (= local agent's encryptEnv) out of the
# running aTrust container and write it to a file usable by
#   zju-connect -sdp-env-file <file>
#
# Usage: grab-sdp-env.sh [server] [container] [outfile]
set -uo pipefail

SERVER="${1:-sslvpn.example.com}"
CONTAINER="${2:-atrust}"
OUT="${3:-sdp_env.txt}"

if ! podman container exists "$CONTAINER" 2>/dev/null; then
    echo "container '$CONTAINER' not found; start the docker-atrust image first" >&2
    exit 1
fi

read -r -d '' PAYLOAD <<JSON || true
{"type":"cs","lang":"en-US","guid":"","addr":"https://${SERVER}","token":"","data":{"antiMITMAttackData":{"enable":0,"challenge":"","encryptedChallenge":"","ticket":"","antiMITMRequest":false,"devicePubKeyMod":"","devicePubKeyExp":"","rsaCert":"","sm2encCert":"","mitmSig":""}}}
JSON

# The agent's local API requires an Origin header; without it the request is
# rejected with {"code":11119003,"message":"Invalid request."}.
# NOTE: the agent keeps the TLS connection open, so s_client never exits on its
# own; rely on `timeout` and accept its exit status.
RESP=$(podman exec -i "$CONTAINER" sh -c "
  { printf 'POST /v1/service/getEnv HTTP/1.1\r\nHost: localhost.sangfor.com.cn:54631\r\nOrigin: https://${SERVER}\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s' ${#PAYLOAD} '$PAYLOAD'; sleep 1; } \
  | timeout 6 openssl s_client -quiet -connect 127.0.0.1:54631 -servername localhost.sangfor.com.cn 2>/dev/null
" < /dev/null || true)

ENV=$(printf '%s' "$RESP" | grep -ao '"encryptEnv":"[0-9a-fA-F]*"' | head -1 | cut -d'"' -f4 || true)
if [ -z "$ENV" ]; then
    echo "failed to read encryptEnv; raw response:" >&2
    printf '%s\n' "$RESP" | cat -v >&2
    exit 1
fi

printf '%s' "$ENV" > "$OUT"
echo "wrote $OUT (${#ENV} chars)"
echo "use: ./zju-connect ... -sdp-env-file $OUT"
