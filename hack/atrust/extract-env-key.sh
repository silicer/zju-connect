#!/bin/bash
# Extract the aTrust device AES key used for x-sdp-env, by breaking on
# sangfor::encrypt::EncryptUtils::EncodeAESPkcs5 in the running agent.
#
# The key is stable per (device, server), so this only needs to run once.
#
# Usage: extract-env-key.sh [container] [outfile]
# Requires: podman (rootless ok), gdb, sudo, and a running docker-atrust container.
set -uo pipefail

CONTAINER="${1:-atrust}"
OUT="${2:-sdp_env_key.txt}"
SERVER="${3:-sslvpn.example.com}"

die() { echo "error: $*" >&2; exit 1; }

command -v gdb >/dev/null || die "gdb not found"
podman container exists "$CONTAINER" 2>/dev/null || die "container '$CONTAINER' not running"

# The agent that loads libaTrustEnvReportor.so is the aTrustCore plugin one.
HOSTPID=$(ps -eo pid,cmd | grep "[a]TrustAgent --plugin plugins/aTrustCore" | awk '{print $1}' | head -1)
[ -n "${HOSTPID:-}" ] || die "aTrustCore plugin agent not found; is the client started?"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

cat > "$tmp/trigger.sh" <<'EOS'
BODY='{"type":"cs","lang":"en-US","guid":"","addr":"https://__SERVER__","token":"","data":{"antiMITMAttackData":{"enable":0,"challenge":"","encryptedChallenge":"","ticket":"","antiMITMRequest":false,"devicePubKeyMod":"","devicePubKeyExp":"","rsaCert":"","sm2encCert":"","mitmSig":""}}}'
{ printf "POST /v1/service/getEnv HTTP/1.1\r\nHost: localhost.sangfor.com.cn:54631\r\nOrigin: https://__SERVER__\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" ${#BODY} "$BODY"; sleep 1; } \
  | timeout 6 openssl s_client -quiet -connect 127.0.0.1:54631 -servername localhost.sangfor.com.cn 2>/dev/null \
  | grep -o '"encryptEnv":"[0-9a-f]*"' | cut -d'"' -f4
EOS
sed -i "s/__SERVER__/${SERVER}/g" "$tmp/trigger.sh"
podman cp "$tmp/trigger.sh" "$CONTAINER:/tmp/trigger_env_key.sh" >/dev/null
podman exec "$CONTAINER" chmod +x /tmp/trigger_env_key.sh >/dev/null

# NOTE: the agent caches the env value, so kill/restart it to make it recompute,
# otherwise EncodeAESPkcs5 is never called and the breakpoint never fires.
podman exec "$CONTAINER" bash -c 'pkill -9 -f "aTrustAgent --plugin plugins/aTrustCore"' 2>/dev/null
sleep 6
HOSTPID=$(ps -eo pid,cmd | grep "[a]TrustAgent --plugin plugins/aTrustCore" | awk '{print $1}' | head -1)
[ -n "${HOSTPID:-}" ] || die "agent did not come back after restart"

cat > "$tmp/bp.gdb" <<'EOS'
set pagination off
set confirm off
break _ZN7sangfor7encrypt12EncryptUtils14EncodeAESPkcs5ERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEES9_S9_RNS_18context_error_codeE
commands
silent
printf "KEYSTART\n"
x/32xb *(char**)$rsi
printf "KEYEND\n"
printf "PLAIN=%s\n", *(char**)$rcx
continue
end
continue
EOS

echo "attaching to agent pid $HOSTPID ..." >&2
# Cache the sudo credential first so the backgrounded gdb does not need a tty;
# running `sudo -v` up front is also what keeps the password out of this script.
sudo -v || die "sudo authentication failed"
sudo -n timeout 40 gdb -q -p "$HOSTPID" -batch -x "$tmp/bp.gdb" > "$tmp/gdb.log" 2>&1 &
sleep 12
podman exec "$CONTAINER" bash /tmp/trigger_env_key.sh >/dev/null 2>&1
sleep 8
sudo -n pkill -9 gdb 2>/dev/null

# Only take the byte columns of gdb memory-dump lines ("0xADDR:\t0x..\t0x.."),
# not the leading address, which would otherwise leak into the hex string.
KEY=$(sed -n '/^KEYSTART$/,/^KEYEND$/p' "$tmp/gdb.log" \
      | sed -n 's/^0x[0-9a-f]*:[[:space:]]*//p' \
      | grep -o '0x[0-9a-f][0-9a-f]' | sed 's/0x//g' | tr -d '\n' | head -c 64)
[ -n "$KEY" ] || { echo "failed to capture key; gdb log tail:" >&2; tail -5 "$tmp/gdb.log" >&2; exit 1; }

printf '%s' "$KEY" > "$OUT"
echo "wrote $OUT (${#KEY} hex chars)"
grep -a '^PLAIN=' "$tmp/gdb.log" | head -1 | cut -d= -f2- > "${OUT%.txt}-plaintext.json" 2>/dev/null || true
echo "use: ./zju-connect -protocol atrust ... -sdp-env-self-built -sdp-env-key \"\$(cat $OUT)\""
