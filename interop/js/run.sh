#!/usr/bin/env bash
#
# Commission matter-kit's energy devices with Home Assistant's Matter server.
#
#   ./interop/js/run.sh [solar] [battery] [heat-pump] [evse]
#
# The server is npm `matter-server`, the one Home Assistant ships, with matter.js inside. Both are
# pinned by `package-lock.json`, so that a red run means this crate changed. Each device runs in a
# container of its own on an IPv6 Docker network, and the server in another, so discovery and
# reports cross a real network. `check.mjs` says what is checked.
#
# When every device was run and everything passed, `page.mjs` writes the results into the table on
# the interop page. `MATTER_INTEROP_KEEP=<dir>` keeps the logs.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
NET="matter-kit-interop-js"
PREFIX="fd00:1234:5679"
NODE_IMAGE="node:24-bookworm-slim"
KINDS=("$@")
[ $# -gt 0 ] || KINDS=(solar battery heat-pump evse)
OUT="$(mktemp -d)"
KEEP="${MATTER_INTEROP_KEEP:-}"

cleanup() {
  for kind in "${KINDS[@]}"; do
    [ -z "$KEEP" ] || docker logs "mk-$kind" >"$OUT/$kind.log" 2>&1 || true
    docker rm -f "mk-$kind" >/dev/null 2>&1 || true
  done
  if [ -n "$KEEP" ]; then
    mkdir -p "$KEEP"
    cp "$OUT"/*.log "$KEEP/" 2>/dev/null || true
    echo "logs kept in $KEEP"
  fi
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$OUT"
}
trap cleanup EXIT

echo "==> Building the device, installing the server"
# Copied rather than mounted, because Cargo wants a writable tree; the registry and the target
# directory are volumes, so a second run compiles one crate.
docker run --rm -v "$ROOT":/host:ro -v "$OUT":/out \
  -v matter-kit-interop-cargo:/usr/local/cargo/registry \
  -v matter-kit-interop-target:/target \
  rust:1-slim-bookworm bash -c '
    set -e
    mkdir -p /src
    tar -C /host --exclude=./target --exclude=./interop --exclude=./fuzz --exclude=./.git -cf - . \
      | tar -C /src -xf -
    cd /src
    CARGO_TARGET_DIR=/target cargo build --release --example energy_device --features std
    cp /target/release/examples/energy_device /out/
  ' >"$OUT/build.log" 2>&1 &
BUILD=$!
docker run --rm -v "$HERE":/host:ro -v matter-kit-interop-js:/app "$NODE_IMAGE" bash -c '
  set -e
  cp /host/package.json /host/package-lock.json /app/
  cd /app
  npm ci --no-audit --no-fund
' >"$OUT/npm.log" 2>&1 &
INSTALL=$!
wait "$BUILD" || { echo "FAIL: build"; tail -20 "$OUT/build.log"; exit 1; }
wait "$INSTALL" || { echo "FAIL: npm"; tail -20 "$OUT/npm.log"; exit 1; }

echo "==> Starting the devices"
mkdir -p "$OUT/paa"
docker network create --ipv6 --subnet "$PREFIX::/64" "$NET" >/dev/null
TARGETS=()
host=10
for kind in "${KINDS[@]}"; do
  host=$((host + 1))
  address="$PREFIX::$host"
  mkdir -p "$OUT/$kind"
  # The interface index is not the same in every container, and mDNS needs the right one.
  docker run -d --name "mk-$kind" --network "$NET" --ip6 "$address" \
    -v "$OUT/energy_device":/app/energy_device:ro -v "$OUT/$kind":/paa \
    -e MATTER_PAA_OUT=/paa -e MATTER_ADVERTISE_ADDR="$address" \
    -e MATTER_DISCRIMINATOR="$((3800 + host))" \
    debian:bookworm-slim \
    sh -c "MATTER_IFINDEX=\$(cat /sys/class/net/eth0/ifindex) exec /app/energy_device $kind" >/dev/null
  TARGETS+=("$kind=$((3800 + host))")
done
for kind in "${KINDS[@]}"; do
  for _ in $(seq 50); do
    [ ! -s "$OUT/$kind/matter-kit-dev-paa.der" ] || break
    sleep 0.2
  done
  # The name the server's trust store wants.
  cp "$OUT/$kind/matter-kit-dev-paa.der" "$OUT/paa/$kind.paa.der" \
    || { echo "FAIL: $kind did not start"; docker logs "mk-$kind" 2>&1 | tail; exit 1; }
done

echo "==> Home Assistant's Matter server"
touch "$OUT/server.log" "$OUT/results.json"
status=0
docker run --rm --network "$NET" -v matter-kit-interop-js:/app -v "$HERE/check.mjs":/app/check.mjs:ro \
  -v "$OUT":/out -w /app -e SERVER_LOG=/out/server.log -e PRIMARY_INTERFACE=eth0 \
  -e NETWORK="a container network with IPv6 multicast" \
  -e SERVER_LOG_LEVEL="${SERVER_LOG_LEVEL:-info}" \
  "$NODE_IMAGE" node check.mjs /out/results.json /out/paa "${TARGETS[@]}" || status=$?

# A partial run or a failed one proves something, but not the page.
if [ $# -eq 0 ] && [ "$status" -eq 0 ]; then
  docker run --rm -v "$HERE":/app:ro -v "$OUT":/out:ro -v "$ROOT/site/content/docs":/docs \
    "$NODE_IMAGE" node /app/page.mjs /out/results.json /docs/interop.md
fi
exit "$status"
