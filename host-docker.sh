#!/usr/bin/env bash
# The whole platform in Docker on a Linux server (wazuh-rust-angular/docker-compose.yml): NDR, Kafka,
# SIEM, EDR, console, Caddy.
#   sudo ./host-docker.sh [build] [--domain siem.company.com [--one-port]] [--ip 203.0.113.10]
#   build: make the images from this source instead of downloading them
#   --one-port: cloud: agents, collectors and sensors use 443 too, with the domain's public certificate
# Run it again after an update; .env keeps its secrets.
set -euo pipefail
cd "$(dirname "$0")/wazuh-rust-angular"
die() { echo "[FAIL] $*" >&2; exit 1; }

BUILD=0 DOMAIN="" IP="" ONE_PORT=0
while [ $# -gt 0 ]; do
    case "$1" in
        build) BUILD=1 ;;
        --domain) DOMAIN=${2:?--domain needs a name}; shift ;;
        --ip) IP=${2:?--ip needs an address}; shift ;;
        --one-port) ONE_PORT=1 ;;
        *) die "Use: sudo ./host-docker.sh [build] [--domain name [--one-port]] [--ip address]" ;;
    esac
    shift
done

[ "$ONE_PORT" = 0 ] || [ -n "$DOMAIN" ] || die "--one-port needs --domain"
command -v docker >/dev/null || die "Docker is not installed: https://docs.docker.com/engine/install/"
docker info >/dev/null 2>&1 || die "Docker does not answer: start it, or run this with sudo"
docker compose version >/dev/null 2>&1 || die "Docker's compose plugin is not installed"

[ -f .env ] || install -m 600 .env.example .env
get() { sed -n "s/^$1=//p" .env | tail -1; }
put() { sed -i "/^$1=/d" .env; printf '%s=%s\n' "$1" "$2" >> .env; }
[ -z "$(tail -c1 .env)" ] || echo >> .env
for k in JWT_SECRET AGENT_KEYS_SECRET GATEWAY_INTERNAL_TOKEN GATEWAY_PROXY_KEY CLICKHOUSE_PASSWORD; do
    [ -n "$(get $k)" ] || put $k "$(openssl rand -hex 32)"
done
[ -n "$(get SUPER_ADMIN_PASS)" ] || put SUPER_ADMIN_PASS "Pv1!$(openssl rand -hex 10)"
[ -z "$DOMAIN" ] || put SITE_DOMAIN "$DOMAIN"
[ "$ONE_PORT" = 0 ] || { put AGENT_PUBLIC_PORT 443; put GATEWAY_PUBLIC_HOSTS "$DOMAIN"; }
[ -z "$IP" ] || put SIEM_LAN_IP "$IP"
[ -n "$(get SIEM_LAN_IP)" ] || put SIEM_LAN_IP "$(ip -4 route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')"
[ -n "$(get SIEM_LAN_IP)" ] || die "This server's address was not found: give it with --ip"

# the names agents know this server by; a container has its own, which no agent can reach
SIEM_HOSTNAME=$(hostname -s); export SIEM_HOSTNAME
GATEWAY_PUBLIC_HOSTS=$(get GATEWAY_PUBLIC_HOSTS)
[ -n "$GATEWAY_PUBLIC_HOSTS" ] || GATEWAY_PUBLIC_HOSTS=$(get SITE_DOMAIN),$SIEM_HOSTNAME,$SIEM_HOSTNAME.local,$(get SIEM_LAN_IP)
export GATEWAY_PUBLIC_HOSTS

if [ "$BUILD" = 1 ]; then
    # a small server does not hold the running platform and a build
    docker compose --profile ndr stop
    for s in caddy ndr-ui auth-service siem-api ndr-engine; do
        echo "[*] Making the image: $s"
        docker compose --profile ndr build "$s"
    done
else
    docker compose --profile ndr pull ndr-ui auth-service siem-api ndr-engine
    docker compose build -q caddy
fi
# the Linux collector's OVA, which the console gives to download (about 3 GB)
OVA=ghcr.io/jithinjoseph-workspace/provigil-collector-ova:latest
if docker pull -q "$OVA" >/dev/null; then
    mkdir -p backend-rust/data/collector-images
    c=$(docker create "$OVA" none)
    docker cp "$c:/ova/." backend-rust/data/collector-images/ && docker rm "$c" >/dev/null && docker rmi "$OVA" >/dev/null
else
    echo "[!] The Linux collector's OVA was not downloaded: the console will not offer it"
fi
docker compose --profile ndr up -d

echo "[*] Waiting for the SIEM and the NDR engine (can take 10 minutes)..."
for _ in $(seq 240); do
    [ "$(docker inspect -f '{{.State.Health.Status}}' xdr-siem-api xdr-ndr-engine 2>/dev/null | sort -u)" = healthy ] && READY=1 && break
    sleep 3
done
[ -n "${READY:-}" ] || { docker logs --tail 20 xdr-siem-api; docker logs --tail 20 xdr-ndr-engine; die "The SIEM or the NDR engine is not ready"; }
NAME=$(get SITE_DOMAIN)
echo "[OK] Open https://${NAME:-$(get SIEM_LAN_IP)}"
echo "     The first super admin password is SUPER_ADMIN_PASS in $(pwd)/.env"
if [ "$(get AGENT_PUBLIC_PORT)" = 443 ]; then
    echo "     Firewall: open only 80 and 443"
else
    echo "     Firewall: open 80 and 443 (console), 8443 and 8089 (agents)"
fi
