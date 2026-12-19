#!/usr/bin/env bash
# The whole platform in Docker on a Linux server (wazuh-rust-angular/docker-compose.yml): NDR, Kafka,
# SIEM, EDR, console, Caddy.
#   sudo ./host-docker.sh [build] [--domain siem.company.com [--one-port]] [--ip 203.0.113.10] [--engines 1|2|3]
#   build: make the images from this source instead of downloading them
#   --engines 3: three NDR engines share the work, and one may stop (about 3 GB more memory); later
#     also on the console: Platform admin > Engines
#   --one-port: cloud: agents, collectors and sensors use 443 too, with the domain's public certificate
# Run it again after an update; .env keeps its secrets.
#
# On a new server this file alone is enough: it installs Docker and downloads what it needs to
# /opt/provigil. The same two lines update the platform (no options needed then: .env has them).
#   curl -fsSL https://raw.githubusercontent.com/jithinjoseph-workspace/SIEM/merge-test-working/host-docker.sh -o host-docker.sh
#   sudo bash host-docker.sh --domain siem.company.com --one-port --engines 3
set -euo pipefail
die() { echo "[FAIL] $*" >&2; exit 1; }

HERE=$(dirname "$0")
if [ ! -f "$HERE/wazuh-rust-angular/docker-compose.yml" ]; then
    REPO=https://github.com/jithinjoseph-workspace/SIEM.git BRANCH=merge-test-working DIR=/opt/provigil
    [ "$(id -u)" = 0 ] || die "Run it with sudo"
    command -v curl >/dev/null && command -v git >/dev/null && command -v openssl >/dev/null || {
        command -v apt-get >/dev/null || die "Install git, curl and openssl first"
        apt-get update -qq && apt-get install -y -qq ca-certificates curl git openssl >/dev/null
    }
    command -v docker >/dev/null || { echo "[*] Installing Docker"; curl -fsSL https://get.docker.com -o /tmp/get-docker.sh && sh /tmp/get-docker.sh; }
    if [ -d "$DIR/.git" ]; then
        echo "[*] Updating $DIR"
        git -C "$DIR" pull -q --ff-only || die "The update was not downloaded: were files in $DIR changed?"
    else
        echo "[*] Downloading ProVigil to $DIR"
        git clone -q --depth 1 --filter=blob:none --no-checkout -b "$BRANCH" "$REPO" "$DIR"
        # only what the server uses; "build" needs the source too
        case " $* " in *" build "*) ;; *)
            git -C "$DIR" sparse-checkout set --no-cone /host-docker.sh /wazuh-rust-angular/docker-compose.yml /wazuh-rust-angular/.env.example \
                /wazuh-rust-angular/caddy/ /wazuh-rust-angular/clickhouse/ /ndr/scripts/ /ndr/config/ /ndr/rust/ndr-engine/rules/ /ndr/rust/ndr-engine/data/ ;;
        esac
        git -C "$DIR" checkout -q "$BRANCH"
    fi
    exec bash "$DIR/host-docker.sh" "$@"
fi
cd "$HERE/wazuh-rust-angular"

BUILD=0 DOMAIN="" IP="" ONE_PORT=0 ENGINES="" REQUEST=0
while [ $# -gt 0 ]; do
    case "$1" in
        build) BUILD=1 ;;
        --domain) DOMAIN=${2:?--domain needs a name}; shift ;;
        --ip) IP=${2:?--ip needs an address}; shift ;;
        --one-port) ONE_PORT=1 ;;
        --engines) ENGINES=${2:-}; case "$ENGINES" in 1|2|3) ;; *) die "--engines is 1, 2 or 3" ;; esac; shift ;;
        --engine-request) REQUEST=1 ;; # from provigil-engines.service, below
        *) die "Use: sudo ./host-docker.sh [build] [--domain name [--one-port]] [--ip address] [--engines 1|2|3]" ;;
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
if [ "$REQUEST" = 1 ]; then
    # What the console asked for. The engines write it and have no Docker access: nothing but these
    # two requests is accepted, and the file is never shown (it could be a link to something secret).
    F=requests/.scale-requested
    ASK=""; [ ! -f "$F" ] || [ -L "$F" ] || ASK=$(head -c 40 "$F")
    rm -rf "$F"
    case "$(get COMPOSE_PROFILES)" in *ndr3*) ENGINES=3 ;; *ndr2*) ENGINES=2 ;; *) ENGINES=1 ;; esac
    case "$ASK" in
        up)
            [ "$ENGINES" -lt 3 ] || { echo "Three engines already run, the most one server gets"; exit 0; }
            [ "$(awk '/^MemAvailable:/ {print int($2/1024)}' /proc/meminfo)" -ge 2048 ] || die "Less than 2 GB of memory is free: no engine added"
            ENGINES=$((ENGINES+1)) ;;
        "down ndr-engine-"[123])
            [ "$ENGINES" -gt 1 ] || { echo "The last engine is not stopped"; exit 0; }
            ENGINES=$((ENGINES-1)) ;;
        *) die "Unknown engine request" ;;
    esac
fi
for k in JWT_SECRET AGENT_KEYS_SECRET GATEWAY_INTERNAL_TOKEN GATEWAY_PROXY_KEY CLICKHOUSE_PASSWORD; do
    [ -n "$(get $k)" ] || put $k "$(openssl rand -hex 32)"
done
[ -n "$(get SUPER_ADMIN_PASS)" ] || put SUPER_ADMIN_PASS "Pv1!$(openssl rand -hex 10)"
[ -z "$DOMAIN" ] || put SITE_DOMAIN "$DOMAIN"
case "$ENGINES" in
    2) put COMPOSE_PROFILES ndr,rag,ndr2; put NDR_UPSTREAM "ndr-engine:3000 ndr-engine-2:3000" ;;
    3) put COMPOSE_PROFILES ndr,rag,ndr3; put NDR_UPSTREAM "ndr-engine:3000 ndr-engine-2:3000 ndr-engine-3:3000" ;;
    1) put COMPOSE_PROFILES ndr,rag; put NDR_UPSTREAM ndr-engine:3000 ;;
esac
[ -n "$(get COMPOSE_PROFILES)" ] || put COMPOSE_PROFILES ndr,rag
# without a limit the database takes nearly all the memory: as in the customer installer
MEM_GB=$(awk '/^MemTotal:/ {print int($2/1048576)}' /proc/meminfo)
[ -n "$(get CH_MEM)" ] || put CH_MEM "$(( MEM_GB*30/100 > 3 ? MEM_GB*30/100 : 3 ))g"
[ -n "$(get SIEM_API_MEM)" ] || put SIEM_API_MEM "$(( MEM_GB/4 > 8 ? MEM_GB/4 : 8 ))g"
[ "$ONE_PORT" = 0 ] || { put AGENT_PUBLIC_PORT 443; put GATEWAY_PUBLIC_HOSTS "$DOMAIN"; }
[ -z "$IP" ] || put SIEM_LAN_IP "$IP"
[ -n "$(get SIEM_LAN_IP)" ] || put SIEM_LAN_IP "$(ip -4 route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')"
[ -n "$(get SIEM_LAN_IP)" ] || die "This server's address was not found: give it with --ip"

# the names agents know this server by; a container has its own, which no agent can reach
SIEM_HOSTNAME=$(hostname -s); export SIEM_HOSTNAME
GATEWAY_PUBLIC_HOSTS=$(get GATEWAY_PUBLIC_HOSTS)
[ -n "$GATEWAY_PUBLIC_HOSTS" ] || GATEWAY_PUBLIC_HOSTS=$(get SITE_DOMAIN),$SIEM_HOSTNAME,$SIEM_HOSTNAME.local,$(get SIEM_LAN_IP)
export GATEWAY_PUBLIC_HOSTS

# the engines above the chosen number (compose leaves what its profiles no longer name)
remove_extra_engines() {
    case "$(get COMPOSE_PROFILES)" in *ndr3*) return ;; *ndr2*) set -- ndr-engine-3 ;; *) set -- ndr-engine-2 ndr-engine-3 ;; esac
    docker compose --profile ndr --profile ndr3 rm -sf "$@"
}
if [ "$REQUEST" = 1 ]; then
    # only the engines, and Caddy that shares the requests between them: no update, nothing else restarts
    docker compose up -d --no-deps --pull never $(get NDR_UPSTREAM | sed 's/:3000//g') caddy
    remove_extra_engines
    echo "[OK] NDR engines: $ENGINES"
    exit 0
fi

# Platform admin > Engines: the engine leaves a request in requests/, systemd runs this script for it
mkdir -p requests/.update-requested # a folder, so the console's update button says it failed: updates are run here
if [ -d /run/systemd/system ]; then
    put ENGINE_REQUESTS /requests
    cat > /etc/systemd/system/provigil-engines.service <<EOF
[Unit]
Description=ProVigil: the number of NDR engines asked for on the console
[Service]
Type=oneshot
ExecStart=/bin/bash "$(dirname "$PWD")/host-docker.sh" --engine-request
EOF
    cat > /etc/systemd/system/provigil-engines.path <<EOF
[Unit]
Description=ProVigil: waits for the console's engine requests
[Path]
PathExists=$PWD/requests/.scale-requested
[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload && systemctl enable -q --now provigil-engines.path
fi

if [ "$BUILD" = 1 ]; then
    # a small server does not hold the running platform and a build
    docker compose stop
    for s in caddy ndr-ui auth-service siem-api ndr-engine; do
        echo "[*] Making the image: $s"
        docker compose build "$s"
    done
else
    docker compose pull ndr-ui auth-service siem-api ndr-engine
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
docker compose up -d
remove_extra_engines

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
