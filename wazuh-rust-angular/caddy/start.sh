#!/bin/sh
# Caddy, after making the certificate of this server's address once. An NDR sensor keeps that
# certificate at its install (install-sensor.sh), and Caddy's own for an address end after 12 hours.
set -e
IP=${SIEM_LAN_IP:-127.0.0.1}
D=/data/address
mkdir -p "$D"
if [ ! -s "$D/$IP.key" ] || ! openssl x509 -checkend 2592000 -noout -in "$D/$IP.crt" >/dev/null 2>&1; then
    openssl req -x509 -nodes -days 825 -newkey rsa:2048 -keyout "$D/$IP.key" -out "$D/$IP.crt" \
        -subj "/CN=$IP" -addext "subjectAltName=IP:$IP" 2>/dev/null
    chmod 600 "$D/$IP.key"
fi
exec caddy run --config /etc/caddy/Caddyfile.docker --adapter caddyfile
