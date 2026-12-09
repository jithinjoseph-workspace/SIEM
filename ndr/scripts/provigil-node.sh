#!/bin/bash
# ProVigil node (specs/provigil-nodes.md, N2): joins an AI or data lake box (Ubuntu or macOS) to its
# master and reports the box's health every 10 s. The join token is never sent: requests are signed
# with it (HMAC-SHA256), and the master's answer is checked the same way.
#
#   provigil-node.sh join --master https://10.10.10.1 --token pvj_... --role ai|datalake [--name N] [--address IP]
#   provigil-node.sh run              # the heartbeat loop (the service runs this)
#   provigil-node.sh install-service  # start at boot: systemd on Linux, launchd on macOS
#   provigil-node.sh beat             # one heartbeat now, with the master's answer (troubleshooting)
#   provigil-node.sh cert             # data lake: certificate from the master, ClickHouse TLS on (renewed hourly check)
#   provigil-node.sh close-plain      # data lake: once the master uses TLS, close the plain port to it
#   provigil-node.sh status
set -euo pipefail

OS=$(uname -s)
if [ "$OS" = Darwin ]; then CONF_DIR=/usr/local/etc/provigil; else CONF_DIR=/etc/provigil; fi
CONF="$CONF_DIR/node.conf"
EVERY=10

die() { echo "[provigil-node] ERROR: $*" >&2; exit 1; }
say() { echo "[provigil-node] $*"; }
need() { command -v "$1" >/dev/null 2>&1 || die "$1 is needed"; }
need curl; need openssl

sha256() { printf '%s' "$1" | openssl dgst -sha256 | awk '{print $NF}'; }
hmac() { printf '%s' "$2" | openssl dgst -sha256 -hmac "$1" | awk '{print $NF}'; }
json_field() { printf '%s' "$1" | sed -n "s/.*\"$2\":\"\([^\"]*\)\".*/\1/p"; }

# ── the box ──
cpus() { if [ "$OS" = Darwin ]; then sysctl -n hw.ncpu; else nproc; fi; }
mem_total() { if [ "$OS" = Darwin ]; then sysctl -n hw.memsize; else awk '/^MemTotal:/{print $2*1024}' /proc/meminfo; fi; }
mem_used() {
    if [ "$OS" = Darwin ]; then
        local page; page=$(sysctl -n hw.pagesize)
        vm_stat | awk -v p="$page" '/Pages active|Pages wired down|occupied by compressor/{gsub("\\.","",$NF); s+=$NF} END{printf "%.0f", s*p}'
    else
        awk '/^MemTotal:/{t=$2} /^MemAvailable:/{a=$2} END{printf "%.0f", (t-a)*1024}' /proc/meminfo
    fi
}
data_disk() { if [ "$OS" = Darwin ]; then echo /System/Volumes/Data; else echo /; fi; }
disk_total() { df -kP "$(data_disk)" | awk 'NR==2{printf "%.0f", $2*1024}'; }
disk_used() { df -kP "$(data_disk)" | awk 'NR==2{printf "%.0f", $3*1024}'; }
load() { if [ "$OS" = Darwin ]; then sysctl -n vm.loadavg | awk '{print $2}'; else cut -d' ' -f1 /proc/loadavg; fi; }
platform() { if [ "$OS" = Darwin ]; then echo "macos-$(uname -m)"; else echo "linux-$(uname -m)"; fi; }
first_ip() {
    if [ "$OS" = Darwin ]; then ipconfig getifaddr en0 2>/dev/null || ipconfig getifaddr en1 2>/dev/null || true
    else ip -o -4 addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -1; fi
}
# the model server's address: install-ainode.sh binds it to the address facing the master only
ai_url() {
    h=$(sed -n 's/.*OLLAMA_HOST=\([0-9.:]*\)".*/\1/p' /etc/systemd/system/ollama.service.d/provigil.conf 2>/dev/null | head -n1)
    echo "http://${h:-127.0.0.1:11434}"
}
# the role's own service answers locally
service_up() {
    case "$1" in
        ai) curl -fsS --max-time 3 "$(ai_url)/api/version" >/dev/null 2>&1 ;;
        datalake) [ "$(curl -fsS --max-time 3 'http://127.0.0.1:8123/?query=SELECT%201' 2>/dev/null)" = 1 ] ;;
        *) return 1 ;;
    esac
}

# the master's certificate is ProVigil's own; the signatures, not the certificate, prove who is who
post() { curl -sS -k --max-time 15 -X POST -H 'Content-Type: application/json' "$@"; }

cmd_join() {
    local master="" token="" role="" name="" address=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --master) master="${2:-}"; shift 2 ;; --token) token="${2:-}"; shift 2 ;; --role) role="${2:-}"; shift 2 ;;
            --name) name="${2:-}"; shift 2 ;; --address) address="${2:-}"; shift 2 ;;
            *) die "unknown option $1" ;;
        esac
    done
    [ -n "$master" ] && [ -n "$token" ] || die "join needs --master and --token"
    case "$role" in ai|datalake) ;; *) die "--role must be ai or datalake" ;; esac
    case "$master" in http://*|https://*) ;; *) master="https://$master" ;; esac
    master="${master%/}"
    name="${name:-$(hostname -s)}"; address="${address:-$(first_ip)}"
    echo "$name" | grep -Eq '^[A-Za-z0-9._-]{1,63}$' || die "--name: letters, digits, . _ - only"
    echo "$address" | grep -Eq '^[A-Za-z0-9.:-]{1,100}$' || die "no address found: pass --address <this box's cluster IP>"
    local body time nonce sig answer id proof
    body=$(printf '{"name":"%s","role":"%s","address":"%s","platform":"%s","version":"%s","cpus":%s,"mem_total":%s,"disk_total":%s}' \
        "$name" "$role" "$address" "$(platform)" "${PROVIGIL_VERSION:-}" "$(cpus)" "$(mem_total)" "$(disk_total)")
    time=$(date +%s); nonce=$(openssl rand -hex 16)
    sig=$(hmac "$token" "$(printf 'join\n%s\n%s\n%s' "$time" "$nonce" "$(sha256 "$body")")")
    answer=$(post -H "X-Join-Time: $time" -H "X-Join-Nonce: $nonce" -H "X-Join-Sig: $sig" --data-binary "$body" "$master/api/cluster/join") \
        || die "the master at $master did not answer"
    id=$(json_field "$answer" node_id); proof=$(json_field "$answer" proof)
    [ -n "$id" ] || die "join refused: $answer"
    [ "$proof" = "$(hmac "$token" "$(printf 'joined\n%s\n%s' "$nonce" "$id")")" ] || die "the answer was not signed with this token: not the real master"
    mkdir -p "$CONF_DIR"; umask 077
    printf 'MASTER=%s\nNODE_ID=%s\nSECRET=%s\nROLE=%s\n' "$master" "$id" "$(hmac "$token" "$(printf 'node\n%s' "$nonce")")" "$role" > "$CONF"
    chmod 600 "$CONF"
    say "joined $master as $role node $name ($id); start the heartbeat: $0 install-service"
}

beat_once() {
    # shellcheck disable=SC1090
    . "$CONF"
    local up=false body time sig model=""
    service_up "$ROLE" && up=true
    # an AI node: the model it serves (MODEL= in node.conf, else the first one installed)
    if [ "$ROLE" = ai ] && [ "$up" = true ]; then
        model=${MODEL:-$(curl -fsS --max-time 3 "$(ai_url)/api/tags" 2>/dev/null | grep -o '"name":"[^"]*"' | head -1 | cut -d'"' -f4)}
        printf '%s' "$model" | grep -Eq '^[A-Za-z0-9._:/-]{0,100}$' || model=""
    fi
    body=$(printf '{"mem_used":%s,"disk_used":%s,"load":%s,"detail":{"service_up":%s,"model":"%s","layout":"%s","tls_until":%s}}' "$(mem_used)" "$(disk_used)" "$(load)" "$up" "$model" "$(cat "$CONF_DIR/layout.version" 2>/dev/null)" "$(cert_until)")
    time=$(date +%s)
    sig=$(hmac "$SECRET" "$(printf 'beat\n%s\n%s\n%s' "$NODE_ID" "$time" "$(sha256 "$body")")")
    post -H "X-Node-Id: $NODE_ID" -H "X-Time: $time" -H "X-Sig: $sig" --data-binary "$body" "$MASTER/api/cluster/heartbeat"
}

# ── a data lake node: the ClickHouse layout the master decides (specs/provigil-nodes.md, N4d) ──
CH_ETC=/etc/clickhouse-server
LAYOUT_FILE="$CH_ETC/config.d/zz-provigil-layout.xml"
PEERS_FILE="$CH_ETC/users.d/zz-provigil-peers.xml"

layout_once() {
    # shellcheck disable=SC1090
    . "$CONF"
    [ "$ROLE" = datalake ] || return 0
    local time sig answer version nonce iv data mac key tmp me peers host master_ip
    time=$(date +%s)
    sig=$(hmac "$SECRET" "$(printf 'beat\n%s\n%s\n%s' "$NODE_ID" "$time" "$(sha256 "")")")
    answer=$(curl -sS -k --max-time 15 -H "X-Node-Id: $NODE_ID" -H "X-Time: $time" -H "X-Sig: $sig" "$MASTER/api/cluster/layout") || return 1
    version=$(json_field "$answer" version); nonce=$(json_field "$answer" nonce); iv=$(json_field "$answer" iv)
    data=$(json_field "$answer" data); mac=$(json_field "$answer" mac)
    [ -n "$version" ] && [ -n "$data" ] || { say "no layout yet: $answer"; return 1; }
    [ "$mac" = "$(hmac "$SECRET" "$(printf 'layout-mac\n%s\n%s' "$nonce" "$data")")" ] || { say "layout not signed with this node's key: ignored"; return 1; }
    [ "$version" = "$(cat "$CONF_DIR/layout.version" 2>/dev/null)" ] && return 0
    key=$(hmac "$SECRET" "$(printf 'layout\n%s' "$nonce")")
    tmp=$(mktemp)
    if ! printf '%s' "$data" | openssl base64 -d -A | openssl enc -d -aes-256-cbc -K "$key" -iv "$iv" > "$tmp" 2>/dev/null || ! grep -q '<remote_servers' "$tmp"; then
        rm -f "$tmp"; say "layout could not be opened"; return 1
    fi
    # the other data lake nodes, from the signed layout itself (they get through this node's firewall)
    me=$(sed -n 's#.*<interserver_http_host>\(.*\)</interserver_http_host>.*#\1#p' "$tmp")
    peers=$(sed -n 's#.*<replica><host>\([^<]*\)</host>.*#\1#p' "$tmp" | grep -vxF "$me" | grep -E '^[A-Za-z0-9.:-]{1,100}$' || true)
    host=$(printf '%s' "$MASTER" | sed -E 's#^[a-z]+://##; s#[:/].*$##')
    master_ip=$(getent ahostsv4 "$host" 2>/dev/null | awk 'NR==1{print $1}' || true); master_ip=${master_ip:-$host}
    install -m 640 -o root -g clickhouse "$tmp" "$LAYOUT_FILE"; rm -f "$tmp"
    # the ProVigil user: the master, this machine and the other data lake nodes (the whole list:
    # a second users file replaces the list, it does not add to it)
    tmp=$(mktemp)
    { printf '<clickhouse><users><provigil><networks replace="replace">'
      for ip in "$master_ip" 127.0.0.1 ::1 $peers; do printf '<ip>%s</ip>' "$ip"; done
      printf '</networks></provigil></users></clickhouse>\n'; } > "$tmp"
    install -m 640 -o root -g clickhouse "$tmp" "$PEERS_FILE"; rm -f "$tmp"
    # the other data lake nodes reach this one: queries 9000 (9440 with TLS), copies 9009 (9010 with TLS), Keeper 9181
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
        for ip in $peers; do ufw allow proto tcp from "$ip" to any port 9000,9009,9010,9181,9440 >/dev/null; done
    fi
    systemctl restart clickhouse-server
    echo "$version" > "$CONF_DIR/layout.version"
    say "ClickHouse layout ${version:0:12} applied (other data lake nodes: $(echo $peers))"
}

# ── a data lake node: its certificate and ClickHouse over TLS (specs/provigil-encryption.md, E2/E3) ──
CERT_DIR="$CH_ETC/certs"
TLS_FILE="$CH_ETC/config.d/zz-provigil-tls.xml"

master_addr() {
    local host addr
    host=$(printf '%s' "$MASTER" | sed -E 's#^[a-z]+://##; s#[:/].*$##')
    addr=$(getent ahostsv4 "$host" 2>/dev/null | awk 'NR==1{print $1}' || true)
    echo "${addr:-$host}"
}

# when the node certificate ends, as Unix time (0: none)
cert_until() {
    local end
    end=$(openssl x509 -enddate -noout -in "$CERT_DIR/node.crt" 2>/dev/null | cut -d= -f2 || true)
    [ -n "$end" ] && date -d "$end" +%s 2>/dev/null || echo 0
}

# ClickHouse also on 8443 (HTTPS) and 9440 (native), TLS 1.3 only, a client certificate from the node CA required;
# copies between data lake nodes move from 9009 to 9010 (HTTPS; ClickHouse allows only one of the two)
tls_config() {
    local tmp; tmp=$(mktemp)
    cat > "$tmp" <<EOF
<clickhouse>
    <https_port>8443</https_port>
    <tcp_port_secure>9440</tcp_port_secure>
    <interserver_http_port remove="1"/>
    <interserver_https_port>9010</interserver_https_port>
    <openSSL>
        <server>
            <certificateFile>$CERT_DIR/node.crt</certificateFile>
            <privateKeyFile>$CERT_DIR/node.key</privateKeyFile>
            <caConfig>$CERT_DIR/ca.crt</caConfig>
            <verificationMode>strict</verificationMode>
            <loadDefaultCAFile>false</loadDefaultCAFile>
            <disableProtocols>sslv2,sslv3,tlsv1,tlsv1_1,tlsv1_2</disableProtocols>
            <preferServerCiphers>true</preferServerCiphers>
            <cacheSessions>true</cacheSessions>
        </server>
        <client>
            <certificateFile>$CERT_DIR/node.crt</certificateFile>
            <privateKeyFile>$CERT_DIR/node.key</privateKeyFile>
            <caConfig>$CERT_DIR/ca.crt</caConfig>
            <verificationMode>strict</verificationMode>
            <loadDefaultCAFile>false</loadDefaultCAFile>
            <disableProtocols>sslv2,sslv3,tlsv1,tlsv1_1,tlsv1_2</disableProtocols>
            <invalidCertificateHandler><name>RejectCertificateHandler</name></invalidCertificateHandler>
        </client>
    </openSSL>
</clickhouse>
EOF
    install -m 640 -o root -g clickhouse "$tmp" "$TLS_FILE"; rm -f "$tmp"
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
        ufw allow proto tcp from "$(master_addr)" to any port 8443 comment 'ProVigil master: ClickHouse TLS' >/dev/null
    fi
    systemctl restart clickhouse-server
}

cert_once() {
    # shellcheck disable=SC1090
    . "$CONF"
    [ "$ROLE" = datalake ] && [ -d "$CH_ETC" ] || return 0
    # renewed with 30 days left
    if [ -f "$CERT_DIR/node.crt" ] && openssl x509 -checkend 2592000 -noout -in "$CERT_DIR/node.crt" >/dev/null 2>&1; then return 0; fi
    local csr time sig answer c a mac tmp
    install -d -m 750 -o root -g clickhouse "$CERT_DIR"
    # the key is made here and never leaves this machine
    if [ ! -f "$CERT_DIR/node.key" ]; then
        (umask 077; openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$CERT_DIR/node.key" 2>/dev/null) || return 1
        chown root:clickhouse "$CERT_DIR/node.key"; chmod 640 "$CERT_DIR/node.key"
    fi
    csr=$(openssl req -new -key "$CERT_DIR/node.key" -subj "/CN=$NODE_ID") || return 1
    time=$(date +%s)
    sig=$(hmac "$SECRET" "$(printf 'beat\n%s\n%s\n%s' "$NODE_ID" "$time" "$(sha256 "$csr")")")
    answer=$(curl -sS -k --max-time 15 -X POST -H 'Content-Type: application/x-pem-file' -H "X-Node-Id: $NODE_ID" -H "X-Time: $time" -H "X-Sig: $sig" --data-binary "$csr" "$MASTER/api/cluster/cert") || return 1
    c=$(json_field "$answer" cert); a=$(json_field "$answer" ca); mac=$(json_field "$answer" mac)
    [ -n "$c" ] && [ -n "$a" ] || { say "no certificate: $answer"; return 1; }
    [ "$mac" = "$(hmac "$SECRET" "$(printf 'cert-mac\n%s\n%s' "$c" "$a")")" ] || { say "certificate not signed with this node's key: ignored"; return 1; }
    tmp=$(mktemp -d)
    printf '%s' "$c" | openssl base64 -d -A > "$tmp/node.crt"
    printf '%s' "$a" | openssl base64 -d -A > "$tmp/ca.crt"
    # it chains to the node CA and carries this node's own key
    if ! openssl verify -CAfile "$tmp/ca.crt" "$tmp/node.crt" >/dev/null 2>&1 \
        || [ "$(openssl x509 -noout -pubkey -in "$tmp/node.crt")" != "$(openssl pkey -pubout -in "$CERT_DIR/node.key")" ]; then
        rm -rf "$tmp"; say "certificate does not chain to the node CA or is not for this node's key: ignored"; return 1
    fi
    install -m 644 -o root -g clickhouse "$tmp/node.crt" "$CERT_DIR/node.crt"
    install -m 644 -o root -g clickhouse "$tmp/ca.crt" "$CERT_DIR/ca.crt"
    rm -rf "$tmp"
    tls_config
    say "certificate valid until $(openssl x509 -enddate -noout -in "$CERT_DIR/node.crt" | cut -d= -f2); ClickHouse TLS on 8443 and 9440"
}

# once the master uses TLS: the plain port is closed to it
close_plain() {
    # shellcheck disable=SC1090
    . "$CONF"
    [ -f "$TLS_FILE" ] || die "no TLS yet: run '$0 cert' first"
    command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active" || die "the firewall (ufw) is not active"
    ufw delete allow from "$(master_addr)" to any port 8123 proto tcp >/dev/null 2>&1 || true
    ufw delete allow proto tcp from "$(master_addr)" to any port 8123 >/dev/null 2>&1 || true
    say "plain ClickHouse (8123) closed to the master; it reaches this node on 8443 (TLS) only"
}

cmd_run() {
    [ -f "$CONF" ] || die "not joined yet: $0 join ..."
    local n=0
    while true; do
        # a data lake node checks its layout every minute (and at start)
        if [ $((n % 6)) = 0 ]; then layout_once >/dev/null 2>&1 || say "layout not applied (master unreachable?)"; fi
        # and its certificate every hour (and at start): renewed with 30 days left
        if [ $((n % 360)) = 0 ]; then cert_once >/dev/null 2>&1 || say "certificate not renewed (master unreachable?)"; fi
        beat_once >/dev/null 2>&1 || say "heartbeat not delivered (master unreachable?)"
        n=$((n + 1))
        sleep "$EVERY"
    done
}

cmd_install_service() {
    [ -f "$CONF" ] || die "not joined yet"
    local self; self=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")
    if [ "$OS" = Darwin ]; then
        local plist=/Library/LaunchDaemons/com.provigil.node.plist
        cat > "$plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.provigil.node</string>
  <key>ProgramArguments</key><array><string>/bin/bash</string><string>$self</string><string>run</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>/var/log/provigil-node.log</string>
</dict></plist>
EOF
        launchctl bootout system "$plist" 2>/dev/null || true
        launchctl bootstrap system "$plist"
    else
        cat > /etc/systemd/system/provigil-node.service <<EOF
[Unit]
Description=ProVigil node heartbeat
After=network-online.target
Wants=network-online.target
[Service]
ExecStart=/bin/bash $self run
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
        systemctl daemon-reload
        systemctl enable --now provigil-node.service
    fi
    say "heartbeat service started"
}

case "${1:-}" in
    join) shift; cmd_join "$@" ;;
    run) cmd_run ;;
    beat) [ -f "$CONF" ] || die "not joined yet"; beat_once; echo ;;   # one heartbeat, the master's answer shown
    layout) [ -f "$CONF" ] || die "not joined yet"; layout_once ;;     # a data lake node: fetch and apply its ClickHouse layout now
    cert) [ -f "$CONF" ] || die "not joined yet"; cert_once ;;         # a data lake node: get or renew its certificate now (TLS on)
    close-plain) [ -f "$CONF" ] || die "not joined yet"; close_plain ;; # once the master uses TLS: close plain 8123 to it
    install-service) cmd_install_service ;;
    status) [ -f "$CONF" ] && grep -v '^SECRET=' "$CONF" || echo "not joined" ;;
    *) sed -n '2,10p' "$0"; exit 2 ;;
esac
