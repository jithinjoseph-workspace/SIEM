#!/bin/sh
# ProVigil data lake (PC 2): installs ClickHouse on Ubuntu 22.04/24.04, open only to the master.
#
#   sudo ./install-datalake.sh --master-ip 192.168.1.10 [--peer-ip 192.168.1.21 ...] [--listen-ip ADDR] [--password-file FILE] [--keep-days 14] [--no-firewall] [--with-valkey] [--joining] [--warm-dir /mnt/warm]
#
# Network zone (specs/provigil-encryption.md, E1): ClickHouse and Valkey listen only on 127.0.0.1 and
# the address facing the master (--listen-ip; found from the route to the master otherwise). The
# firewall denies everything incoming except SSH, the master and the other data lake nodes
# (--peer-ip, once per node: query, replication and coordination ports). ClickHouse's MySQL and
# PostgreSQL ports are switched off.
#
# --warm-dir: the warm tier's disk (specs/provigil-retention.md, R2), a second, cheaper disk mounted
# there; default /var/lib/clickhouse-warm on the main disk. Every data lake node gets the same storage
# policy, so tables can switch to it on all of them. Run again with it to add or move the warm disk
# (move the folder's contents first).
# --joining: one more data lake node of a running system (with --password-file: the same password as
# the first). It creates no tables: once the master's layout is applied, the master gives it the
# tables and they fill from the other nodes (specs/provigil-nodes.md, N4d).
#
# --with-valkey: also the master's session store (a Windows master: Valkey has no Windows build),
# a Redis-compatible server with a password, port 6379 open to the master only.
#
# Needs next to it (the server kit has them): init.sql, ndr-cluster.xml, ndr-compat-profile.xml,
# backup-datalake.sh. Prints the three settings the master needs (CLICKHOUSE_URL/USER/PASSWORD).
# The password is generated unless --password-file is given; it is shown once and stored only as
# a SHA-256 hash in ClickHouse's settings. Run again safely: every step checks what is there.
set -eu

MASTER_IP=""; PEERS=""; LISTEN_IP=""; PASSWORD_FILE=""; KEEP_DAYS=14; FIREWALL=1; VALKEY=0; WARM_DIR=/var/lib/clickhouse-warm
while [ $# -gt 0 ]; do
    case "$1" in
        --master-ip) MASTER_IP="${2:-}"; shift 2 ;;
        --peer-ip) PEERS="$PEERS ${2:-}"; shift 2 ;;
        --listen-ip) LISTEN_IP="${2:-}"; shift 2 ;;
        --password-file) PASSWORD_FILE="${2:-}"; shift 2 ;;
        --keep-days) KEEP_DAYS="${2:-}"; shift 2 ;;
        --no-firewall) FIREWALL=0; shift ;;
        --with-valkey) VALKEY=1; shift ;;
        --joining) JOINING=1; shift ;;
        --warm-dir) WARM_DIR="${2:-}"; shift 2 ;;
        *) echo "unknown option $1"; exit 2 ;;
    esac
done

say() { echo "[provigil] $*"; }
die() { echo "[provigil] ERROR: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run as root (sudo)"
. /etc/os-release 2>/dev/null || true
[ "${ID:-}" = ubuntu ] || die "Ubuntu is required (found ${ID:-unknown})"
# an IPv4 address: each part 0-255 (it goes into the firewall and the settings files)
ipv4() {
    echo "$1" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$' || return 1
    for p in $(echo "$1" | tr . ' '); do [ "$p" -le 255 ] || return 1; done
}
ipv4 "$MASTER_IP" || die "--master-ip must be the master's IPv4 address"
for p in $PEERS; do ipv4 "$p" || die "--peer-ip $p is not an IPv4 address"; done
# the address facing the master: the only network address the databases listen on
[ -n "$LISTEN_IP" ] || LISTEN_IP=$(ip -4 route get "$MASTER_IP" 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n1)
ipv4 "$LISTEN_IP" || die "could not find this machine's address towards $MASTER_IP; give it with --listen-ip"
ip -4 addr show 2>/dev/null | grep -q "inet $LISTEN_IP/" || die "--listen-ip $LISTEN_IP is not an address of this machine"
case "$KEEP_DAYS" in ''|*[!0-9]*) die "--keep-days must be a number";; esac
# an absolute path, no XML or shell specials (it goes into the ClickHouse config)
echo "$WARM_DIR" | grep -Eq '^/[A-Za-z0-9._/-]+$' || die "--warm-dir must be an absolute path"
WARM_DIR="${WARM_DIR%/}/"

HERE=$(cd "$(dirname "$0")" && pwd)
FILES="$HERE"; [ -f "$FILES/init.sql" ] || FILES="$HERE/../../../clickhouse"
for f in init.sql ndr-cluster.xml ndr-compat-profile.xml; do [ -f "$FILES/$f" ] || die "$f not found next to this script"; done
[ -f "$HERE/backup-datalake.sh" ] || die "backup-datalake.sh not found next to this script"

# 1. ClickHouse from its own signed package repository
if ! command -v clickhouse-server >/dev/null 2>&1; then
    say "installing ClickHouse"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -q
    apt-get install -y -q apt-transport-https ca-certificates curl gnupg
    curl -fsSL 'https://packages.clickhouse.com/rpm/lts/repodata/repomd.xml.key' | gpg --dearmor --yes -o /usr/share/keyrings/clickhouse-keyring.gpg
    echo "deb [signed-by=/usr/share/keyrings/clickhouse-keyring.gpg arch=$(dpkg --print-architecture)] https://packages.clickhouse.com/deb lts main" > /etc/apt/sources.list.d/clickhouse.list
    apt-get update -q
    apt-get install -y -q clickhouse-server clickhouse-client
else
    say "ClickHouse is already installed"
fi

# 2. the ProVigil user: a random password unless one is given
if [ -n "$PASSWORD_FILE" ]; then
    PASSWORD=$(head -n1 "$PASSWORD_FILE")
elif [ -f /etc/clickhouse-server/users.d/provigil.xml ]; then
    PASSWORD=""   # already installed: keep the existing password (only its hash is stored)
else
    PASSWORD=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
fi
[ -z "$PASSWORD" ] || [ ${#PASSWORD} -ge 16 ] || die "the password must have at least 16 characters"

cp "$FILES/ndr-cluster.xml" /etc/clickhouse-server/config.d/ndr-cluster.xml
cp "$FILES/ndr-compat-profile.xml" /etc/clickhouse-server/users.d/ndr-compat-profile.xml
cat > /etc/clickhouse-server/config.d/provigil-listen.xml <<EOF
<clickhouse>
    <!-- this machine and the address facing the master only; the firewall limits who connects -->
    <listen_host>127.0.0.1</listen_host>
    <listen_host>$LISTEN_IP</listen_host>
    <interserver_http_host>$LISTEN_IP</interserver_http_host>
    <!-- not used by ProVigil -->
    <mysql_port remove="1"/>
    <postgresql_port remove="1"/>
</clickhouse>
EOF
# the warm tier: the same policy on every node; the hot volume keeps the name `default` so tables on
# the default policy may switch to it. Never remove this file once tables use it: ClickHouse would not start.
mkdir -p "$WARM_DIR"
chown clickhouse:clickhouse "$WARM_DIR"
cat > /etc/clickhouse-server/config.d/provigil-storage.xml <<EOF
<clickhouse>
    <storage_configuration>
        <disks>
            <warm><path>$WARM_DIR</path></warm>
        </disks>
        <policies>
            <provigil_tiered>
                <volumes>
                    <default><disk>default</disk></default>
                    <warm><disk>warm</disk></warm>
                </volumes>
                <move_factor>0</move_factor>
            </provigil_tiered>
        </policies>
    </storage_configuration>
</clickhouse>
EOF
if [ -n "$PASSWORD" ]; then
    HASH=$(printf '%s' "$PASSWORD" | sha256sum | cut -d' ' -f1)
    cat > /etc/clickhouse-server/users.d/provigil.xml <<EOF
<clickhouse>
    <users>
        <provigil>
            <password_sha256_hex>$HASH</password_sha256_hex>
            <networks>
                <ip>$MASTER_IP</ip>
                <ip>127.0.0.1</ip>
                <ip>::1</ip>
            </networks>
            <profile>default</profile>
            <quota>default</quota>
            <access_management>1</access_management>
        </provigil>
        <!-- the built-in user: this machine only (the installer and restores run as it) -->
        <default>
            <networks replace="replace">
                <ip>127.0.0.1</ip>
                <ip>::1</ip>
            </networks>
        </default>
    </users>
</clickhouse>
EOF
fi
# the daily backup's own user: reads and backs up, from this machine only, nothing else (E5); a new
# password on every run, kept in a root-only client settings file
BK_PASS=$(openssl rand -hex 24)
cat > /etc/clickhouse-server/users.d/provigil-backup.xml <<EOF
<clickhouse>
    <users>
        <provigil_backup>
            <password_sha256_hex>$(printf '%s' "$BK_PASS" | sha256sum | cut -d' ' -f1)</password_sha256_hex>
            <networks><ip>127.0.0.1</ip><ip>::1</ip></networks>
            <profile>default</profile>
            <quota>default</quota>
            <grants><query>GRANT SELECT, SHOW, BACKUP ON *.*</query></grants>
        </provigil_backup>
    </users>
</clickhouse>
EOF
install -d -m 700 /etc/provigil
( umask 077; printf '<clickhouse>\n    <user>provigil_backup</user>\n    <password>%s</password>\n</clickhouse>\n' "$BK_PASS" > /etc/provigil/backup-client.xml )
unset BK_PASS
chown -R clickhouse:clickhouse /etc/clickhouse-server/config.d /etc/clickhouse-server/users.d

# 3. start, then the schema (every statement is IF NOT EXISTS)
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl enable clickhouse-server >/dev/null 2>&1 || true
    systemctl restart clickhouse-server
else
    die "systemd is required"
fi
i=0; until clickhouse-client -q "SELECT 1" >/dev/null 2>&1; do i=$((i+1)); [ $i -lt 60 ] || die "ClickHouse did not start (journalctl -u clickhouse-server)"; sleep 1; done
if [ "${JOINING:-0}" = 1 ]; then
    say "joining data lake node: no tables now; the master creates them once this node has its layout"
else
clickhouse-client --multiquery < "$FILES/init.sql"
# the NDR module's schema, when the installer kit has it (after the SIEM one: the shared users and
# tenants tables then get the NDR columns; every statement is IF NOT EXISTS)
if [ -f "$FILES/ndr-init.sql" ]; then clickhouse-client --multiquery < "$FILES/ndr-init.sql" >/dev/null; fi
fi
say "schema ready: $(clickhouse-client -q "SELECT count() FROM system.tables WHERE database = 'ndr'") tables in ndr"

# 3b. the session store of a Windows master (--with-valkey): password kept across reinstalls
VK_PASS=""
if [ "$VALKEY" = 1 ]; then
    command -v redis-server >/dev/null 2>&1 || apt-get install -y -q redis-server >/dev/null
    VK_PASS=$(sed -n 's/^requirepass //p' /etc/redis/provigil.conf 2>/dev/null | head -1)
    [ -n "$VK_PASS" ] || VK_PASS=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
    printf 'bind 127.0.0.1 %s\nprotected-mode yes\nrequirepass %s\n' "$LISTEN_IP" "$VK_PASS" > /etc/redis/provigil.conf
    chown redis:redis /etc/redis/provigil.conf; chmod 640 /etc/redis/provigil.conf
    grep -q '^include /etc/redis/provigil.conf' /etc/redis/redis.conf || echo 'include /etc/redis/provigil.conf' >> /etc/redis/redis.conf
    systemctl enable redis-server >/dev/null 2>&1 || true
    systemctl restart redis-server
    i=0; until redis-cli -a "$VK_PASS" --no-auth-warning ping 2>/dev/null | grep -q PONG; do i=$((i+1)); [ $i -lt 30 ] || die "the session store did not start (journalctl -u redis-server)"; sleep 1; done
    say "session store ready (port 6379, password set)"
fi

# 4. firewall: everything incoming denied except SSH, the master and the other data lake nodes
if [ "$FIREWALL" = 1 ]; then
    command -v ufw >/dev/null 2>&1 || apt-get install -y -q ufw
    ufw default deny incoming >/dev/null
    ufw default allow outgoing >/dev/null
    ufw allow OpenSSH >/dev/null
    ufw allow from "$MASTER_IP" to any port 8123 proto tcp comment 'ProVigil master: ClickHouse' >/dev/null
    # 8443: ClickHouse with mutual TLS, once the node has its certificate (provigil-node.sh cert)
    ufw allow from "$MASTER_IP" to any port 8443 proto tcp comment 'ProVigil master: ClickHouse TLS' >/dev/null
    if [ "$VALKEY" = 1 ]; then ufw allow from "$MASTER_IP" to any port 6379 proto tcp comment 'ProVigil master: Valkey' >/dev/null; fi
    # other data lake nodes: queries (8123, 9000; TLS 9440), replication (9009; TLS 9010), coordination (9181, 9234)
    for p in $PEERS; do
        for port in 8123 9000 9009 9010 9181 9234 9440; do
            ufw allow from "$p" to any port "$port" proto tcp comment 'ProVigil data lake node' >/dev/null
        done
    done
    ufw --force enable >/dev/null
    say "firewall: incoming denied except SSH, ClickHouse 8123 from $MASTER_IP${PEERS:+, data lake nodes$PEERS}"
fi

# 4b. check: no database port listens on every address
OPEN=$(ss -ltnH 2>/dev/null | awk '{print $4}' | grep -E '^(0\.0\.0\.0|\*|\[::\]):(8123|8443|9000|9004|9005|9009|9010|9440|6379)$' || true)
[ -z "$OPEN" ] || say "WARNING: still listening on every address: $OPEN (check other files in /etc/clickhouse-server/config.d and /etc/redis)"
say "databases listen only on 127.0.0.1 and $LISTEN_IP"

# 5. daily backups at 02:15
install -d -m 755 /opt/provigil
install -m 755 "$HERE/backup-datalake.sh" /opt/provigil/backup-datalake.sh
echo "15 2 * * * root KEEP_DAYS=$KEEP_DAYS CH='clickhouse-client --config-file /etc/provigil/backup-client.xml' /opt/provigil/backup-datalake.sh >> /var/log/provigil-backup.log 2>&1" > /etc/cron.d/provigil-backup
chmod 644 /etc/cron.d/provigil-backup
say "daily backup at 02:15 into /var/lib/clickhouse/backups, kept $KEEP_DAYS days (copy that folder off this machine)"

say "done. Settings for the master's .env:"
echo "CLICKHOUSE_URL=http://$LISTEN_IP:8123"
echo "CLICKHOUSE_USER=provigil"
[ "$VALKEY" = 1 ] && echo "VALKEY_URL=redis://:$VK_PASS@$LISTEN_IP:6379"
if [ -n "$PASSWORD" ] && [ -z "$PASSWORD_FILE" ]; then
    echo "CLICKHOUSE_PASSWORD=$PASSWORD"
    say "the password is shown only now: put it in the master's .env, then clear this screen"
elif [ -z "$PASSWORD" ]; then
    say "the existing password was kept"
fi
