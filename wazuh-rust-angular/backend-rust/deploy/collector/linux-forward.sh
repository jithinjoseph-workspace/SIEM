#!/bin/sh
# ProVigil: forward this Linux computer's logs to a ProVigil Collector appliance
# (specs/provigil-collector-ova.md, section 5). Nothing of ProVigil is installed here: rsyslog
# (already on almost every distribution) forwards the system log, the journal and the audit log.
#
#   sudo sh linux-forward.sh --collector collector.site.local --ca collector-ca.pem
#   sudo sh linux-forward.sh --collector 10.1.0.20 --plain-tcp          # no TLS (port 514)
#   sudo sh linux-forward.sh --uninstall
#
# Options:
#   --collector HOST   the appliance's name or address (TLS checks the certificate against it)
#   --port N           default 6514 with TLS, 514 with --plain-tcp
#   --ca FILE          the appliance's CA certificate (PEM), needed for TLS
#   --cert FILE --key FILE   this computer's client certificate, when the appliance requires one
#   --plain-tcp        plain TCP instead of TLS (only on trusted networks)
#   --no-audit         do not add the ProVigil audit rules
#   --no-exec          audit rules without program starts (busy servers)
#   --uninstall        remove what this script added
set -eu

CONF=/etc/rsyslog.d/60-provigil.conf
RULES=/etc/audit/rules.d/60-provigil.rules
DIR=/etc/provigil
COLLECTOR="" PORT="" CA="" CERT="" KEY="" PLAIN=0 AUDIT=1 EXEC=1 UNINSTALL=0

die() { echo "linux-forward: $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --collector) COLLECTOR="${2:-}"; shift 2 ;;
    --port) PORT="${2:-}"; shift 2 ;;
    --ca) CA="${2:-}"; shift 2 ;;
    --cert) CERT="${2:-}"; shift 2 ;;
    --key) KEY="${2:-}"; shift 2 ;;
    --plain-tcp) PLAIN=1; shift ;;
    --no-audit) AUDIT=0; shift ;;
    --no-exec) EXEC=0; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
done

[ "$(id -u)" = 0 ] || die "run as root"

restart_rsyslog() { systemctl restart rsyslog 2>/dev/null || service rsyslog restart 2>/dev/null || echo "linux-forward: restart rsyslog yourself (no systemctl or service here)" >&2; }

if [ "$UNINSTALL" = 1 ]; then
  rm -f "$CONF" "$RULES"
  if [ -f "$DIR/audit-syslog-plugin" ]; then
    p="$(cat "$DIR/audit-syslog-plugin")"
    [ -f "$p" ] && sed -i 's/^active *=.*/active = no/' "$p"
    service auditd restart >/dev/null 2>&1 || systemctl restart auditd >/dev/null 2>&1 || true
  fi
  rm -rf "$DIR"
  command -v augenrules >/dev/null 2>&1 && augenrules --load >/dev/null 2>&1 || true
  restart_rsyslog
  echo "ProVigil forwarding removed."
  exit 0
fi

[ -n "$COLLECTOR" ] || die "--collector is needed"
# the name goes into the rsyslog configuration: only a host name or an address
echo "$COLLECTOR" | grep -Eq '^[A-Za-z0-9.:_-]+$' || die "--collector must be a host name or an address"
if [ -z "$PORT" ]; then [ "$PLAIN" = 1 ] && PORT=514 || PORT=6514; fi
echo "$PORT" | grep -Eq '^[0-9]+$' || die "--port must be a number"
if [ "$PLAIN" = 0 ]; then
  [ -n "$CA" ] && [ -r "$CA" ] || die "--ca FILE is needed for TLS (or use --plain-tcp)"
  if [ -n "$CERT$KEY" ]; then [ -r "$CERT" ] && [ -r "$KEY" ] || die "--cert and --key go together"; fi
fi

pkg_install() {
  if command -v apt-get >/dev/null 2>&1; then DEBIAN_FRONTEND=noninteractive apt-get install -y "$@" >/dev/null
  elif command -v dnf >/dev/null 2>&1; then dnf install -y "$@" >/dev/null
  elif command -v yum >/dev/null 2>&1; then yum install -y "$@" >/dev/null
  elif command -v zypper >/dev/null 2>&1; then zypper --non-interactive install "$@" >/dev/null
  else die "install $* by hand, then run this again"; fi
}

command -v rsyslogd >/dev/null 2>&1 || pkg_install rsyslog
if [ "$PLAIN" = 0 ] && ! ls /usr/lib*/rsyslog/lmnsd_gtls.so /usr/lib/*/rsyslog/lmnsd_gtls.so >/dev/null 2>&1; then
  pkg_install rsyslog-gnutls
fi

mkdir -p "$DIR"
chmod 755 "$DIR"
TLS_GLOBAL="" TLS_ACTION=""
if [ "$PLAIN" = 0 ]; then
  cp "$CA" "$DIR/collector-ca.pem"; chmod 644 "$DIR/collector-ca.pem"
  if grep -rqs DefaultNetstreamDriverCAFile /etc/rsyslog.conf /etc/rsyslog.d/ 2>/dev/null; then
    echo "linux-forward: warning: another rsyslog file sets the TLS CA already; ProVigil's is used for this action only if your rsyslog supports StreamDriver.CAFile" >&2
  fi
  TLS_GLOBAL="global(DefaultNetstreamDriver=\"gtls\" DefaultNetstreamDriverCAFile=\"$DIR/collector-ca.pem\""
  if [ -n "$CERT" ]; then
    cp "$CERT" "$DIR/client.pem"; cp "$KEY" "$DIR/client.key"
    chmod 644 "$DIR/client.pem"; chmod 600 "$DIR/client.key"
    TLS_GLOBAL="$TLS_GLOBAL DefaultNetstreamDriverCertFile=\"$DIR/client.pem\" DefaultNetstreamDriverKeyFile=\"$DIR/client.key\""
  fi
  TLS_GLOBAL="$TLS_GLOBAL)"
  TLS_ACTION="StreamDriver=\"gtls\" StreamDriverMode=\"1\" StreamDriverAuthMode=\"x509/name\" StreamDriverPermittedPeers=\"$COLLECTOR\""
fi

# audit events reach rsyslog through auditd's own syslog plugin: rsyslog often runs as an
# unprivileged user (Ubuntu) and cannot read /var/log/audit/audit.log, so reading the file is only
# the fallback when the plugin is missing
audit_plugin() { for p in /etc/audit/plugins.d/syslog.conf /etc/audisp/plugins.d/syslog.conf; do [ -f "$p" ] && { echo "$p"; return 0; }; done; return 1; }
AUDIT_INPUT="" PLUGIN=""
if [ "$AUDIT" = 1 ]; then
  command -v auditctl >/dev/null 2>&1 || pkg_install auditd 2>/dev/null || pkg_install audit 2>/dev/null || echo "linux-forward: auditd not installed; no audit events" >&2
  audit_plugin >/dev/null || pkg_install audispd-plugins 2>/dev/null || true
  PLUGIN="$(audit_plugin || true)"
  if [ -z "$PLUGIN" ] && [ -e /var/log/audit/audit.log ]; then
    AUDIT_INPUT='module(load="imfile")
input(type="imfile" File="/var/log/audit/audit.log" Tag="auditd:" Facility="local6" Severity="info")'
  fi
fi

TMP="$CONF.tmp"
cat > "$TMP" <<EOF
# ProVigil: forwarding to the collector appliance $COLLECTOR (written by linux-forward.sh;
# remove with linux-forward.sh --uninstall). The journal reaches rsyslog through its usual input.
$TLS_GLOBAL
$AUDIT_INPUT
# RFC 5424 keeps this computer's name in every line; the disk queue keeps logs while the
# collector is unreachable (up to 1 GB) and across restarts
action(type="omfwd" target="$COLLECTOR" port="$PORT" protocol="tcp" $TLS_ACTION
       template="RSYSLOG_SyslogProtocol23Format"
       queue.type="LinkedList" queue.filename="provigil_fwd" queue.maxDiskSpace="1g"
       queue.saveOnShutdown="on" action.resumeRetryCount="-1" action.resumeInterval="10")
EOF
mv "$TMP" "$CONF"
# rsyslog checks the whole configuration with ours in place; on a failure ours is taken out again
if ! rsyslogd -N1 >/dev/null 2>&1; then
  rm -f "$CONF"
  die "rsyslog rejects the configuration (see: rsyslogd -N1); nothing changed"
fi
chmod 644 "$CONF"

if [ "$AUDIT" = 1 ]; then
  if [ -n "$PLUGIN" ]; then
    # remembered so --uninstall turns it off again (only if it was off before)
    grep -Eq '^active *= *yes' "$PLUGIN" || echo "$PLUGIN" > "$DIR/audit-syslog-plugin"
    sed -i -e 's/^active *=.*/active = yes/' -e 's/^args *=.*/args = LOG_LOCAL6/' "$PLUGIN"
    grep -q '^args' "$PLUGIN" || echo "args = LOG_LOCAL6" >> "$PLUGIN"
  fi
  if [ -d /etc/audit/rules.d ]; then
    {
      echo "## ProVigil audit rules (linux-forward.sh)"
      echo "-w /etc/passwd -p wa -k identity"
      echo "-w /etc/shadow -p wa -k identity"
      echo "-w /etc/group -p wa -k identity"
      echo "-w /etc/gshadow -p wa -k identity"
      echo "-w /etc/sudoers -p wa -k privilege"
      echo "-w /etc/sudoers.d/ -p wa -k privilege"
      echo "-w /etc/ssh/sshd_config -p wa -k sshd"
      echo "-w /root/.ssh/ -p wa -k ssh_keys"
      echo "-w /etc/cron.d/ -p wa -k cron"
      echo "-w /etc/crontab -p wa -k cron"
      echo "-w /etc/systemd/system/ -p wa -k services"
      echo "-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k modules"
      if [ "$EXEC" = 1 ]; then
        echo "-a always,exit -F arch=b64 -S execve -F auid>=1000 -F auid!=unset -k exec"
        echo "-a always,exit -F arch=b64 -S execve -F euid=0 -F auid>=1000 -F auid!=unset -k exec_root"
      fi
    } > "$RULES"
    chmod 640 "$RULES"
    command -v augenrules >/dev/null 2>&1 && augenrules --load >/dev/null 2>&1 || true
  fi
  # auditd reads its plugins at start; RHEL refuses "systemctl restart auditd", "service" works
  [ -n "$PLUGIN" ] && { service auditd restart >/dev/null 2>&1 || systemctl restart auditd >/dev/null 2>&1 || echo "linux-forward: restart auditd yourself to start sending audit events" >&2; }
fi

restart_rsyslog
logger -t provigil-test "ProVigil forwarding test from $(hostname)"
echo "ProVigil forwarding on: $COLLECTOR:$PORT ($( [ "$PLAIN" = 1 ] && echo plain TCP || echo TLS ))."
echo "A test line was sent; it shows in ProVigil under this computer's name within a minute."
