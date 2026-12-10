# NDR: port, session and service baselines

Tender gap row 2.4 (`tender-oetc-138-gap.md`). Built 2026-12-09 in `ndr-engine/src/detection/multiflow.rs`.

## Baselines

The existing daily baseline pass (and the first-day bootstrap) also writes two port metrics to `ndr_baselines`. In both, the port is stored as text in `value_s`.

- **`port_out`:** the ports each internal host connected to (Zeek conn), keyed by the host.
- **`port_in`:** the ports each internal host answered on, keyed by that host. A port counts only when the connection state shows the server replied (S1, S2, S3, SF, RSTO, RSTR). Refused and unanswered attempts are not counted.

Ports 49152 and up are ephemeral and are never stored.

## Detections

| Tag | Score | Window | Fires when | Silenced for |
|---|---|---|---|---|
| `new-port` | 30 (low) | last hour | An internal host contacts a port it has never contacted before | 24 h per host and port |
| `new-listening-port` | 50 (medium) | last hour | An internal host answers on a port it has never answered on before. This may be a new service or a backdoor. | 24 h per host and port |
| `long-session` | 40 (low) | last 10 min | A connection to an outside address was open for 8 hours or more | 24 h per pair |
| `nonstandard-port` | 55 (medium) | last 10 min | A known service runs on a port that is not its usual one | 1 h per source, service and port |

- `new-port` and `new-listening-port` run with the other baseline detections. Like those detections, they are skipped for a client until baselines exist. They also need the host to have port history on 3 different days, so a new host does not raise an alert for every port.
- `long-session` relies on Zeek writing a conn record only when the connection closes, so the duration is final.
- `nonstandard-port` reads the service from Zeek conn (`service`) or Suricata flow (`app_proto`).
  - 16 services are checked: http, ssl/tls, ssh, dns, ftp, smtp, rdp, smb, kerberos, ldap, ntp, snmp, mysql, irc, telnet, sip.
  - Unknown services are never flagged.
  - Web (http, ssl) on an unusual port counts only towards outside addresses, because internal web apps on odd ports are everyday.
  - TLS on 80 and HTTP on 443 stay with the existing `protocol-misuse` detection, so the same traffic does not raise two alerts.

The four tags are also:
- incident tags for SOAR (`ndr-engine/src/soar/mod.rs`);
- labelled on the Alerts page;
- covered by the suppression reload at start-up.

## Tests

- `odd_port` rules: `port_tests` in `multiflow.rs`.
- The query shapes: `port_tests` in `multiflow.rs`.

ndr-engine cannot link on Windows, so `odd_port` was also run standalone. The queries still need to be run against ClickHouse.
