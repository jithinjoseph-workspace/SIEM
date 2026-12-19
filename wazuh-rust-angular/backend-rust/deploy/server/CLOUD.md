# ProVigil in our cloud: setup guide

One ProVigil server in a cloud serves many clients. Each client is a tenant with its own database.
At the client's site run only the agents (EDR) and the collectors (SIEM); they call out to the cloud.

```
Client's site                                        Our cloud
PCs with the ProVigil agent ------------------\
Firewalls, Linux servers -> Linux collector ----> internet, 8443 and 8089 -> ProVigil server
Windows PCs -> Windows collector -------------/                              one database per client
```

Examples use `soc.example.com` (the server's public name) and `203.0.113.9` (its public address).

**Status, 2026-12-15:** 1.0.51 was installed with `--domain` from start to finish on a clean Ubuntu 24.04
(offline kit, SIEM licence): certificate names, sign-in, licensed modules, threat feeds and Sigma rules are
right. Not yet tried: a real cloud machine, agents over the internet, NDR in the same install. Do the trial
in step 8 before the first client.

## 1. Before you start

- [ ] ProVigil 1.0.51 or newer (older releases do not have `--domain`).
- [ ] A licence for **our own company** as its tenant, with the modules we sell. Make it in the console
      where ProVigil issues licences: `/admin/tenants`, the licence button of that tenant, **Licence file**.
      Clients we host do not need a licence file; their modules are set in step 6. The licence's number
      of PCs is for the whole server.
- [ ] A domain name we control.
- [ ] A password of at least 12 characters for the super admin.

## 2. The server

| | Start with |
|---|---|
| System | Ubuntu 24.04 |
| Processor and memory | 8 cores, 32 GB |
| Disk | 1 TB SSD, with the cloud's disk encryption on |
| Address | A fixed public IPv4 address (AWS: Elastic IP; Azure: static public IP) |

This size is an estimate, not a measurement. Events a day and how long they are kept decide the disk:
watch it in the first weeks (`/admin/telemetry`).

## 3. Name and firewall

1. In DNS create an **A record**: `soc.example.com` -> `203.0.113.9`. No AAAA record. With Cloudflare
   choose **DNS only** (grey cloud), not the proxy.
2. Wait until `getent ahostsv4 soc.example.com` on the server prints the address.
3. Set these rules in the **cloud's firewall** (security group). Do not rely on `ufw` on the server:
   Docker's published ports go past it.

| Port (TCP) | Open to | For |
|---|---|---|
| 443 | Users of the console; best only our office and the clients' offices | Console |
| 80 | Everyone | Certificate renewal, and a redirect to 443 |
| 8443, 8089 | Everyone, or the clients' sites when their addresses are fixed | Agents and collectors |
| 22 | Our office only | Administration |

Keep everything else closed. The server also listens on 514, 601, 6514, 9201, 3000 and 3080; clients'
devices send their logs to the collector at their site, never straight to the cloud over plain syslog.

Nothing may end TLS in front of 8443 and 8089 (no Cloudflare proxy, no HTTPS load balancer): there
agents expect ProVigil's own certificate. A load balancer that passes TCP through is fine.

**Agents on 443 (only where Caddy is in front: docker-compose.yml).** In `.env` set
`AGENT_PUBLIC_PORT=443`, `GATEWAY_PROXY_KEY` (a long random value) and, as above, `SITE_DOMAIN` and
`GATEWAY_PUBLIC_HOSTS`. Agents and collectors installed from then on use `soc.example.com:443` for
HTTPS and gRPC. Those installed earlier keep 8443 and 8089 until they are installed again; then close
both. An isolated PC cannot look names up: it uses the address the name had last, so keep the server's
public address fixed.

## 4. Install

```
sudo bash provigil-install.sh --role allinone --licence licence.jwt --domain soc.example.com
```

It asks for the first tenant admin and the super admin's password. `--domain` writes into
`/opt/provigil/.env`, and a later reinstall keeps it:

| Setting | Value | Used for |
|---|---|---|
| `SITE_DOMAIN` | the name | Install commands, kits, the server's certificate |
| `GATEWAY_PUBLIC_HOSTS` | the name and the public address | The only addresses agents are told. The address is there for an isolated PC, which cannot look names up |

Check:

```
sudo docker exec siem-api printenv GATEWAY_PUBLIC_HOSTS
openssl s_client -connect soc.example.com:8443 </dev/null 2>/dev/null | openssl x509 -noout -ext subjectAltName
```

The first prints the name and the address; the second lists both among the certificate's names.

### Or: everything on port 443, with Caddy

Caddy gets the public certificate by itself (skip step 5), and the firewall opens only 80 and 443.

```
curl -fsSL https://raw.githubusercontent.com/jithinjoseph-workspace/SIEM/merge-test-working/host-docker.sh -o host-docker.sh
sudo bash host-docker.sh --domain soc.example.com --one-port --engines 3
```

It installs Docker and downloads the settings (to `/opt/provigil`), the images and the Linux
collector's OVA. The first super admin password is `SUPER_ADMIN_PASS` in
`/opt/provigil/wazuh-rust-angular/.env`; keep that file safe. To update, run the same two lines, the
second without options. One to three NDR engines: `--engines`, or later the console's Platform
admin > Engines page (a systemd unit, `provigil-engines.path`, carries out what it asks; its log:
`journalctl -u provigil-engines`).

## 5. The console's certificate

The installer makes a self-signed one, which browsers warn about. Replace it with one from
Let's Encrypt. The console is away for about 10 seconds each time; agents do not notice.

```
sudo apt install -y certbot
sudo certbot certonly --standalone -d soc.example.com \
  --pre-hook  "docker stop ndr-nginx" \
  --deploy-hook 'install -m 644 "$RENEWED_LINEAGE/fullchain.pem" /opt/provigil/config/nginx/ssl/ndr.crt && install -m 600 "$RENEWED_LINEAGE/privkey.pem" /opt/provigil/config/nginx/ssl/ndr.key' \
  --post-hook "docker start ndr-nginx"
sudo certbot renew --dry-run
```

Certbot keeps these commands and renews by itself. Then open `https://soc.example.com`: no warning.

## 6. Two-step sign-in, then each new client

First protect our own super admin: sign in, open the menu at the top right, **Two-step sign-in**, scan
the QR code with an authenticator app and keep the backup codes in a safe place. Ask every client's
tenant admin to do the same; it is each user's choice, the server does not force it yet.


1. `/admin/tenants`: **create the tenant** (company name and ID), then set its licensed features.
2. `/admin/users`: create the client's tenant admin.
3. `/admin/retention`: set how long this client's data is kept, as its contract says.
4. As that tenant admin, `/tenant-admin/agent-deployment`:
   - **EDR:** create a deployment token and download the kit for the PCs.
   - **SIEM:** create a collector token and download the Linux appliance or the Windows collector kit.
5. At the client's site:
   - The firewall lets 8443 and 8089 **out** to `soc.example.com`. Nothing is opened inwards; no VPN.
   - Each collector gets a **fixed local address** (or a reservation on the DHCP server), because the
     devices send their logs to it. The client's internet address may change at any time.
   - In the collector's setup screen enter `soc.example.com` and the token.
6. Check: `/analyst/siem-collectors` shows the collector and its computers; `/tenant-admin/agent-deployment`
   shows the PCs with an agent.

The collector guide is COLLECTOR.md, the PC kit's is GUIDE.md.

## 7. Running it

- **Backups:** switch on the cloud's daily disk snapshots and keep at least 14 days. For a second copy
  that nobody can delete, set up the archive store at `/admin/retention` (S3-compatible storage with
  Object Lock). The archive holds events and alerts, not the settings: it does not replace snapshots.
- **Restore test:** once a month start a new server from a snapshot, without giving it the public name,
  and sign in.
- **Keep `/opt/provigil/.env` in a safe place.** Without its `AGENT_KEYS_SECRET` stored passwords and
  keys cannot be read again, and users with two-step sign-in cannot sign in.
- **A user lost the phone and the backup codes:** their tenant admin turns two-step sign-in off in the
  user list (`/tenant-admin/users`); the super admin can do it for everyone (`/admin/users`, Edit).
  When it is the only super admin, do it on the server (here for the user `admin`):

  ```
  sudo docker exec -i clickhouse1 sh -c 'clickhouse-client --user ndr --password "$CLICKHOUSE_PASSWORD"' \
    <<< "INSERT INTO ndr.user_mfa (user_id, secret, backup) SELECT id, '', '' FROM ndr.users FINAL WHERE username = 'admin'"
  ```
- **Threat feeds with a key:** URLhaus, ThreatFox and MalwareBazaar need a free key from abuse.ch, OTX and
  AbuseIPDB their own. Write them in `/opt/provigil/.env` (`ABUSECH_AUTH_KEY=`, `OTX_API_KEY=`,
  `ABUSEIPDB_API_KEY=`), then 
  `cd /opt/provigil && sudo docker compose -f docker-compose.yml -f docker-compose.customer.yml up -d siem-api`. The Threat Intel
  page shows each feed's last sync. The server needs the internet for feeds and Sigma rules.
- **E-mail:** `/admin/smtp-config`. `/admin/telemetry` shows the server's health and the licence.
- **Moving the server:** install on the new one from a snapshot, change the A record, then run the
  installer again with `--domain`, so agents learn the new address. They follow the name.
- **Growing:** the database and the AI can move to their own machines (README.md).

## 8. Trial before the first client

Make a test tenant, then check each line:

- [ ] A PC with the agent, on another internet connection, appears and sends events.
- [ ] A Linux collector on that connection appears, and a test log arrives.
- [ ] Cut the collector's internet for 10 minutes: the logs of that time arrive afterwards, once.
- [ ] Isolate the PC, wait 10 minutes, release it from the console: it comes back.
- [ ] Restart the server: PC and collector come back by themselves.
- [ ] A user of the test tenant cannot see another tenant.
- [ ] Our super admin is asked for a code after the password.
- [ ] From outside, only the ports of step 3 answer (`nmap -Pn soc.example.com`).
- [ ] A snapshot was restored to a second server and you could sign in.

## 9. Known gaps

- **Two-step sign-in** is each user's choice; the server cannot force it yet. Limiting port 443 to
  known office addresses stays the better protection where that is possible.
- **One server:** when it is down, the console is down. Agents and collectors keep their data and send
  it later.
