# JARM: fingerprints of outside TLS servers (NDR)

Written 2026-12-15. Code: `jarm.rs` (the fingerprint), `jarm_scan.rs` (which servers, alerts).
API: `/api/ndr/tls-servers`, `/api/ndr/tls-servers/setting`. Page: `/analyst/tls-servers`.

## What it does

JARM describes a TLS server's software by how it answers ten unusual TLS hellos. Attack tools often
keep the same answers on every server they run on, so a server can be recognised when its address
and domain are new.

1. Every hour the engine looks in the client's traffic for outside TLS servers that its own
   computers used in the last 24 hours, on any port. Rarely used servers come first, at most 500.
2. It sends each one the ten hellos and turns the answers into a fingerprint of 62 characters.
3. It compares the fingerprint with the published ones of known attack tools.
4. A checked server is checked again after 7 days, or 2 days when it did not answer.

## What an alert means

A match is a hint, not proof: other software can have the same fingerprint.

| Match | Alert |
|---|---|
| attack tool's fingerprint | MEDIUM, score 55 |
| the same, and threat intelligence lists the address | HIGH, score 85 |
| fingerprint that ordinary servers have too (any Go program, for example) | none, only shown on the page |
| the same, and threat intelligence lists the address | HIGH, score 85 |

The alert names the first computer that connected, the server, and why. While computers still use the
server, the alert comes again at each check (7 days).

## Decisions

- **Off until the client switches it on.** The engine itself connects to the servers, from the
  client's or our own internet address. An attacker can notice that. An administrator decides.
- **Only outside addresses that were in the traffic.** Nobody can enter an address, and inside
  addresses are refused, so it cannot be used to reach inside systems.
- **Own code.** The old version never worked: servers refused its hello, and random bytes were part of
  its hash. The new one follows the public method; the tests hold the original tool's results.
- **The list is short on purpose.** Only fingerprints published by the method's authors
  (github.com/salesforce/jarm) and github.com/cedowens/C2-JARM. The old list had no source and could
  never match. Attack tools change, so the list ages: no match does not mean a server is safe.

## Checked

- All ten hellos are byte for byte those of the original tool.
- 3,997 sets of ordinary, cut and damaged answers give the original tool's result.
- Five live servers (four TLS setups and our own gateway) give the same fingerprint with both tools.

## Not checked

- Live client traffic, and a real server of an attack tool.
- Newer versions of the listed tools may have other fingerprints.
- The server needs outgoing internet access to the checked ports. Behind a firewall that blocks them
  every server shows "No answer".
