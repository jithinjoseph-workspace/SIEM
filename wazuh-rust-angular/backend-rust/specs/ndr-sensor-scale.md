# Network sensor at scale

Built 2026-12-09 for OETC tender 138/2026, row 1.6 of `tender-oetc-138-gap.md`.

Code: `ndr/scripts/install-sensor.sh`, which covers both the installer and the sensor supervisor (`agent.py`) that it writes.

## Options

```
install-sensor.sh --cloud-url … --tenant-id … --api-key … \
  --interface eth1,eth2      # several capture ports: SPAN, TAP or packet-broker outputs
  --zeek-workers 4           # Zeek workers per interface, for busy links
```

- **One interface, one worker (the default).** Zeek runs as one process, as before, with the exclusion filter for the sensor's own traffic.
- **More than one worker, or more than one interface.** If Zeek has AF_PACKET (`zeek -N`), it runs as a zeekctl cluster:
  - one logger, one manager and one proxy;
  - N workers on each interface (`af_packet::<iface>`, FANOUT_HASH with a fanout id per interface, so each flow stays on one worker);
  - a 128 MB ring per worker.

  Live logs are in `/var/log/ndr/zeek-cluster/logger/` and Vector reads them there as well. Rotated logs go to `/var/log/ndr/zeek-archive`, kept for 2 days. The installer warns when there are more Zeek processes than CPUs. If Zeek has no AF_PACKET, the installer warns and Zeek stays on the first interface.
- **Suricata** gets one `-i` per interface; its AF_PACKET ring tuning was already in place.
- **Arkime** captures every interface (`interface=eth1;eth2`).
- **NIC tuning at every supervisor start** (ethtool settings do not survive a reboot):
  - promiscuous mode;
  - offloads off: rx/tx checksums, sg, tso, ufo, gso, gro, lro, and rx/tx VLAN, so that VLAN tags stay in the packets;
  - the receive ring at the NIC's maximum.

## Remote branches

Each branch runs its own sensor with the same command and ships its logs over HTTPS to the platform. The certificate is pinned on first contact. A branch with a small link can lower the volume by running Arkime with less disk, or none. One platform takes many sensors, and each sensor's events carry its own `sensor_id`.

## Encapsulated mirror traffic

Zeek and Suricata both decode GRE, ERSPAN (types I–III), VXLAN and 802.1Q / QinQ themselves, so a remote SPAN (ERSPAN) or a packet broker that tunnels traffic needs no extra setup. The offloads above keep the tags.

## Not done yet

- **Throughput not measured.** No line rate has been measured. It needs a lab run with traffic replay (tcpreplay at 1, 5 and 10 Gbit/s) per hardware size before figures go into the tender.
- **No exclusion filter in cluster mode.** The filter for the sensor's own traffic is not applied (`shortcut:` in `start_zeek`).
- **Not tested against the real tools.** ERSPAN, GRE and QinQ decoding rely on Zeek's and Suricata's built-in support.
