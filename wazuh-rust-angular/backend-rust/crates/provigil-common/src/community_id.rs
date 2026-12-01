//! Community ID v1 (the flow hash Zeek and Suricata write): the same connection seen by an agent
//! on the host and by an NDR sensor on the wire gets the same id, which is what joins a host's
//! process to the network detection about its connection (specs/xdr-correlation-and-noise.md, 4.4).

use std::net::IpAddr;

use base64::Engine;
use sha1::{Digest, Sha1};

/// `1:<base64(sha1(seed, addresses, protocol, ports))>` for TCP, UDP or SCTP, seed 0 (Zeek's and
/// Suricata's default). The endpoints are ordered (lower address first, then lower port) so both
/// directions of a connection give the same id. None for another protocol or mixed IPv4/IPv6.
pub fn community_id(proto: &str, src: IpAddr, sport: u16, dst: IpAddr, dport: u16) -> Option<String> {
    let proto: u8 = match proto.to_ascii_lowercase().as_str() {
        "tcp" => 6,
        "udp" => 17,
        "sctp" => 132,
        _ => return None,
    };
    let (a, b) = match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => (s.octets().to_vec(), d.octets().to_vec()),
        (IpAddr::V6(s), IpAddr::V6(d)) => (s.octets().to_vec(), d.octets().to_vec()),
        _ => return None,
    };
    let ((a, ap), (b, bp)) = if (&a, sport) <= (&b, dport) { ((a, sport), (b, dport)) } else { ((b, dport), (a, sport)) };
    let mut h = Sha1::new();
    h.update(0u16.to_be_bytes()); // seed
    h.update(&a);
    h.update(&b);
    h.update([proto, 0]); // protocol, padding
    h.update(ap.to_be_bytes());
    h.update(bp.to_be_bytes());
    Some(format!("1:{}", base64::engine::general_purpose::STANDARD.encode(h.finalize())))
}

/// From text fields as agents report them (Sysmon: `Protocol`, `SourceIp`, `SourcePort`,
/// `DestinationIp`, `DestinationPort`); None when one is missing or not a number/address.
pub fn from_fields(proto: &str, src: &str, sport: &str, dst: &str, dport: &str) -> Option<String> {
    community_id(proto, src.trim().parse().ok()?, sport.trim().parse().ok()?, dst.trim().parse().ok()?, dport.trim().parse().ok()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    // the Community ID specification's reference example
    #[test]
    fn reference_example() {
        assert_eq!(from_fields("tcp", "128.232.110.120", "34855", "66.35.250.204", "80").as_deref(), Some("1:LQU9qZlK+B5F3KDmev6m5PMibrg="));
    }

    #[test]
    fn both_directions_give_the_same_id() {
        let a = from_fields("udp", "192.168.1.52", "54585", "8.8.8.8", "53");
        assert!(a.is_some());
        assert_eq!(a, from_fields("UDP", "8.8.8.8", "53", "192.168.1.52", "54585"));
    }

    /// Real connections and the ids Zeek wrote for them (TSV: proto, src, sport, dst, dport, id),
    /// e.g. exported from `ndr_events`: `COMMUNITY_ID_TSV=file cargo test -- --ignored zeek`.
    #[test]
    #[ignore]
    fn matches_zeek_on_recorded_connections() {
        let path = std::env::var("COMMUNITY_ID_TSV").expect("COMMUNITY_ID_TSV");
        let text = std::fs::read_to_string(path).unwrap();
        let (mut n, mut other, mut bad) = (0, 0, Vec::new());
        for l in text.lines().filter(|l| !l.trim().is_empty()) {
            let f: Vec<&str> = l.split('\t').collect();
            // some stored rows carry Zeek's connection uid (e.g. multicast) instead of a Community ID
            if !f[5].starts_with("1:") {
                other += 1;
                continue;
            }
            n += 1;
            if from_fields(f[0], f[1], f[2], f[3], f[4]).as_deref() != Some(f[5].trim()) {
                bad.push(l.to_string());
            }
        }
        assert!(n > 0);
        assert!(bad.is_empty(), "{} of {n} differ, e.g. {:?}", bad.len(), &bad[..bad.len().min(3)]);
        println!("{n} of {n} connections match Zeek ({other} rows without a Community ID skipped)");
    }

    #[test]
    fn unknown_protocol_or_bad_fields_give_none() {
        assert_eq!(from_fields("icmp", "10.0.0.1", "0", "10.0.0.2", "0"), None);
        assert_eq!(from_fields("tcp", "10.0.0.1", "x", "10.0.0.2", "80"), None);
        assert_eq!(from_fields("tcp", "10.0.0.1", "1", "::1", "80"), None);
    }
}
