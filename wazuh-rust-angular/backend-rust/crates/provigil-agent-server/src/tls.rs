//! The certificate of the agent listeners, from the install-wide CA in `data/tls/`.
//! siem-api creates that CA; a gateway only reads it, and never replaces a key it cannot read.

use std::path::Path;

use chrono::{Datelike, Utc};
use rcgen::{BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose};

pub const CA_CN: &str = "ProVigil Agent CA";

/// The CA's fixed fields: the same name and key give a certificate that chains to the saved one.
pub fn named_ca_params(cn: &str) -> CertificateParams {
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    dn.push(DnType::OrganizationName, "Provigil AETHER");
    p.distinguished_name = dn;
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    p.not_before = rcgen::date_time_ymd(2025, 1, 1);
    p.not_after = rcgen::date_time_ymd(2045, 1, 1);
    p
}

/// The CA of `dir`: certificate, key, the saved certificate's PEM.
pub fn read_ca(dir: &Path) -> Result<(Certificate, KeyPair, String), String> {
    read_named_ca(dir, CA_CN)
}

/// The CA named `cn` in `dir` (the agent CA, or siem-api's node CA).
pub fn read_named_ca(dir: &Path, cn: &str) -> Result<(Certificate, KeyPair, String), String> {
    let (key_file, cert_file) = (dir.join("ca.key.pem"), dir.join("ca.crt.pem"));
    let pem = std::fs::read_to_string(&key_file).map_err(|e| format!("{}: {e}", key_file.display()))?;
    let key = KeyPair::from_pem(&pem).map_err(|e| format!("{}: {e}", key_file.display()))?;
    let ca = named_ca_params(cn).self_signed(&key).map_err(|e| e.to_string())?;
    let cert = std::fs::read_to_string(&cert_file).map_err(|e| format!("{}: {e}", cert_file.display()))?;
    Ok((ca, key, cert))
}

/// A server certificate for `hosts`, ending on 1 January 3 years on: certificate, key, its end
/// as Unix time.
pub fn server_cert(ca: &Certificate, ca_key: &KeyPair, cn: &str, hosts: Vec<String>) -> Result<(Certificate, KeyPair, i64), String> {
    let mut p = CertificateParams::new(hosts).map_err(|e| e.to_string())?;
    p.distinguished_name.push(DnType::CommonName, cn);
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let year = Utc::now().year();
    p.not_before = rcgen::date_time_ymd(year, 1, 1);
    p.not_after = rcgen::date_time_ymd(year + 3, 1, 1);
    let end = chrono::NaiveDate::from_ymd_opt(year + 3, 1, 1).and_then(|d| d.and_hms_opt(0, 0, 0)).map_or(0, |d| d.and_utc().timestamp());
    let key = KeyPair::generate().map_err(|e| e.to_string())?;
    let cert = p.signed_by(&key, ca, ca_key).map_err(|e| e.to_string())?;
    Ok((cert, key, end))
}

/// The names agents reach this host by (`extra`: `GATEWAY_PUBLIC_HOSTS`), sorted, no repeats.
pub fn hosts(extra: &[String]) -> Vec<String> {
    let mut hosts: Vec<String> = ["SIEM_LAN_IP", "MANAGER_IP", "SITE_DOMAIN"].iter().filter_map(|k| std::env::var(k).ok()).flat_map(|v| v.split(',').map(|h| h.trim().to_string()).collect::<Vec<_>>()).collect();
    hosts.extend_from_slice(extra);
    // the host name, also as its .local name (multicast DNS: labs and VMs without a DNS server)
    let name = sysinfo::System::host_name().filter(|h| !h.is_empty());
    hosts.extend(name.iter().filter(|h| !h.contains('.')).map(|h| format!("{h}.local")));
    hosts.extend(name);
    hosts.extend(local_ip_address::list_afinet_netifas().into_iter().flatten().map(|(_, ip)| ip).filter(|ip| ip.is_ipv4()).map(|ip| ip.to_string()));
    hosts.extend(["localhost".to_string(), "127.0.0.1".to_string()]);
    hosts.retain(|h| !h.is_empty() && h.is_ascii());
    hosts.sort();
    hosts.dedup();
    hosts
}

/// An adapter that exists only inside this machine: VirtualBox, VMware and Hyper-V host
/// networks, Docker, the Windows hotspot. All but two kinds have a locally made MAC address.
fn virtual_adapter(name: &str, mac: [u8; 6]) -> bool {
    name.starts_with("vEthernet") || mac[0] & 2 != 0 || mac.starts_with(&[0x00, 0x50, 0x56, 0xC0])
}

/// [`hosts`] without the addresses no other computer reaches: those of virtual adapters, of
/// adapters that are off, and 169.254.x.x. The address this machine uses to reach others always stays (a server that is
/// itself a VM or a cloud machine has such an adapter).
pub fn reachable_hosts(extra: &[String]) -> Vec<String> {
    // no packet is sent: connecting a UDP socket only picks the route
    let main = std::net::UdpSocket::bind("0.0.0.0:0").and_then(|s| s.connect("8.8.8.8:53").and_then(|_| s.local_addr())).ok().map(|a| a.ip());
    let mut all = hosts(extra);
    let Some(main) = main else { return all };
    let adapters = sysinfo::Networks::new_with_refreshed_list();
    let inner: Vec<std::net::IpAddr> = local_ip_address::list_afinet_netifas()
        .into_iter()
        .flatten()
        // an adapter that is off is not in `adapters`
        .filter(|(name, _)| !adapters.iter().any(|(n, a)| n == name && !virtual_adapter(n, a.mac_address().0)))
        .map(|(_, ip)| ip)
        .collect();
    all.retain(|h| match h.parse::<std::net::IpAddr>() {
        Ok(ip) => ip == main || !(inner.contains(&ip) || matches!(ip, std::net::IpAddr::V4(v) if v.is_link_local())),
        Err(_) => true,
    });
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtual_adapters_are_not_sent_to_agents() {
        assert!(virtual_adapter("vEthernet (WSL (Hyper-V firewall))", [0x00, 0x15, 0x5D, 1, 2, 3]));
        assert!(virtual_adapter("Ethernet 2", [0x0A, 0x00, 0x27, 0, 0, 5]), "VirtualBox");
        assert!(virtual_adapter("docker0", [0x02, 0x42, 0, 0, 0, 1]));
        assert!(virtual_adapter("Ethernet 3", [0x00, 0x50, 0x56, 0xC0, 0, 1]), "VMware host network");
        assert!(!virtual_adapter("Ethernet0", [0x00, 0x50, 0x56, 0x9A, 0, 1]), "a server that is a VMware VM");
        assert!(!virtual_adapter("Wi-Fi", [0xF4, 0x28, 0x9D, 1, 2, 3]));
        let (all, sent) = (hosts(&[]), reachable_hosts(&[]));
        println!("{all:?}\n{sent:?}");
        assert!(sent.iter().all(|h| all.contains(h) && !h.starts_with("169.254.")));
        assert_eq!(all.iter().filter(|h| h.parse::<std::net::IpAddr>().is_err()).count(), sent.iter().filter(|h| h.parse::<std::net::IpAddr>().is_err()).count(), "every name stays");
    }

    #[test]
    fn ca_read_only_and_hosts() {
        let d = tempfile::tempdir().unwrap();
        assert!(read_ca(d.path()).is_err(), "a gateway never makes a CA");
        let key = KeyPair::generate().unwrap();
        let ca = named_ca_params(CA_CN).self_signed(&key).unwrap();
        std::fs::write(d.path().join("ca.key.pem"), key.serialize_pem()).unwrap();
        std::fs::write(d.path().join("ca.crt.pem"), ca.pem()).unwrap();
        let (ca, key, pem) = read_ca(d.path()).unwrap();
        assert!(pem.contains("BEGIN CERTIFICATE"));
        assert!(server_cert(&ca, &key, "t", vec!["localhost".into()]).unwrap().2 > Utc::now().timestamp());
        let h = hosts(&["manager.corp".into()]);
        assert!(h.iter().any(|x| x == "localhost") && h.iter().any(|x| x == "manager.corp"));
        assert!(h.windows(2).all(|w| w[0] < w[1]));
        if let Some(n) = sysinfo::System::host_name().filter(|n| !n.is_empty() && !n.contains('.') && n.is_ascii()) {
            assert!(h.contains(&format!("{n}.local")), "the .local name too");
        }
    }
}
