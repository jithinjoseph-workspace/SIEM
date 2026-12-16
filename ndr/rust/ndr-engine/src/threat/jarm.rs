//! JARM: a fingerprint of a TLS server's software, from how it answers ten unusual ClientHellos
//! (specs/ndr-jarm.md). Our own implementation of the public method (Salesforce, 2020); the tests
//! compare every packet and the hash with the original tool, so published fingerprints apply.
//!
//! The result has 62 characters: for each hello the cipher (two, its place in a fixed list) and
//! version (one) the server chose, `000` when it refused, then 32 of the SHA-256 of the extensions
//! it answered with. `jarm_scan.rs` decides which servers are asked.

use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{timeout, Duration};

const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

// ── Published fingerprints of attack tools ────────────────────────────────────

pub struct Known {
    pub tool: &'static str,
    pub fingerprint: &'static str,
    /// Ordinary servers (any Go program, for instance) have it too: no alert from this alone.
    pub shared: bool,
}

const fn known(tool: &'static str, fingerprint: &'static str, shared: bool) -> Known {
    Known { tool, fingerprint, shared }
}

/// Sources: the JARM project's own table (github.com/salesforce/jarm, README, with its count of
/// ordinary sites: 303 for Merlin, 0 for the others in it) and github.com/cedowens/C2-JARM. That
/// list's entries that are only "a Python web server" are left out: they say nothing about the tool.
pub const KNOWN: &[Known] = &[
    known("Cobalt Strike", "07d14d16d21d21d07c42d41d00041d24a458a375eef0c576d23a7bab9a9fb1", false),
    known("Metasploit", "07d14d16d21d21d00042d43d000000aa99ce74e2c6d013c745aa52b5cc042d", false),
    known("Metasploit", "07d14d16d21d21d07c42d43d000000f50d155305214cf247147c43c0f1a823", false),
    known("AsyncRAT", "1dd40d40d00040d1dc1dd40d1dd40d3df2d6a0c2caaa0dc59908f0d3602943", false),
    known("Trickbot", "22b22b09b22b22b22b22b22b22b22b352842cd5d6b0278445702035e06875c", false),
    known("Get2", "07d19d12d21d21d07c07d19d07d21da5a8ab90bcc6bf8bbc6fbec4bcaa8219", false),
    known("Merlin", "29d21b20d29d29d21c41d21b21b41d494e0df9532e75299f15ba73156cee38", true),
    known("Deimos C2", "00000000000000000041d00000041d9535d5979f591ae8e547c5e5743e5b64", true),
    known("Sliver", "2ad2ad0002ad2ad00041d2ad2ad41da5207249a18099be84ef3c8811adc883", true),
    known("EvilGinx2", "20d14d20d21d20d20c20d14d20d20daddf8a68a1444c74b6dbe09910a511e6", true),
    known("Covenant", "21d14d00000000021c21d14d21d21d1ee8ae98bf3ef941e91529a93ac62b8b", true),
];

pub fn lookup(fingerprint: &str) -> Option<&'static Known> {
    KNOWN.iter().find(|k| k.fingerprint == fingerprint)
}

// ── The ten hellos ────────────────────────────────────────────────────────────

/// Every cipher offered, in the method's order; `0x13..` are TLS 1.3's.
const CIPHERS: [u16; 69] = [
    0x0016, 0x0033, 0x0067, 0xc09e, 0xc0a2, 0x009e, 0x0039, 0x006b, 0xc09f, 0xc0a3, 0x009f, 0x0045, 0x00be, 0x0088, 0x00c4, 0x009a, 0xc008, 0xc009,
    0xc023, 0xc0ac, 0xc0ae, 0xc02b, 0xc00a, 0xc024, 0xc0ad, 0xc0af, 0xc02c, 0xc072, 0xc073, 0xcca9, 0x1302, 0x1301, 0xcc14, 0xc007, 0xc012, 0xc013,
    0xc027, 0xc02f, 0xc014, 0xc028, 0xc030, 0xc060, 0xc061, 0xc076, 0xc077, 0xcca8, 0x1305, 0x1304, 0x1303, 0xcc13, 0xc011, 0x000a, 0x002f, 0x003c,
    0xc09c, 0xc0a0, 0x009c, 0x0035, 0x003d, 0xc09d, 0xc0a1, 0x009d, 0x0041, 0x00ba, 0x0084, 0x00c0, 0x0007, 0x0004, 0x0005,
];

/// The same ciphers in number order: a cipher's place here (from 1) is what the fingerprint shows.
fn place(cipher: u16) -> usize {
    let mut sorted = CIPHERS;
    // the method lists TLS 1.3's after the others
    sorted.sort_by_key(|c| (c >> 8 == 0x13, *c));
    sorted.iter().position(|c| *c == cipher).unwrap_or(CIPHERS.len()) + 1
}

#[derive(Clone, Copy, PartialEq)]
enum Order {
    Forward,
    Reverse,
    TopHalf,
    BottomHalf,
    MiddleOut,
}

#[derive(Clone, Copy)]
struct Probe {
    version: u16,
    tls13_ciphers: bool,
    order: Order,
    grease: bool,
    /// application protocols without the usual h2 and http/1.1
    rare_alpn: bool,
    /// the newest version in the supported-versions extension; None: no such extension
    newest: Option<u16>,
    /// protocols and versions newest first
    newest_first: bool,
}

const fn probe(version: u16, tls13_ciphers: bool, order: Order, grease: bool, rare_alpn: bool, newest: Option<u16>, newest_first: bool) -> Probe {
    Probe { version, tls13_ciphers, order, grease, rare_alpn, newest, newest_first }
}

const PROBES: [Probe; 10] = [
    probe(0x0303, true, Order::Forward, false, false, Some(0x0303), true),
    probe(0x0303, true, Order::Reverse, false, false, Some(0x0303), false),
    probe(0x0303, true, Order::TopHalf, false, false, None, false),
    probe(0x0303, true, Order::BottomHalf, false, true, None, false),
    probe(0x0303, true, Order::MiddleOut, true, true, None, true),
    probe(0x0302, true, Order::Forward, false, false, None, false),
    probe(0x0304, true, Order::Forward, false, false, Some(0x0304), true),
    probe(0x0304, true, Order::Reverse, false, false, Some(0x0304), false),
    probe(0x0304, false, Order::Forward, false, false, Some(0x0304), false),
    probe(0x0304, true, Order::MiddleOut, true, false, Some(0x0304), true),
];

fn ordered<T: Copy>(list: &[T], order: Order) -> Vec<T> {
    let (n, mid, odd) = (list.len(), list.len() / 2, list.len() % 2);
    match order {
        Order::Forward => list.to_vec(),
        Order::Reverse => list.iter().rev().copied().collect(),
        Order::BottomHalf => list[mid + odd..].to_vec(),
        // with the middle one, from the middle up
        Order::TopHalf => list[..mid + odd].iter().rev().copied().collect(),
        // from the middle, one after it and one before it in turn
        Order::MiddleOut => {
            let mut out: Vec<T> = list[mid..mid + odd].to_vec();
            for i in 0..mid {
                out.push(list[n - mid + i]);
                out.push(list[mid - 1 - i]);
            }
            out
        }
    }
}

fn be16(n: usize) -> [u8; 2] {
    (n as u16).to_be_bytes()
}

fn extension(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    out.extend(kind.to_be_bytes());
    out.extend(be16(data.len()));
    out.extend(data);
}

/// A list with its own length in front.
fn counted(list: &[u8]) -> Vec<u8> {
    [&be16(list.len())[..], list].concat()
}

/// One hello as sent. `random` fills a buffer (zeros in the tests, as the reference packets have).
fn client_hello(p: &Probe, host: &str, random: &mut dyn FnMut(&mut [u8])) -> Vec<u8> {
    let mut bytes = |n: usize| {
        let mut b = vec![0u8; n];
        random(&mut b);
        b
    };
    // 0x0a0a, 0x1a1a ... 0xfafa: values a server must ignore
    let grease = |b: Vec<u8>| [(b[0] & 0xf0) | 0x0a; 2];
    let legacy = p.version.min(0x0303);

    let mut body = legacy.to_be_bytes().to_vec();
    body.extend(bytes(32));
    body.push(32);
    body.extend(bytes(32)); // session id

    let list: Vec<u16> = CIPHERS.iter().copied().filter(|c| p.tls13_ciphers || c >> 8 != 0x13).collect();
    let mut ciphers = Vec::new();
    if p.grease {
        ciphers.extend(grease(bytes(1)));
    }
    ciphers.extend(ordered(&list, p.order).iter().flat_map(|c| c.to_be_bytes()));
    body.extend(counted(&ciphers));
    body.extend([1, 0]); // no compression

    let mut ext = Vec::new();
    if p.grease {
        ext.extend(grease(bytes(1)));
        ext.extend([0, 0]);
    }
    let name = [&[0u8][..], &counted(host.as_bytes())].concat();
    extension(&mut ext, 0x0000, &counted(&name));
    extension(&mut ext, 0x0017, &[]); // extended master secret
    extension(&mut ext, 0x0001, &[1]); // maximum fragment length
    extension(&mut ext, 0xff01, &[0]); // renegotiation
    extension(&mut ext, 0x000a, &[0, 8, 0, 0x1d, 0, 0x17, 0, 0x18, 0, 0x19]); // groups
    extension(&mut ext, 0x000b, &[1, 0]); // point formats
    extension(&mut ext, 0x0023, &[]); // session ticket

    let protocols: Vec<&str> = ["http/0.9", "http/1.0", "http/1.1", "spdy/1", "spdy/2", "spdy/3", "h2", "h2c", "hq"]
        .into_iter()
        .filter(|a| !p.rare_alpn || !matches!(*a, "http/1.1" | "h2"))
        .collect();
    let direction = if p.newest_first { Order::Reverse } else { Order::Forward };
    let mut alpn = Vec::new();
    for a in ordered(&protocols, direction) {
        alpn.push(a.len() as u8);
        alpn.extend(a.as_bytes());
    }
    extension(&mut ext, 0x0010, &counted(&alpn));
    extension(&mut ext, 0x000d, &counted(&[4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 5, 1, 8, 6, 6, 1, 2, 1])); // signatures

    let mut share = Vec::new();
    if p.grease {
        share.extend(grease(bytes(1)));
        share.extend([0, 1, 0]);
    }
    share.extend([0, 0x1d, 0, 32]);
    share.extend(bytes(32));
    extension(&mut ext, 0x0033, &counted(&share));
    extension(&mut ext, 0x002d, &[1, 1]); // key exchange modes
    if let Some(newest) = p.newest {
        let mut versions = Vec::new();
        if p.grease {
            versions.extend(grease(bytes(1)));
        }
        let offered: Vec<u16> = (0x0301..=newest).collect();
        versions.extend(ordered(&offered, direction).iter().flat_map(|v| v.to_be_bytes()));
        extension(&mut ext, 0x002b, &[&[versions.len() as u8][..], &versions].concat());
    }
    body.extend(counted(&ext));

    let handshake = [&[1u8, 0][..], &counted(&body)].concat();
    // the record says TLS 1.0 for a TLS 1.3 hello, as browsers do
    let record = if p.version == 0x0304 { 0x0301 } else { p.version };
    [&[0x16u8][..], &record.to_be_bytes(), &counted(&handshake)].concat()
}

// ── The answers ───────────────────────────────────────────────────────────────

/// What the server chose; as the original tool keeps it, so a cut answer gives the same result.
#[derive(Debug, PartialEq)]
struct Answer {
    /// the cipher's bytes (fewer when the answer was cut there)
    cipher: Vec<u8>,
    version: u8,
    /// the chosen application protocol, then the extension types (`0017-ff01`)
    alpn: String,
    extensions: String,
}

/// None: the server refused, or answered something else. Only the first bytes of the answer are
/// read (one receive, as the original does), so it may be cut anywhere.
fn read_answer(data: &[u8]) -> Option<Answer> {
    let part = |from: usize, len: usize| &data[from.min(data.len())..(from + len).min(data.len())];
    let number = |b: &[u8]| (!b.is_empty()).then(|| b.iter().fold(0usize, |n, x| n << 8 | *x as usize));
    if data.first() != Some(&22) || data.get(5) != Some(&2) {
        return None;
    }
    let record = number(part(3, 2))?;
    let sid = *data.get(43)? as usize;
    let mut a = Answer { cipher: part(44 + sid, 2).to_vec(), version: *data.get(10)? & 0x0f, alpn: String::new(), extensions: String::new() };
    // no extensions: the next message follows at once, or the record ends
    let next_message = data.get(sid + 47).map_or(true, |b| *b == 11) || part(sid + 50, 3) == [0x0e, 0xac, 0x0b] || part(82, 3) == [0x0f, 0xf0, 0x0b];
    if next_message || sid + 42 >= record {
        return Some(a);
    }
    let mut at = sid + 49;
    let end = number(part(sid + 47, 2))? + at - 1;
    let (mut kinds, mut alpn) = (Vec::new(), None);
    while at < end {
        let (kind, len) = (part(at, 2), number(part(at + 2, 2))?);
        if kind == [0x00, 0x10] && alpn.is_none() {
            if len == 0 {
                return None; // the original fails on this and counts it as a refusal
            }
            alpn = Some(std::str::from_utf8(part(at + 4, len).get(3..).unwrap_or_default()).ok()?.to_string());
        }
        kinds.push(kind.iter().map(|b| format!("{b:02x}")).collect::<String>());
        at += 4 + len;
    }
    a.alpn = alpn.unwrap_or_default();
    a.extensions = kinds.join("-");
    Some(a)
}

/// The fingerprint of the ten answers; None when the server refused them all.
fn hash(answers: &[Option<Answer>]) -> Option<String> {
    if answers.iter().all(Option::is_none) {
        return None;
    }
    let (mut out, mut rest) = (String::new(), String::new());
    for a in answers {
        let Some(a) = a else {
            out.push_str("000");
            continue;
        };
        let place = match a.cipher[..] {
            [] => 0,
            [x, y] => place(u16::from_be_bytes([x, y])),
            _ => CIPHERS.len() + 1,
        };
        // a: SSL 3.0 ... d: TLS 1.2 (TLS 1.3 also says 1.2 in this field)
        out.push_str(&format!("{place:02x}{}", (b'a' + a.version.min(5)) as char));
        rest.push_str(&a.alpn);
        rest.push_str(&a.extensions);
    }
    let digest = format!("{:x}", Sha256::digest(rest.as_bytes()));
    out.push_str(&digest[..32]);
    Some(out)
}

async fn ask(ip: &str, port: u16, hello: &[u8]) -> std::io::Result<Option<Answer>> {
    let mut s = TcpStream::connect((ip, port)).await?;
    s.write_all(hello).await?;
    let mut buf = [0u8; 1484];
    let n = s.read(&mut buf).await?;
    Ok(read_answer(&buf[..n]))
}

/// The server's fingerprint: ten short connections, one after the other. None: it did not answer
/// in time, or speaks no TLS.
pub async fn fingerprint(ip: &str, port: u16) -> Option<String> {
    let mut answers = Vec::with_capacity(PROBES.len());
    for p in &PROBES {
        let hello = client_hello(p, ip, &mut |b| rand::RngCore::fill_bytes(&mut rand::thread_rng(), b));
        // a closed connection is an answer (a refusal); silence ends it
        answers.push(timeout(PROBE_TIMEOUT, ask(ip, port, &hello)).await.ok()?.ok().flatten());
    }
    hash(&answers)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SHA-256 (first 16) of the original tool's ten packets for 192.0.2.7, its random bytes set to
    /// zero and its grease to 0x0a0a.
    const REFERENCE_PACKETS: [&str; 10] = [
        "d07d2d4f02d1d774",
        "cbc4a78e50ed1f75",
        "a5f1ebb97400be3f",
        "0792820bfd571133",
        "9f0d08c1650b05af",
        "5babf1084cd6e752",
        "ad05dc447f1dcebb",
        "e2e24bc45a7cada4",
        "ee22fe96ad0b66a5",
        "e4ebb097fdb59e3f",
    ];

    #[test]
    fn the_ten_packets_are_the_original_tools() {
        for (i, p) in PROBES.iter().enumerate() {
            let hello = client_hello(p, "192.0.2.7", &mut |_| {});
            assert_eq!(&format!("{:x}", Sha256::digest(&hello))[..16], REFERENCE_PACKETS[i], "packet {i}");
        }
    }

    /// Answers and their fingerprint from the original tool's own functions.
    #[test]
    fn answers_read_and_hashed_like_the_original_tool() {
        let cases: &[(&[&str], &str)] = &[
            (&["16030300620200005e030338b4e652e44da7f2370d9e260e27136550a4a3a6d07f5c0c332f8b1224083fd2202b902f8911e81818f8c99d5d5d9831957504d90e945de2e8f54ee781cc75f636c02f000016ff010001000000000000100005000302683200170000", "16030300390200002d0303d85099095aa300165a67036f9b540d6b8f0be21124179c3dd9f73817ce6e118d00c030000005ff010001000b00000400000100", "160303007a020000760303f1483f95a90d9df2f130d60fcf04bd93f50ae69514da8c659ce2b10cccdaebf92090d19838b0d7ec0b3e97818ecb96c4dbadbe172296d5234a42b24c6ba4e6ed24130200002e002b0002030400330024264aad6cb6dd210faf94acd3cf92c190237cb11f5d108cf25930263938b370a1b5769fa0", "160303004a020000460301ec636a8ac0a1271e5866279238aaf84e58056d8f2fa8edd094ba97ae8b15442e20e2db611a91bfe39469733a9247d58fa3c55018300372555fd235f11829fb388c000500", "160303003202000026030222e44cb637f01210c3707a90b405420fb169779edfb5b9342405157f54b12eae00002f000b00000400000100", "15030300020228", "", "160303004c02000048030362d11e887eb0766d1877f8c6eff26b5010af3177d161e79587a766ec30e403742058a9905cad87bd4c77e2983f27745ccb9a31052e944cf1b220eaa2c7fb1b7d3ecca8000000", "160303007a020000760303084ab649fcbce49b38bdecface4abd12108f391ebc070e83e8180a6bd4f43a2a20fffcd3c12ef890575575e826e2cbeaee82af2c7d696cf46b977c090af4e146f6130100002e003300243f73f414af6e0d935520dd4c2147738606f2bf7ec70209e0cd05ee5720edbcba3acce672002b00020304", "160303005b020000570303d03110ab86efde139eeabac37a0dde8ef2d3b1925e1302ca57501fe0ca9a7fd120ccc15150424212578fe0feb17b4aa559cd9f28984b14267f1b037494dd1c01cc999900000f0010000b000908687474702f312e31"], "29d2ad42d02b06c0000003fd41d46d585c164a55b34e711164ffcf743f851f"),
            (&["16030300620200005e030338b4e652e44da7f2370d9e260e27136550a4a3a6d07f5c0c332f8b1224083fd2202b902f8911e81818f8c99d5d5d983195", "16030300390200002d0303d85099095aa300165a67036f9b540d6b8f0be21124179c3dd9f73817ce6e118d00c030000005ff010001000b00000400000100", "160303007a020000760303f1483f95a90d9df2f130d60fcf04bd93f50ae69514da8c659ce2b10cccdaebf92090d19838b0d7ec0b3e97818ecb96c4dbadbe172296d5234a42b24c6ba4e6ed24130200002e002b00020304003300", "160303004a020000460301ec636a8ac0a1271e5866279238aaf84e58056d8f2fa8edd094ba97ae8b15442e20", "160303003202000026030222e44cb637f01210c3707a90b405420fb169779edfb5b9342405157f54b12eae0000", "150303", "", "160303004c02000048030362d11e887eb0766d1877f8c6eff26b5010af3177d161e79587a766ec30e403742058a9905cad87bd4c77e2983f27745ccb9a31052e944cf1b220eaa2c7fb1b7d3ecca8000000", "160303007a020000760303084ab649fcbce49b38bdecface4abd12108f391ebc070e83e8180a6bd4f43a2a20fffcd3c12ef890575575e826e2cbeaee82af2c7d696cf46b977c090af4e146f6130100002e003300243f73f414af6e0d935520dd4c214773", "160303005b020000570303d03110ab86efde139eeabac37a0dde8ef2d3b1925e1302ca57501fe0ca9a7fd120ccc15150424212578fe0feb17b4aa559cd9f28984b14267f1b037494dd1c01cc99990000"], "00d2ad00000b46c0000003fd00046dbc98f8e001b5ed0d7b91de1cdd769719"),
            (&["15030300020228", "15030300020228", "15030300020228", "15030300020228", "15030300020228", "15030300020228", "15030300020228", "15030300020228", "15030300020228", "15030300020228"], "00000000000000000000000000000000000000000000000000000000000000"),
            (&["16030300420200003e0303813caaa5b348f4930b893bfe338f65aea5a969d270831572af40db4852eb74b7001301000016ff0100051ae105aa10001700000023000536fb94b34f", "160303005c020000580303fb76dc37c1eaaac499239549cf701c21e66105bd83af633f509fdc659c47156420d277b4eab08215df3c101b7fe7f9a0141afb962a02f2fd727628d2661118a88c0035000010ff0100019c0017000000230003a3170f", "160303005e0200005a03032a7c3e15f09a1c2dbd7dbb267686613b898c94a8eae9bb3b9e9016037f84267c202e8cc2d45fccd096cf05ae2ec55c4343bc9c2c4859470c014e0c4b25ef13406bc02f00001200230002", "16030300630200005f0303047a2366ad0ce5642c68811a5c14457b0bcd60a2866883662879ef0f7dc9cb30207db13d110d2d13fc0a81713531eccc70a5b38c29f942241c95c10d570943c999130100001700170003cb47e600230005a36941cc8fff010003e4e765", "160303003a020000360303373fd4df1c633c351ca0339d4a9150609d67072687aa68a2def693407c8d99f400c02f00000e001700021d9d00230000ff010000", "16030300610200005d03039e89fc155ae2e424b3f7281a55a1eabf7efbb65765a887bd9a1bc743a2f7867a20bbdd2fd4f6a12ab16e0a5429c27f2e84f399e90576f8883453ca73f30da5b7f30035000015000b0003", "1603030046020000420303d4a183e84644c32a6fe70e5b16b99dc527f20839a4f957888c24a48a202470c700130100001aff01000592de02dd1700230005f6406fd842001700049709e05d", "16030300410200003d0303f51323bb363e6b0726a956fd5ce2260786eb44ca3bf987478db9e4785240594200130100001500170005fdc6a6cd3aff01000184000b000325065b", "160303005c020000580303dd555b32adf6755613d05134b52a8f7ba1d0c29f244739fc759b7ae6cd233a9c206bc826d734107d0039c5be7a4347c1e8b99129a70ed61058d973b5ccff5ea4a40035000010000b00029e14002300011a0017000178", "16030300410200003d0303e1c502cd5ae437f23188bef87a81c9b8feab55656fb091764e49c166e65c4cbe000035000015000b00033996e3002300016fff010005f9d81f5516"], "41d08d00041d29d00041d41d08d08dfe8da72a021a39ce23f5e7fc098bc512"),
        ];
        for (hex, want) in cases {
            let answers: Vec<_> = hex.iter().map(|h| read_answer(&(0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect::<Vec<_>>())).collect();
            assert_eq!(hash(&answers).unwrap_or_else(|| "0".repeat(62)), *want);
        }
    }

    #[test]
    fn known_fingerprints_are_whole_and_possible() {
        for k in KNOWN {
            assert_eq!(k.fingerprint.len(), 62, "{}", k.tool);
            for i in 0..10 {
                let part = &k.fingerprint[i * 3..i * 3 + 3];
                let place = usize::from_str_radix(&part[..2], 16).unwrap();
                assert!(part == "000" || (1..=70).contains(&place) && matches!(&part[2..], "a" | "b" | "c" | "d"), "{}: {part}", k.tool);
            }
        }
        assert_eq!(lookup(KNOWN[0].fingerprint).map(|k| k.tool), Some("Cobalt Strike"));
        assert!(lookup("27d40d40d29d40d1dc42d43d00041d4689ee210389f4f6b4b5b1b93f92252d").is_none(), "google.com, in 2020");
    }

    #[tokio::test]
    async fn a_server_that_is_not_tls_has_no_fingerprint() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            }
        });
        assert_eq!(fingerprint("127.0.0.1", port).await, None);
    }

    /// Prints `host port fingerprint` for JARM_TARGETS ("127.0.0.1:4433 ..."), to compare with the
    /// original tool on the same servers.
    #[tokio::test]
    #[ignore]
    async fn print_fingerprints() {
        for t in std::env::var("JARM_TARGETS").unwrap_or_default().split_whitespace() {
            let (ip, port) = t.rsplit_once(':').unwrap();
            println!("{t} {}", fingerprint(ip, port.parse().unwrap()).await.unwrap_or_else(|| "0".repeat(62)));
        }
    }
}
