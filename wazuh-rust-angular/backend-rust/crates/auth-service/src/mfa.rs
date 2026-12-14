//! Two-step sign-in (MFA): the 6-digit codes of an authenticator app (RFC 6238) and one-time backup
//! codes. Design and reasons: specs/provigil-mfa.md.

use anyhow::{anyhow, Result};
use rand::Rng;
use totp_rs::{Algorithm, Secret, TOTP};

const PERIOD: u64 = 30;
pub const BACKUP_CODES: usize = 10;
/// No 0/O, 1/I: the codes are copied from paper.
const ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

/// What a typed code is.
#[derive(Debug, PartialEq)]
pub enum Match {
    /// The app's code of this 30-second step.
    App(u64),
    /// This backup code (its place in the list).
    Backup(usize),
}

pub fn new_secret() -> String {
    Secret::generate_secret().to_encoded().to_string()
}

fn totp(secret_base32: &str, username: &str) -> Result<TOTP> {
    let key = Secret::Encoded(secret_base32.to_string()).to_bytes().map_err(|e| anyhow!("MFA secret: {e}"))?;
    TOTP::new(Algorithm::SHA1, 6, 0, PERIOD, key, Some("ProVigil".into()), username.to_string()).map_err(|e| anyhow!("TOTP: {e}"))
}

/// The QR image (PNG, base64) an authenticator app scans.
pub fn qr_png(secret_base32: &str, username: &str) -> Result<String> {
    totp(secret_base32, username)?.get_qr_base64().map_err(|e| anyhow!("QR code: {e}"))
}

pub fn new_backup_codes() -> Vec<String> {
    let mut rng = rand::rngs::OsRng;
    (0..BACKUP_CODES)
        .map(|_| {
            let c: String = (0..10).map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char).collect();
            format!("{}-{}", &c[..5], &c[5..])
        })
        .collect()
}

fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// Which code `typed` is at `now` (Unix seconds), if any. The step before and after also count:
/// phone clocks are rarely exact.
pub fn check(secret_base32: &str, backup: &[String], typed: &str, now: u64) -> Result<Option<Match>> {
    let typed: String = typed.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_uppercase();
    if typed.len() == 6 {
        let t = totp(secret_base32, "")?;
        let step = now / PERIOD;
        return Ok([step, step.saturating_sub(1), step + 1].into_iter().find(|s| same(&t.generate(s * PERIOD), &typed)).map(Match::App));
    }
    if typed.is_empty() {
        return Ok(None);
    }
    Ok(backup.iter().position(|b| same(&b.replace('-', ""), &typed)).map(Match::Backup))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 appendix B (SHA-1), the last 6 of its 8 digits.
    #[test]
    fn app_codes() {
        let secret = Secret::Raw(b"12345678901234567890".to_vec()).to_encoded().to_string();
        let at = |code: &str, now| check(&secret, &[], code, now).unwrap();
        assert_eq!(at("287082", 59), Some(Match::App(1)));
        assert_eq!(at("005924", 1234567890), Some(Match::App(41152263)));
        assert_eq!(at(" 287 082 ", 59), Some(Match::App(1)));
        // one step early or late is taken, two are not
        assert_eq!(at("287082", 89), Some(Match::App(1)));
        assert_eq!(at("287082", 29), Some(Match::App(1)));
        assert_eq!(at("287082", 90), None);
        assert_eq!(at("287083", 59), None);
        assert_eq!(at("", 59), None);
    }

    #[test]
    fn backup_codes() {
        let codes = new_backup_codes();
        assert_eq!(codes.len(), BACKUP_CODES);
        let s = new_secret();
        assert_eq!(check(&s, &codes, &codes[3].to_lowercase(), 0).unwrap(), Some(Match::Backup(3)));
        assert_eq!(check(&s, &codes, &codes[9].replace('-', " "), 0).unwrap(), Some(Match::Backup(9)));
        assert_eq!(check(&s, &codes, "AAAAA-AAAAA", 0).unwrap(), None);
        assert_eq!(check(&s, &[], "", 0).unwrap(), None);
        assert_eq!(check(&s, &[String::new()], "-", 0).unwrap(), None);
    }

    #[test]
    fn qr_is_a_png() {
        assert!(qr_png(&new_secret(), "some.user@x").unwrap().starts_with("iVBORw0KGgo"));
    }
}
