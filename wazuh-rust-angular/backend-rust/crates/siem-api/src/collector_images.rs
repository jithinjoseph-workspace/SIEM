//! The Linux collector appliance images for download (specs/provigil-collector-ova.md, C5): the
//! OVA, VHDX and QCOW2 that `deploy/collector/ova` builds, put in `data/collector-images` (or
//! `COLLECTOR_IMAGES_DIR`) with their `SHA256SUMS`.
//!
//! `GET /api/v1/siem/collector-images` (SIEM, `siem-agents`) lists them, each with a link valid
//! for an hour; `GET /downloads/collector/{name}?exp=&sig=` streams the file to whoever has the
//! link (a browser download cannot carry the console's login, and the files are gigabytes).

use std::path::PathBuf;

use axum::body::Body;
use axum::extract::{Path, Query};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

/// How long a download link works.
const LINK_SECS: i64 = 3600;
const KINDS: [(&str, &str); 3] = [("ova", "VMware, VirtualBox"), ("vhdx", "Hyper-V"), ("qcow2", "KVM, Proxmox, Nutanix, OpenStack")];

fn dir() -> PathBuf {
    std::env::var("COLLECTOR_IMAGES_DIR").ok().filter(|d| !d.trim().is_empty()).map(PathBuf::from)
        .unwrap_or_else(|| crate::data_file_path("collector-images"))
}

/// A file name we serve: a plain name with one of the image extensions.
fn servable(name: &str) -> bool {
    !name.is_empty() && name.len() <= 128 && !name.starts_with('.')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        && KINDS.iter().any(|(ext, _)| name.ends_with(&format!(".{ext}")))
}

fn signature(name: &str, exp: i64) -> String {
    siem_crypto::hmac_sha256_str(crate::tenancy::jwt_secret(), &format!("collector-image\n{name}\n{exp}"))
}

fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// The images in `d`, newest first, with links that end at `now + LINK_SECS`.
fn images(d: &std::path::Path, now: i64) -> Vec<Value> {
    let sums = std::fs::read_to_string(d.join("SHA256SUMS")).unwrap_or_default();
    let sha = |n: &str| sums.lines().find_map(|l| l.split_once(char::is_whitespace).filter(|(_, f)| f.trim().trim_start_matches('*') == n).map(|(h, _)| h.to_string()));
    let mut out: Vec<(std::time::SystemTime, Value)> = std::fs::read_dir(d).into_iter().flatten().flatten().filter_map(|e| {
        let name = e.file_name().to_string_lossy().to_string();
        let meta = e.metadata().ok().filter(|m| m.is_file() && servable(&name))?;
        let ext = name.rsplit('.').next().unwrap_or_default();
        let exp = now + LINK_SECS;
        Some((meta.modified().unwrap_or(std::time::UNIX_EPOCH), json!({
            "name": name, "format": ext.to_uppercase(),
            "for": KINDS.iter().find(|(k, _)| *k == ext).map(|(_, f)| *f).unwrap_or_default(),
            "bytes": meta.len(), "sha256": sha(&name),
            "url": format!("/downloads/collector/{name}?exp={exp}&sig={}", signature(&name, exp)),
        })))
    }).collect();
    out.sort_by(|a, b| b.0.cmp(&a.0));
    out.into_iter().map(|(_, v)| v).collect()
}

pub async fn list() -> Response {
    let d = dir();
    let now = chrono::Utc::now().timestamp();
    let v = tokio::task::spawn_blocking(move || images(&d, now)).await.unwrap_or_default();
    Json(json!({ "images": v, "link_minutes": LINK_SECS / 60 })).into_response()
}

#[derive(Deserialize)]
pub struct Link {
    exp: i64,
    sig: String,
}

pub async fn download(Path(name): Path<String>, Query(q): Query<Link>) -> Response {
    let now = chrono::Utc::now().timestamp();
    if !servable(&name) || q.exp < now || q.exp > now + LINK_SECS || !same(&q.sig, &signature(&name, q.exp)) {
        return (StatusCode::FORBIDDEN, "This download link is not valid or has expired: open it again from the console.").into_response();
    }
    let path = dir().join(&name);
    let Ok(file) = tokio::fs::File::open(&path).await else { return StatusCode::NOT_FOUND.into_response() };
    let len = file.metadata().await.map(|m| m.len()).unwrap_or_default();
    (
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CONTENT_LENGTH, len.to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\"")),
        ],
        Body::from_stream(tokio_util::io::ReaderStream::with_capacity(file, 1 << 20)),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_images_with_working_links_only() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("provigil-collector-0.1.0.ova"), b"ova").unwrap();
        std::fs::write(d.path().join("provigil-collector-0.1.0.raw"), b"raw").unwrap();
        std::fs::write(d.path().join("SHA256SUMS"), "abc123  provigil-collector-0.1.0.ova\n").unwrap();
        let v = images(d.path(), 1_000);
        assert_eq!(v.len(), 1, "the raw image is not offered: {v:?}");
        assert_eq!((v[0]["format"].as_str(), v[0]["sha256"].as_str(), v[0]["bytes"].as_u64()), (Some("OVA"), Some("abc123"), Some(3)));
        let url = v[0]["url"].as_str().unwrap();
        let sig = url.split("sig=").nth(1).unwrap();
        assert!(same(sig, &signature("provigil-collector-0.1.0.ova", 1_000 + LINK_SECS)));
        assert!(!same(sig, &signature("provigil-collector-0.1.0.vhdx", 1_000 + LINK_SECS)), "a link is for its own file");
        assert!(!servable("../etc/passwd.ova") && !servable("a/b.ova") && !servable(".hidden.ova") && !servable("x.exe"));
    }
}
