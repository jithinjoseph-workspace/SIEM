//! A small S3 client for the archive (specs/provigil-retention.md): AWS Signature V4 over reqwest,
//! path-style URLs (`<endpoint>/<bucket>/<key>`, what MinIO, NAS S3 services and AWS accept), and only
//! the calls the archive needs: multipart upload with an Object Lock retain-until date, a small
//! locked PUT, HEAD, the bucket's Object Lock setting, and deleting an object version.
//! Every upload carries Content-MD5: S3 requires it (or a checksum) on Object Lock buckets.

use base64::Engine as _;
use md5::Md5;
use sha2::{Digest, Sha256};
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Target {
    /// `https://nas.local:9000` (no trailing slash, no bucket)
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub access_key: String,
    pub secret_key: String,
}

fn http() -> &'static reqwest::Client {
    static C: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    C.get_or_init(|| reqwest::Client::builder().timeout(Duration::from_secs(600)).build().expect("http client"))
}

fn sha256_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

fn hmac(key: &[u8], msg: &str) -> Vec<u8> {
    let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
    ring::hmac::sign(&k, msg.as_bytes()).as_ref().to_vec()
}

/// RFC 3986 encoding as SigV4 wants it (`/` kept in paths).
fn enc(s: &str, keep_slash: bool) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => o.push(b as char),
            b'/' if keep_slash => o.push('/'),
            _ => o.push_str(&format!("%{b:02X}")),
        }
    }
    o
}

/// The `Authorization` header of a request. `headers` are lower-case names (host included).
#[allow(clippy::too_many_arguments)]
pub fn authorization(method: &str, path: &str, query: &[(String, String)], headers: &[(String, String)], payload_hash: &str, amz_date: &str, region: &str, access: &str, secret: &str) -> String {
    let mut q: Vec<(String, String)> = query.iter().map(|(k, v)| (enc(k, false), enc(v, false))).collect();
    q.sort();
    let cq = q.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&");
    let mut h: Vec<(String, String)> = headers.iter().map(|(k, v)| (k.to_lowercase(), v.trim().to_string())).collect();
    h.sort();
    let ch: String = h.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed = h.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>().join(";");
    let creq = format!("{method}\n{}\n{cq}\n{ch}\n{signed}\n{payload_hash}", enc(path, true));
    let date = &amz_date[..8];
    let scope = format!("{date}/{region}/s3/aws4_request");
    let sts = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}", sha256_hex(creq.as_bytes()));
    let k = hmac(&hmac(&hmac(&hmac(format!("AWS4{secret}").as_bytes(), date), region), "s3"), "aws4_request");
    let sig = hex::encode(hmac(&k, &sts));
    format!("AWS4-HMAC-SHA256 Credential={access}/{scope}, SignedHeaders={signed}, Signature={sig}")
}

pub struct Reply {
    pub status: u16,
    pub headers: reqwest::header::HeaderMap,
    pub body: String,
}

impl Target {
    fn host(&self) -> String {
        self.endpoint.split("://").nth(1).unwrap_or(&self.endpoint).trim_end_matches('/').to_string()
    }

    fn path(&self, key: &str) -> String {
        if key.is_empty() {
            format!("/{}", self.bucket)
        } else {
            format!("/{}/{}", self.bucket, key)
        }
    }

    /// One signed request.
    pub async fn call(&self, method: &str, key: &str, query: &[(&str, &str)], extra: &[(&str, String)], body: Vec<u8>) -> Result<Reply, String> {
        let amz_date = chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
        let payload = sha256_hex(&body);
        let query: Vec<(String, String)> = query.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let mut headers: Vec<(String, String)> = vec![("host".into(), self.host()), ("x-amz-content-sha256".into(), payload.clone()), ("x-amz-date".into(), amz_date.clone())];
        headers.extend(extra.iter().map(|(k, v)| (k.to_lowercase(), v.clone())));
        let path = self.path(key);
        let auth = authorization(method, &path, &query, &headers, &payload, &amz_date, &self.region, &self.access_key, &self.secret_key);
        let qs = query.iter().map(|(k, v)| if v.is_empty() { enc(k, false) } else { format!("{}={}", enc(k, false), enc(v, false)) }).collect::<Vec<_>>().join("&");
        let url = format!("{}{}{}", self.endpoint.trim_end_matches('/'), enc(&path, true), if qs.is_empty() { String::new() } else { format!("?{qs}") });
        let mut rb = http().request(reqwest::Method::from_bytes(method.as_bytes()).map_err(|e| e.to_string())?, &url).header("authorization", auth);
        for (k, v) in &headers {
            if k != "host" {
                rb = rb.header(k.as_str(), v.as_str());
            }
        }
        let r = rb.body(body).send().await.map_err(|e| format!("{method} {key}: {e}"))?;
        let status = r.status().as_u16();
        let headers = r.headers().clone();
        let body = r.text().await.unwrap_or_default();
        Ok(Reply { status, headers, body })
    }

    /// Whether the bucket has Object Lock enabled (it can only be enabled when the bucket is created).
    pub async fn object_lock_enabled(&self) -> Result<bool, String> {
        let r = self.call("GET", "", &[("object-lock", "")], &[], Vec::new()).await?;
        match r.status {
            200 => Ok(r.body.contains("<ObjectLockEnabled>Enabled</ObjectLockEnabled>")),
            404 if r.body.contains("ObjectLockConfigurationNotFound") => Ok(false),
            s => Err(format!("bucket check failed ({s}): {}", error_text(&r.body))),
        }
    }

    pub async fn head(&self, key: &str) -> Result<Option<Reply>, String> {
        let r = self.call("HEAD", key, &[], &[], Vec::new()).await?;
        match r.status {
            200 => Ok(Some(r)),
            404 => Ok(None),
            s => Err(format!("HEAD {key}: {s}")),
        }
    }

    /// A small object, locked until `retain_until`. Returns its version id.
    pub async fn put_locked(&self, key: &str, body: Vec<u8>, retain_until: &str) -> Result<String, String> {
        let md5 = base64::engine::general_purpose::STANDARD.encode(Md5::digest(&body));
        let r = self.call("PUT", key, &[], &lock_headers(retain_until, Some(md5)), body).await?;
        if r.status != 200 {
            return Err(format!("PUT {key} ({}): {}", r.status, error_text(&r.body)));
        }
        Ok(header(&r, "x-amz-version-id"))
    }

    /// Removes one version (after its lock date). A delete without a version only hides it.
    pub async fn delete_version(&self, key: &str, version_id: &str) -> Result<(), String> {
        let q: Vec<(&str, &str)> = if version_id.is_empty() { vec![] } else { vec![("versionId", version_id)] };
        let r = self.call("DELETE", key, &q, &[], Vec::new()).await?;
        match r.status {
            200 | 204 | 404 => Ok(()),
            s => Err(format!("DELETE {key} ({s}): {}", error_text(&r.body))),
        }
    }
}

fn lock_headers(retain_until: &str, md5: Option<String>) -> Vec<(&'static str, String)> {
    let mut h = vec![("x-amz-object-lock-mode", "COMPLIANCE".to_string()), ("x-amz-object-lock-retain-until-date", retain_until.to_string())];
    if let Some(m) = md5 {
        h.push(("content-md5", m));
    }
    h
}

fn header(r: &Reply, name: &str) -> String {
    r.headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("").to_string()
}

fn xml_tag(body: &str, tag: &str) -> Option<String> {
    let start = body.find(&format!("<{tag}>"))? + tag.len() + 2;
    let end = body[start..].find(&format!("</{tag}>"))? + start;
    Some(body[start..end].to_string())
}

fn error_text(body: &str) -> String {
    xml_tag(body, "Message").or_else(|| xml_tag(body, "Code")).unwrap_or_else(|| body.chars().take(200).collect())
}

/// A multipart upload in progress: parts go up as they fill, the whole object's SHA-256 is kept.
pub struct Upload<'a> {
    t: &'a Target,
    key: String,
    id: String,
    parts: Vec<(u32, String)>,
    buf: Vec<u8>,
    sha: Sha256,
    pub bytes: u64,
}

/// S3's minimum part is 5 MiB (except the last).
const PART: usize = 16 * 1024 * 1024;

impl<'a> Upload<'a> {
    pub async fn start(t: &'a Target, key: &str, retain_until: &str) -> Result<Upload<'a>, String> {
        let mut h = lock_headers(retain_until, None);
        h.push(("content-type", "application/vnd.apache.parquet".into()));
        let r = t.call("POST", key, &[("uploads", "")], &h, Vec::new()).await?;
        let id = xml_tag(&r.body, "UploadId").filter(|_| r.status == 200).ok_or_else(|| format!("upload of {key} not started ({}): {}", r.status, error_text(&r.body)))?;
        Ok(Upload { t, key: key.to_string(), id, parts: Vec::new(), buf: Vec::with_capacity(PART), sha: Sha256::new(), bytes: 0 })
    }

    pub async fn write(&mut self, chunk: &[u8]) -> Result<(), String> {
        self.sha.update(chunk);
        self.bytes += chunk.len() as u64;
        self.buf.extend_from_slice(chunk);
        if self.buf.len() >= PART {
            self.flush().await?;
        }
        Ok(())
    }

    async fn flush(&mut self) -> Result<(), String> {
        let n = self.parts.len() as u32 + 1;
        let body = std::mem::replace(&mut self.buf, Vec::with_capacity(PART));
        let md5 = base64::engine::general_purpose::STANDARD.encode(Md5::digest(&body));
        let ns = n.to_string();
        let r = self.t.call("PUT", &self.key, &[("partNumber", &ns), ("uploadId", &self.id)], &[("content-md5", md5)], body).await?;
        if r.status != 200 {
            return Err(format!("part {n} of {} ({}): {}", self.key, r.status, error_text(&r.body)));
        }
        self.parts.push((n, header(&r, "etag")));
        Ok(())
    }

    /// Completes the object: (sha256 hex, version id).
    pub async fn finish(mut self) -> Result<(String, String), String> {
        if !self.buf.is_empty() || self.parts.is_empty() {
            self.flush().await?;
        }
        let xml = format!(
            "<CompleteMultipartUpload>{}</CompleteMultipartUpload>",
            self.parts.iter().map(|(n, e)| format!("<Part><PartNumber>{n}</PartNumber><ETag>{e}</ETag></Part>")).collect::<String>()
        );
        let md5 = base64::engine::general_purpose::STANDARD.encode(Md5::digest(xml.as_bytes()));
        let r = self.t.call("POST", &self.key, &[("uploadId", &self.id)], &[("content-md5", md5)], xml.into_bytes()).await?;
        // S3 can answer 200 with an error in the body
        if r.status != 200 || r.body.contains("<Error>") {
            return Err(format!("upload of {} not completed ({}): {}", self.key, r.status, error_text(&r.body)));
        }
        Ok((hex::encode(self.sha.clone().finalize()), header(&r, "x-amz-version-id")))
    }

    pub async fn abort(self) {
        let _ = self.t.call("DELETE", &self.key, &[("uploadId", &self.id)], &[], Vec::new()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// AWS's documented example (Signature V4 for S3, "GET Object").
    #[test]
    fn signs_like_aws() {
        let h: Vec<(String, String)> = [
            ("host", "examplebucket.s3.amazonaws.com"),
            ("range", "bytes=0-9"),
            ("x-amz-content-sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            ("x-amz-date", "20130524T000000Z"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        let a = authorization("GET", "/test.txt", &[], &h, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "20130524T000000Z", "us-east-1", "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY");
        assert!(a.ends_with("Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"), "{a}");
        assert!(a.contains("SignedHeaders=host;range;x-amz-content-sha256;x-amz-date"));
    }

    #[test]
    fn encodes_paths_and_reads_xml() {
        assert_eq!(enc("/b/ndr_acme/siem events/x.parquet", true), "/b/ndr_acme/siem%20events/x.parquet");
        assert_eq!(enc("a/b", false), "a%2Fb");
        assert_eq!(xml_tag("<a><UploadId>xyz</UploadId></a>", "UploadId").as_deref(), Some("xyz"));
        assert_eq!(error_text("<Error><Code>AccessDenied</Code><Message>no</Message></Error>"), "no");
    }
}
