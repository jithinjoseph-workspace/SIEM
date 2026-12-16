// Shared AI provider registry — loaded from ndr.ai_providers (super admin UI).
// Both ndr-engine (ARIA chat + verdict) and siem-engine (log parser generation) use this.
// Super admin adds any provider — OpenAI, Anthropic, Groq, or any custom endpoint.
// All AI calls from both engines route through the priority-ordered provider list.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use clickhouse::Client;
use tracing::{error, warn};

// ── Provider record ───────────────────────────────────────────────────────────

#[derive(clickhouse::Row, serde::Deserialize, Clone, Debug)]
pub struct AiProvider {
    pub name:          String,
    pub provider_type: String,
    pub api_key:       String,
    pub model:         String,
    pub base_url:      String,
    pub endpoint_path: String,
    pub msg_format:    String,
    pub priority:      u8,
}

// ── Process-level provider cache (TTL 5 min) ──────────────────────────────────
// One global cache keyed by use_case tag. Mutex prevents thundering herd on miss.

static CACHE: std::sync::OnceLock<Arc<Mutex<HashMap<String, (Vec<AiProvider>, Instant)>>>> =
    std::sync::OnceLock::new();

fn cache() -> Arc<Mutex<HashMap<String, (Vec<AiProvider>, Instant)>>> {
    CACHE.get_or_init(|| Arc::new(Mutex::new(HashMap::new()))).clone()
}

// ── Public API ────────────────────────────────────────────────────────────────

/// Load enabled providers for a use_case ("threat"|"chat"|"all"), sorted by priority, with the
/// ready AI nodes (specs/provigil-nodes.md, N3). Configured providers are cached for 5 minutes,
/// the node list for 10 seconds. Concurrent callers share the refreshed result.
pub async fn get_ai_providers(ch: &Client, use_case: &str) -> Vec<AiProvider> {
    let configured = {
        let cache = cache();
        let mut guard = cache.lock().await;
        let needs_refresh = guard.get(use_case)
            .map(|(_, ts)| ts.elapsed() > Duration::from_secs(300))
            .unwrap_or(true);
        if needs_refresh {
            let fresh = load_from_db(ch, use_case).await;
            guard.insert(use_case.to_string(), (fresh.clone(), Instant::now()));
            fresh
        } else {
            guard[use_case].0.clone()
        }
    };
    with_nodes(configured, ai_nodes(ch).await, NEXT_NODE.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
}

/// Each call starts at the next AI node, so calls spread over them.
static NEXT_NODE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static NODES: std::sync::OnceLock<Mutex<(Vec<AiProvider>, Option<Instant>)>> = std::sync::OnceLock::new();

/// The configured providers and the AI nodes (rotated by `turn`), by priority (stable).
pub fn with_nodes(mut list: Vec<AiProvider>, mut nodes: Vec<AiProvider>, turn: usize) -> Vec<AiProvider> {
    if !nodes.is_empty() {
        let k = turn % nodes.len();
        nodes.rotate_left(k);
    }
    list.extend(nodes);
    list.sort_by_key(|p| p.priority);
    list
}

/// The ready AI nodes whose model server is up (heartbeat within 30 s), as providers: Ollama's
/// OpenAI-style API on port 11434 with the model the node reported. Priority from
/// PROVIGIL_AI_NODE_PRIORITY (default 1), the same as siem-api uses.
async fn ai_nodes(ch: &Client) -> Vec<AiProvider> {
    let lock = NODES.get_or_init(|| Mutex::new((Vec::new(), None)));
    let mut g = lock.lock().await;
    if g.1.is_some_and(|t| t.elapsed() < Duration::from_secs(10)) {
        return g.0.clone();
    }
    #[derive(clickhouse::Row, serde::Deserialize)]
    struct Row { name: String, address: String, detail: String }
    let sql = "SELECT n.name AS name, n.address AS address, s.detail AS detail                FROM (SELECT id, name, address FROM ndr.cluster_nodes FINAL WHERE removed = 0 AND role = 'ai') AS n                INNER JOIN (SELECT id, detail FROM ndr.cluster_node_status FINAL WHERE at > toUnixTimestamp(now()) - 30) AS s ON n.id = s.id";
    let priority = std::env::var("PROVIGIL_AI_NODE_PRIORITY").ok().and_then(|p| p.parse().ok()).unwrap_or(1);
    // no node tables (a master without nodes, or before siem-api made them): no nodes
    let rows: Vec<Row> = ch.query(sql).fetch_all().await.unwrap_or_default();
    let list: Vec<AiProvider> = rows.into_iter().filter_map(|r| {
        let d: serde_json::Value = serde_json::from_str(&r.detail).ok()?;
        let model = d.get("model").and_then(|m| m.as_str()).filter(|m| !m.is_empty())?.to_string();
        if d.get("service_up") != Some(&serde_json::Value::Bool(true)) { return None; }
        let host = if r.address.contains(':') { format!("[{}]", r.address) } else { r.address.clone() };
        Some(AiProvider {
            name: format!("node:{}", r.name), provider_type: "openai".into(), api_key: String::new(), model,
            base_url: format!("http://{host}:11434"), endpoint_path: "/v1/chat/completions".into(),
            msg_format: "openai".into(), priority,
        })
    }).collect();
    *g = (list.clone(), Some(Instant::now()));
    list
}

/// A provider that can be called: a key, or its own address (a self-hosted model server, an AI node).
pub fn usable(p: &AiProvider) -> bool {
    !p.api_key.is_empty() || !p.base_url.is_empty()
}

/// System + single user prompt → response text.
/// Tries providers in priority order; returns empty string when all fail or none configured.
/// Used by: siem-engine log parser generation, ndr-engine verdict (auto-investigate).
pub async fn generate_simple(ch: &Client, use_case: &str, system: &str, prompt: &str) -> String {
    let providers = get_ai_providers(ch, use_case).await;
    if providers.is_empty() {
        warn!("ai_providers: no providers configured for use_case={use_case} — add one in Settings > AI Configuration");
        return String::new();
    }
    generate_with_providers(&providers, system, prompt).await
}

/// Same as `generate_simple` for a provider list you already have (priority order, first non-empty answer wins).
pub async fn generate_with_providers(providers: &[AiProvider], system: &str, prompt: &str) -> String {
    for p in providers {
        if !usable(p) { continue; }
        let result = call_simple(p, system, prompt).await;
        if !result.is_empty() { return result; }
        warn!("ai_providers: '{}' returned empty, trying next", p.name);
    }
    String::new()
}

// ── Embeddings (for RAG / similarity search) ───────────────────────────────────
// Only an "openai" provider_type row can serve this: Anthropic has no embeddings endpoint,
// and the provider table has no entries of any other type that do either. `p.model` holds a
// CHAT model (e.g. "gpt-4o-mini") for that same row, so it is never reused here — the
// embedding model is fixed to a known-good one, not read from provider config.
const EMBEDDING_MODEL: &str = "text-embedding-3-small";
pub const EMBEDDING_DIMS: usize = 1536;

/// First configured OpenAI-compatible provider's embedding of `text`, or `None` when no such
/// provider is configured or the call fails. Tries providers in priority order like `generate_simple`.
pub async fn embed_text(ch: &Client, text: &str) -> Option<Vec<f32>> {
    let providers = get_ai_providers(ch, "embeddings").await;
    embed_with_providers(&providers, text).await
}

/// Same as `embed_text` for a provider list already in hand.
pub async fn embed_with_providers(providers: &[AiProvider], text: &str) -> Option<Vec<f32>> {
    for p in providers {
        if !usable(p) || p.provider_type != "openai" { continue; }
        match call_embeddings(p, text).await {
            Some(v) => return Some(v),
            None => warn!("ai_providers: embeddings call to '{}' failed, trying next", p.name),
        }
    }
    None
}

async fn call_embeddings(p: &AiProvider, text: &str) -> Option<Vec<f32>> {
    let base = if p.base_url.is_empty() { "https://api.openai.com".to_string() }
               else { p.base_url.trim_end_matches('/').to_string() };
    let http = reqwest::Client::builder().timeout(Duration::from_secs(30)).build().ok()?;
    let resp = http.post(format!("{base}/v1/embeddings"))
        .bearer_auth(&p.api_key)
        .json(&serde_json::json!({ "model": EMBEDDING_MODEL, "input": text }))
        .send().await.ok()?;
    if !resp.status().is_success() {
        warn!("ai_providers: embeddings HTTP {} from '{}'", resp.status(), p.name);
        return None;
    }
    let data: serde_json::Value = resp.json().await.ok()?;
    let arr = data["data"][0]["embedding"].as_array()?;
    Some(arr.iter().filter_map(|v| v.as_f64()).map(|v| v as f32).collect())
}

// ── DB load ───────────────────────────────────────────────────────────────────

async fn load_from_db(ch: &Client, use_case: &str) -> Vec<AiProvider> {
    #[derive(clickhouse::Row, serde::Deserialize)]
    struct Row {
        name: String, provider_type: String, api_key: String,
        model: String, base_url: String, endpoint_path: String,
        msg_format: String, priority: u8,
    }

    fn esc(s: &str) -> String { s.replace('\'', "''") }

    let sql = format!(
        "SELECT name, provider_type, api_key, model, base_url, endpoint_path, msg_format, priority \
         FROM ndr.ai_providers FINAL \
         WHERE enabled = 1 AND (use_case = 'all' OR use_case = '{}') \
         ORDER BY priority ASC LIMIT 10",
        esc(use_case)
    );

    match ch.query(&sql).fetch_all::<Row>().await {
        // siem-api stores the keys sealed
        Ok(rows) => rows.into_iter().map(|r| AiProvider {
            name: r.name, provider_type: r.provider_type, api_key: crate::secrets::open(&r.api_key),
            model: r.model, base_url: r.base_url, endpoint_path: r.endpoint_path,
            msg_format: r.msg_format, priority: r.priority,
        }).collect(),
        Err(e) => {
            warn!("ai_providers: DB load failed (table may not exist yet): {e}");
            vec![]
        }
    }
}

// ── HTTP dispatch ─────────────────────────────────────────────────────────────

async fn call_simple(p: &AiProvider, system: &str, prompt: &str) -> String {
    if p.provider_type == "anthropic" {
        return call_anthropic(p, system, prompt).await;
    }
    let base  = if p.base_url.is_empty()      { "https://api.openai.com".to_string() }
                else { p.base_url.trim_end_matches('/').to_string() };
    let path  = if p.endpoint_path.is_empty() { "/v1/chat/completions".to_string() }
                else { p.endpoint_path.clone() };
    let model = if p.model.is_empty()         { "gpt-4o-mini".to_string() }
                else { p.model.clone() };
    call_openai_compat(&p.api_key, &model, &format!("{base}{path}"), system, prompt).await
}

async fn call_openai_compat(key: &str, model: &str, endpoint: &str, system: &str, prompt: &str) -> String {
    let http = match reqwest::Client::builder().timeout(Duration::from_secs(60)).build() {
        Ok(c)  => c,
        Err(e) => { error!("ai_providers: reqwest build failed: {e}"); return String::new(); }
    };

    let body = serde_json::json!({
        "model": model, "temperature": 0.1, "max_tokens": 1024,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user",   "content": prompt}
        ]
    });

    let resp = match http.post(endpoint).bearer_auth(key).json(&body).send().await {
        Ok(r)  => r,
        Err(e) => { error!("ai_providers: request to {endpoint} failed: {e}"); return String::new(); }
    };

    let data = match resp.json::<serde_json::Value>().await {
        Ok(d)  => d,
        Err(e) => { error!("ai_providers: response parse failed: {e}"); return String::new(); }
    };

    if let Some(m) = data["error"]["message"].as_str() {
        warn!("ai_providers: {endpoint} refused the request: {m}");
    }
    data["choices"][0]["message"]["content"].as_str().unwrap_or("").trim().to_string()
}

async fn call_anthropic(p: &AiProvider, system: &str, prompt: &str) -> String {
    let model    = if p.model.is_empty()         { "claude-sonnet-4-6"         } else { p.model.as_str() };
    let base     = if p.base_url.is_empty()      { "https://api.anthropic.com" } else { p.base_url.trim_end_matches('/') };
    let path     = if p.endpoint_path.is_empty() { "/v1/messages"              } else { p.endpoint_path.as_str() };
    let endpoint = format!("{base}{path}");

    let http = match reqwest::Client::builder().timeout(Duration::from_secs(60)).build() {
        Ok(c)  => c,
        Err(e) => { error!("ai_providers: reqwest build failed: {e}"); return String::new(); }
    };

    let resp = match http.post(&endpoint)
        .header("x-api-key", &p.api_key)
        .header("anthropic-version", "2023-06-01")
        .json(&serde_json::json!({
            "model": model, "max_tokens": 1024, "system": system,
            "messages": [{"role": "user", "content": prompt}]
        })).send().await
    {
        Ok(r)  => r,
        Err(e) => { error!("ai_providers: Anthropic request to {endpoint} failed: {e}"); return String::new(); }
    };

    let data = match resp.json::<serde_json::Value>().await {
        Ok(d)  => d,
        Err(_) => return String::new(),
    };

    if let Some(m) = data["error"]["message"].as_str() {
        warn!("ai_providers: {endpoint} refused the request: {m}");
    }
    data["content"][0]["text"].as_str().unwrap_or("").trim().to_string()
}

#[cfg(test)]
mod node_tests {
    use super::*;

    fn p(name: &str, priority: u8, key: &str, base: &str) -> AiProvider {
        AiProvider { name: name.into(), provider_type: "openai".into(), api_key: key.into(), model: "m".into(), base_url: base.into(), endpoint_path: String::new(), msg_format: String::new(), priority }
    }

    #[test]
    fn nodes_take_turns_and_cloud_stays_behind_them() {
        let cloud = p("cloud", 5, "k", "");
        let nodes = vec![p("node:a", 1, "", "http://a:11434"), p("node:b", 1, "", "http://b:11434")];
        let names = |v: Vec<AiProvider>| v.into_iter().map(|p| p.name).collect::<Vec<_>>();
        assert_eq!(names(with_nodes(vec![cloud.clone()], nodes.clone(), 0)), ["node:a", "node:b", "cloud"]);
        assert_eq!(names(with_nodes(vec![cloud.clone()], nodes.clone(), 1)), ["node:b", "node:a", "cloud"]);
        assert_eq!(names(with_nodes(vec![cloud], Vec::new(), 7)), ["cloud"]);
    }

    #[test]
    fn a_model_server_without_a_key_is_usable() {
        assert!(usable(&p("node:a", 1, "", "http://a:11434")));
        assert!(usable(&p("cloud", 5, "k", "")));
        assert!(!usable(&p("empty", 5, "", "")));
    }
}

#[cfg(test)]
mod embedding_tests {
    use super::*;

    /// The stored (sealed) key opens and the provider answers; needs AGENT_KEYS_SECRET too.
    #[tokio::test]
    #[ignore]
    async fn the_real_configured_provider_answers() {
        let ch = Client::default()
            .with_url(std::env::var("CLICKHOUSE_URL").unwrap_or_else(|_| "http://127.0.0.1:8123".into()))
            .with_user(std::env::var("CLICKHOUSE_USER").unwrap_or_else(|_| "default".into()))
            .with_password(crate::clickhouse::password());
        for p in get_ai_providers(&ch, "threat").await {
            assert!(!p.api_key.starts_with(crate::secrets::PREFIX), "{}: the key was not opened", p.name);
            let answer = call_simple(&p, "You are a test assistant.", "Reply with exactly: OK").await;
            println!("{} ({}): {answer:?}", p.name, p.model);
            assert!(!answer.is_empty(), "{} did not answer", p.name);
        }
    }

    // Against the real, already-configured provider table (this project's local ClickHouse
    // has a working "OpenAI" row — see ndr.ai_providers):
    //   CLICKHOUSE_URL=... CLICKHOUSE_USER=... CLICKHOUSE_PASSWORD=... \
    //   cargo test -p provigil-common embed_text_against_the_real -- --ignored --nocapture
    #[tokio::test]
    #[ignore]
    async fn embed_text_against_the_real_configured_provider() {
        let url  = std::env::var("CLICKHOUSE_URL").unwrap_or_else(|_| "http://127.0.0.1:8123".into());
        let user = std::env::var("CLICKHOUSE_USER").unwrap_or_else(|_| "default".into());
        let pass = crate::clickhouse::password();
        let ch = Client::default().with_url(url).with_user(user).with_password(pass);

        let v = embed_text(&ch, "192.168.1.76 made a suspicious DNS lookup to a known-bad domain")
            .await.expect("a real embeddings-capable provider is configured for this project");
        assert_eq!(v.len(), EMBEDDING_DIMS, "text-embedding-3-small is a {EMBEDDING_DIMS}-dim model");
        assert!(v.iter().any(|&x| x != 0.0), "not a zero vector");

        // same text, called twice, must be identical (deterministic embedding, not random)
        let v2 = embed_text(&ch, "192.168.1.76 made a suspicious DNS lookup to a known-bad domain").await.unwrap();
        assert_eq!(v, v2);

        // a different sentence must produce a different vector
        let v3 = embed_text(&ch, "completely unrelated text about cooking pasta").await.unwrap();
        assert_ne!(v, v3);
    }
}
