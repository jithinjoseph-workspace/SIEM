//! The monitoring and licence agreement a client accepts before its first agent or collector
//! (specs/provigil-agreement.md). The text is built from the client's licence (modules, number of
//! computers, end date). The client's own administrator accepts it in the console; enrollment, the
//! one step every installer goes through, refuses NEW computers until then. Enrolled computers and
//! reinstalls are never refused for it.
//!
//! Each acceptance is a row of its own with the whole accepted text, never changed or deleted.

use std::collections::HashMap;
use std::sync::{LazyLock, RwLock};

use axum::extract::{Extension, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::tenancy::AuthCtx;
use crate::AppState;
use provigil_common::modules::{client_has, EDR, SIEM};

/// Raise it when the meaning of the text changes: every client is then asked again before it adds
/// computers (`the_text_changes_only_with_its_version` fails until both are updated).
pub const VERSION: &str = "1.0";
/// The party that signs for ProVigil, as it appears in the text.
const PROVIDER: &str = "ProVigil";

const TERMS: &str = include_str!("agreement/terms.txt");
const SIEM_TERMS: &str = include_str!("agreement/siem.txt");
const EDR_TERMS: &str = include_str!("agreement/edr.txt");

const DDL: &str = "CREATE TABLE IF NOT EXISTS agreement_acceptances (id String, tenant_id String, version String, modules String, max_computers UInt32, customer String, signer_name String, signer_title String, username String, ip String, text String, text_sha256 String, accepted_at UInt64) ENGINE = MergeTree ORDER BY (tenant_id, accepted_at, id)";

#[derive(Clone, Debug, clickhouse::Row, Serialize, Deserialize)]
pub struct Acceptance {
    pub id: String,
    pub tenant_id: String,
    pub version: String,
    /// "siem", "edr" or "siem,edr"
    pub modules: String,
    /// the licensed number of computers accepted; 0 = no fixed number
    pub max_computers: u32,
    pub customer: String,
    pub signer_name: String,
    pub signer_title: String,
    pub username: String,
    pub ip: String,
    pub text: String,
    pub text_sha256: String,
    pub accepted_at: u64,
}

/// What the client's licence says now.
#[derive(Clone, Debug, PartialEq)]
pub struct Order {
    pub customer: String,
    pub siem: bool,
    pub edr: bool,
    /// 0 = no fixed number
    pub max_computers: u32,
    /// YYYY-MM-DD; empty = not in a licence here
    pub expires: String,
}

impl Order {
    fn modules(&self) -> String {
        [(self.siem, SIEM), (self.edr, EDR)].iter().filter(|(on, _)| *on).map(|(_, m)| *m).collect::<Vec<_>>().join(",")
    }
}

/// Tenant -> its newest acceptance.
static ACCEPTED: LazyLock<RwLock<HashMap<String, Acceptance>>> = LazyLock::new(Default::default);

fn order(state: &AppState, tenant: &str) -> Order {
    let t = state.tenants.read().unwrap().iter().find(|t| t.id == tenant).cloned();
    let (name, own) = t.map(|t| (t.name, t.features)).unwrap_or_default();
    let features = crate::licence::features_for(tenant).unwrap_or(own);
    let lic = crate::licence::claims_for(tenant);
    let customer = lic.as_ref().map(|c| c.tenant_name.trim().to_string()).filter(|n| !n.is_empty()).or(Some(name).filter(|n| !n.trim().is_empty())).unwrap_or_else(|| tenant.to_string());
    Order {
        customer,
        siem: client_has(&features, SIEM),
        edr: client_has(&features, EDR),
        max_computers: lic.as_ref().map_or(0, |c| c.max_agents),
        expires: lic.map(|c| crate::licence::day(c.exp)).unwrap_or_default(),
    }
}

/// The agreement for this order.
fn text(o: &Order) -> String {
    let mut n = 4;
    let mut module_terms = String::new();
    for (on, part) in [(o.siem, SIEM_TERMS), (o.edr, EDR_TERMS)] {
        if on {
            module_terms += &part.replace("{{N}}", &n.to_string());
            n += 1;
        }
    }
    let modules = match (o.siem, o.edr) {
        (true, true) => "SIEM (log collection) and EDR (endpoint protection)",
        (true, false) => "SIEM (log collection)",
        (false, true) => "EDR (endpoint protection)",
        (false, false) => "none that installs software on computers",
    };
    let mut records = vec!["sign-ins, programs started and commands run"];
    if o.siem {
        records.push("the security logs of computers, servers and network devices");
    }
    if o.edr {
        records.push("network connections, changes to important files and settings, and the programs and updates installed");
    }
    let actions = if o.edr { "What it can do: stop or block harmful programs and websites, quarantine files, and cut a computer off from the network.\n" } else { "" };
    let mut t = TERMS.replace("{{MODULE_TERMS}}", &module_terms).replace("\r\n", "\n");
    for i in 1..=6 {
        t = t.replace(&format!("{{{{N{i}}}}}"), &(n + i - 1).to_string());
    }
    let computers = if o.max_computers > 0 { format!("up to {}", o.max_computers) } else { "no fixed number in the licence (see the Customer's order)".into() };
    let expires = if o.expires.is_empty() { "see the Customer's order" } else { &o.expires };
    // the customer's name last: it is the only text that did not come from this program
    t.replace("{{VERSION}}", VERSION)
        .replace("{{PROVIDER}}", PROVIDER)
        .replace("{{MODULES}}", modules)
        .replace("{{COMPUTERS}}", &computers)
        .replace("{{EXPIRES}}", expires)
        .replace("{{NOTICE_RECORDS}}", &format!("{}.", records.join("; ")))
        .replace("{{NOTICE_ACTIONS}}", actions)
        .replace("{{CUSTOMER}}", &o.customer)
}

fn sha(t: &str) -> String {
    Sha256::digest(t.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// Why this acceptance does not cover the order any more; `None` when it does.
fn gap(a: &Acceptance, o: &Order) -> Option<&'static str> {
    let has = |m: &str| a.modules.split(',').any(|x| x == m);
    if a.version != VERSION {
        Some("the terms have changed")
    } else if (o.siem && !has(SIEM)) || (o.edr && !has(EDR)) {
        Some("a module was added to the licence")
    } else if a.max_computers > 0 && (o.max_computers == 0 || o.max_computers > a.max_computers) {
        Some("the licence covers more computers than were accepted")
    } else {
        None
    }
}

async fn newest(state: &AppState, tenant: &str) -> Result<Option<Acceptance>, String> {
    if let Some(a) = ACCEPTED.read().unwrap().get(tenant) {
        return Ok(Some(a.clone()));
    }
    // accepted through another server of the cluster, or the database was away at start
    let found: Option<Acceptance> = state
        .db
        .main()
        .query("SELECT ?fields FROM agreement_acceptances WHERE tenant_id = ? ORDER BY accepted_at DESC LIMIT 1")
        .bind(tenant)
        .fetch_optional()
        .await
        .map_err(|e| e.to_string())?;
    if let Some(a) = &found {
        ACCEPTED.write().unwrap().insert(tenant.to_string(), a.clone());
    }
    Ok(found)
}

/// Called before a NEW computer enrolls and before a deployment token or kit is made.
pub async fn check(state: &AppState, tenant: &str) -> Result<(), String> {
    const WHERE: &str = "The organisation's administrator accepts it in the ProVigil console, Agent Deployment; then try again.";
    let o = order(state, tenant);
    let mut a = newest(state, tenant).await;
    // a newer one may have been accepted through another server of the cluster
    if a.as_ref().is_ok_and(|a| a.as_ref().is_some_and(|a| gap(a, &o).is_some())) {
        ACCEPTED.write().unwrap().remove(tenant);
        a = newest(state, tenant).await;
    }
    match a {
        Err(e) => {
            tracing::warn!("agreement_acceptances: {e}");
            Err("The ProVigil agreement could not be checked (database not reachable): try again shortly.".into())
        }
        Ok(None) => Err(format!("The ProVigil agreement has not been accepted yet. {WHERE}")),
        Ok(Some(a)) => match gap(&a, &o) {
            Some(why) => Err(format!("The ProVigil agreement must be accepted again: {why}. {WHERE}")),
            None => Ok(()),
        },
    }
}

fn when(ms: u64) -> String {
    chrono::DateTime::from_timestamp_millis(ms as i64).map(|d| d.format("%Y-%m-%d %H:%M UTC").to_string()).unwrap_or_default()
}

/// The accepted text with who accepted it.
fn signed(a: &Acceptance) -> String {
    format!(
        "{}\n\nACCEPTANCE\n\n  Accepted for:     {}\n  By:               {}, {}\n  Console account:  {}\n  Date:             {}\n  Record:           {}\n  SHA-256 of the text above: {}\n",
        a.text, a.customer, a.signer_name, a.signer_title, a.username, when(a.accepted_at), a.id, a.text_sha256
    )
}

/// The accepted agreement for a deployment kit: its record for `deploy.json`, and its text.
pub async fn for_kit(state: &AppState, tenant: &str) -> Option<(Value, String)> {
    let a = newest(state, tenant).await.ok().flatten()?;
    Some((json!({ "version": a.version, "customer": a.customer, "accepted_by": a.signer_name, "accepted_at": when(a.accepted_at) }), signed(&a)))
}

/// Creates the table and loads each tenant's newest acceptance (at start).
pub async fn load(state: &AppState) {
    if let Err(e) = state.db.main().query(&provigil_common::ddl::on_cluster(DDL)).execute().await {
        tracing::warn!("agreement table: {e}");
    }
    let rows: Vec<Acceptance> = state.db.main().query("SELECT ?fields FROM agreement_acceptances ORDER BY accepted_at DESC LIMIT 1 BY tenant_id").fetch_all().await.unwrap_or_default();
    *ACCEPTED.write().unwrap() = rows.into_iter().map(|a| (a.tenant_id.clone(), a)).collect();
}

/// ProVigil's platform administrators cannot accept in a client's name; `default` is their own.
fn may_accept(ctx: &AuthCtx, tenant: &str) -> bool {
    if ctx.is_super() {
        tenant == crate::tenancy::DEFAULT_TENANT
    } else {
        ctx.can_manage(tenant)
    }
}

fn bad(code: StatusCode, m: &str) -> Response {
    (code, Json(json!({ "status": "error", "message": m }))).into_response()
}

/// `GET /api/v1/deploy/agreement`: the agreement for this client's licence, and whether it is
/// accepted. Who accepted it, and the accepted text, only for the client's administrators.
pub async fn get(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>) -> Response {
    let tenant = ctx.scope();
    let o = order(&state, &tenant);
    let problem = check(&state, &tenant).await.err();
    let accepted = newest(&state, &tenant).await.ok().flatten().filter(|_| ctx.can_manage(&tenant)).map(|a| {
        json!({ "version": a.version, "name": a.signer_name, "title": a.signer_title, "at": a.accepted_at / 1000, "modules": a.modules, "max_computers": a.max_computers, "text": signed(&a) })
    });
    let t = text(&o);
    Json(json!({ "status": "ok", "ok": problem.is_none(), "problem": problem, "may_accept": may_accept(&ctx, &tenant), "version": VERSION, "customer": o.customer, "modules": o.modules(), "max_computers": o.max_computers, "expires": o.expires, "sha256": sha(&t), "text": t, "accepted": accepted })).into_response()
}

#[derive(Deserialize)]
pub struct Accept {
    /// the SHA-256 of the text the person was shown
    sha256: String,
    name: String,
    title: String,
    /// "I may accept this for the company"
    #[serde(default)]
    authorised: bool,
    /// "the people who use these computers are informed"
    #[serde(default)]
    users_informed: bool,
}

/// `POST /api/v1/deploy/agreement` (the client's tenant admin): accepts the text shown.
pub async fn accept(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, headers: HeaderMap, Json(p): Json<Accept>) -> Response {
    let tenant = ctx.scope();
    if !may_accept(&ctx, &tenant) {
        return bad(StatusCode::FORBIDDEN, "Only the organisation's own administrator can accept the agreement");
    }
    let clean = |s: &str| s.chars().filter(|c| !c.is_control()).take(120).collect::<String>().trim().to_string();
    let (name, title) = (clean(&p.name), clean(&p.title));
    if name.chars().count() < 3 || title.chars().count() < 2 {
        return bad(StatusCode::BAD_REQUEST, "Enter your full name and your position in the company");
    }
    if !p.authorised || !p.users_informed {
        return bad(StatusCode::BAD_REQUEST, "Tick both statements to accept");
    }
    let o = order(&state, &tenant);
    let t = text(&o);
    let hash = sha(&t);
    if !p.sha256.eq_ignore_ascii_case(&hash) {
        return bad(StatusCode::CONFLICT, "The agreement changed since this page was opened: reload the page and read it again");
    }
    let ip = headers.get("x-forwarded-for").or_else(|| headers.get("x-real-ip")).and_then(|v| v.to_str().ok()).and_then(|v| v.split(',').next()).map(clean).unwrap_or_default();
    let row = Acceptance {
        id: uuid::Uuid::new_v4().simple().to_string(),
        tenant_id: tenant.clone(),
        version: VERSION.into(),
        modules: o.modules(),
        max_computers: o.max_computers,
        customer: o.customer,
        signer_name: name,
        signer_title: title,
        username: ctx.username.clone(),
        ip,
        text: t,
        text_sha256: hash,
        accepted_at: chrono::Utc::now().timestamp_millis().max(0) as u64,
    };
    if let Err(e) = store(&state, &row).await {
        tracing::warn!("agreement_acceptances: {e}");
        return bad(StatusCode::SERVICE_UNAVAILABLE, "The acceptance could not be stored: try again shortly");
    }
    tracing::info!("agreement {VERSION} accepted for '{tenant}' by '{}'", ctx.username);
    ACCEPTED.write().unwrap().insert(tenant, row);
    Json(json!({ "status": "ok" })).into_response()
}

async fn store(state: &AppState, row: &Acceptance) -> Result<(), clickhouse::error::Error> {
    let mut ins = state.db.main().insert("agreement_acceptances")?;
    ins.write(row).await?;
    ins.end().await
}

/// For tests that enroll computers: the tenant has accepted everything.
#[cfg(test)]
pub(crate) fn accept_for_test(tenant: &str) {
    let a = Acceptance { tenant_id: tenant.into(), ..tests::accepted("siem,edr", 0) };
    ACCEPTED.write().unwrap().insert(tenant.into(), a);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn order(siem: bool, edr: bool, max: u32) -> Order {
        Order { customer: "ACME LLC".into(), siem, edr, max_computers: max, expires: "2027-12-31".into() }
    }

    pub(super) fn accepted(modules: &str, max: u32) -> Acceptance {
        Acceptance { id: String::new(), tenant_id: "acme".into(), version: VERSION.into(), modules: modules.into(), max_computers: max, customer: String::new(), signer_name: String::new(), signer_title: String::new(), username: String::new(), ip: String::new(), text: String::new(), text_sha256: String::new(), accepted_at: 0 }
    }

    #[test]
    fn the_text_names_the_order_and_only_the_bought_modules() {
        let both = text(&order(true, true, 500));
        for s in ["ACME LLC", "up to 500", "2027-12-31", "4. LOG COLLECTION", "5. ENDPOINT PROTECTION", "6. WHAT IS NOT COLLECTED", "11. LAW", "quarantine files"] {
            assert!(both.contains(s), "{s}");
        }
        let siem = text(&order(true, false, 0));
        assert!(siem.contains("4. LOG COLLECTION") && !siem.contains("ENDPOINT PROTECTION") && !siem.contains("quarantine") && siem.contains("10. LAW") && siem.contains("no fixed number"));
        let edr = text(&order(false, true, 5));
        assert!(edr.contains("4. ENDPOINT PROTECTION") && !edr.contains("LOG COLLECTION"));
        for t in [both, siem, edr] {
            assert!(!t.contains("{{") && !t.contains("}}"), "every field is filled in");
        }
    }

    #[test]
    fn a_new_module_more_computers_or_new_terms_ask_again() {
        assert_eq!(gap(&accepted("siem,edr", 500), &order(true, true, 500)), None);
        assert_eq!(gap(&accepted("siem,edr", 500), &order(true, false, 100)), None, "less than accepted");
        assert_eq!(gap(&accepted("siem", 0), &order(true, false, 900)), None, "no fixed number was accepted");
        assert!(gap(&accepted("siem", 500), &order(true, true, 500)).unwrap().contains("module"));
        assert!(gap(&accepted("siem", 500), &order(true, false, 501)).unwrap().contains("more computers"));
        assert!(gap(&accepted("siem", 500), &order(true, false, 0)).unwrap().contains("more computers"));
        assert!(gap(&Acceptance { version: "0.9".into(), ..accepted("siem", 500) }, &order(true, false, 500)).unwrap().contains("terms"));
    }

    #[test]
    fn only_the_clients_own_administrator_accepts() {
        let ctx = |role: &str, t: &str, asked: Option<&str>| AuthCtx { username: "u".into(), role: role.into(), tenant_id: t.into(), permissions: vec!["siem-agent-deploy".into()], features: vec![], requested_tenant: asked.map(Into::into) };
        assert!(may_accept(&ctx("tenant_admin", "acme", None), "acme"));
        assert!(!may_accept(&ctx("tenant_admin", "other", None), "acme"));
        assert!(!may_accept(&ctx("analyst", "acme", None), "acme"));
        assert!(!may_accept(&ctx("super_admin", "default", Some("acme")), "acme"), "ProVigil does not accept for a client");
        assert!(may_accept(&ctx("super_admin", "default", None), "default"));
    }

    /// Stored, then read back as a server that starts later does (a throwaway ClickHouse: PV_BENCH_CLICKHOUSE).
    #[tokio::test]
    #[ignore]
    async fn an_acceptance_is_stored_and_read_back() {
        let state = crate::test_state::state().await;
        load(&state).await;
        let ctx = AuthCtx { username: "boss".into(), role: "tenant_admin".into(), tenant_id: "agr1".into(), permissions: vec![], features: vec![], requested_tenant: None };
        assert!(check(&state, "agr1").await.unwrap_err().contains("not been accepted"));
        let send = |sha256: String, users_informed: bool| accept(State(state.clone()), Extension(ctx.clone()), HeaderMap::new(), Json(Accept { sha256, name: "Sara Ali".into(), title: "IT manager".into(), authorised: true, users_informed }));
        let hash = sha(&text(&super::order(&state, "agr1")));
        assert_eq!(send("00".into(), true).await.status(), 409, "another text than the one shown");
        assert_eq!(send(hash.clone(), false).await.status(), 400);
        assert_eq!(send(hash.clone(), true).await.status(), 200);
        ACCEPTED.write().unwrap().clear();
        assert_eq!(check(&state, "agr1").await, Ok(()), "read from the database");
        ACCEPTED.write().unwrap().clear();
        load(&state).await;
        let a = ACCEPTED.read().unwrap().get("agr1").cloned().unwrap();
        assert_eq!((a.signer_name.as_str(), a.username.as_str(), sha(&a.text) == hash), ("Sara Ali", "boss", true));
        assert!(signed(&a).contains("Sara Ali, IT manager"));
    }

    /// A changed text needs a new VERSION (clients are then asked again) and its new hash here.
    #[test]
    fn the_text_changes_only_with_its_version() {
        let all = [TERMS, SIEM_TERMS, EDR_TERMS].concat().replace("\r\n", "\n");
        assert_eq!((VERSION, &sha(&all)[..16]), ("1.0", "b548bc757a1e810f"));
    }
}
