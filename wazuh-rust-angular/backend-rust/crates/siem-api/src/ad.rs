//! Active Directory connector and AD security checks (specs/ad-connector.md).
//!
//! A tenant admin enters a read-only LDAP(S) account; every 6 hours (and on demand) the users,
//! computers, managed service accounts and privileged groups are read into `siem_ad_objects`:
//! who is privileged (nested members of the built-in admin groups), a service account (SPN,
//! managed service account, svc name), an executive (job title), enabled, last logon, password
//! age, delegation and Kerberos encryption. UEBA uses it (privileged / executive users, disabled
//! accounts still logging on) and `findings` turns it into the AD security report: stale and
//! old-password admins, passwords that never expire or are not required, Kerberoastable and
//! AS-REP-roastable accounts, unconstrained and protocol-transition delegation, DES / RC4-only,
//! reversible encryption, AdminSDHolder leftovers, inactive accounts, an old krbtgt password.
//!
//! `GET|PUT /api/v1/ad/settings`, `POST /api/v1/ad/sync` (tenant admin),
//! `GET /api/v1/ad/objects?kind=&filter=&q=`, `GET /api/v1/ad/report`.

use std::collections::HashMap;

use axum::extract::{Extension, Json as JsonBody, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use ldap3::adapters::{Adapter, EntriesOnly, PagedResults};
use ldap3::{LdapConnAsync, LdapConnSettings, Scope, SearchEntry};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::tenancy::{self, AuthCtx};
use crate::AppState;

pub const DDL: [&str; 2] = [
    "CREATE TABLE IF NOT EXISTS siem_ad_settings (id String, doc String, version UInt64) ENGINE = ReplacingMergeTree(version) ORDER BY id",
    "CREATE TABLE IF NOT EXISTS siem_ad_objects (kind LowCardinality(String), dn String, sam String, upn String, display String, title String, department String, ou String, \
     groups Array(String), privileged UInt8, via Array(String), service UInt8, executive UInt8, enabled UInt8, uac UInt32, admin_count UInt8, spns Array(String), \
     delegate_to Array(String), enc_types UInt32, os String, last_logon UInt64, pwd_last_set UInt64, created UInt64, synced_at UInt64) \
     ENGINE = ReplacingMergeTree(synced_at) ORDER BY (kind, dn) TTL toDateTime(synced_at) + INTERVAL 30 DAY",
];
const SETTINGS_ID: &str = "ad";
const SYNC_EVERY: i64 = 6 * 3600;
const DAY: u64 = 86_400;

/// The built-in groups whose (nested) members are privileged.
const PRIVILEGED_GROUPS: [&str; 12] = [
    "Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators", "Account Operators", "Backup Operators",
    "Server Operators", "Print Operators", "DnsAdmins", "Group Policy Creator Owners", "Enterprise Key Admins", "Key Admins",
];
const DEFAULT_EXEC_TITLES: &str = "chief, ceo, cfo, cto, cio, ciso, coo, president, vice president, director, head of, board, chairman, general manager";

// userAccountControl bits
const UAC_DISABLED: u32 = 0x2;
const UAC_PWD_NOT_REQUIRED: u32 = 0x20;
const UAC_REVERSIBLE: u32 = 0x80;
const UAC_DC: u32 = 0x2000;
const UAC_DONT_EXPIRE: u32 = 0x10000;
const UAC_UNCONSTRAINED: u32 = 0x80000;
const UAC_DES_ONLY: u32 = 0x200000;
const UAC_NO_PREAUTH: u32 = 0x400000;
const UAC_PROTOCOL_TRANSITION: u32 = 0x1000000;

#[derive(Serialize, Deserialize, Clone, Default, Debug)]
pub struct Settings {
    #[serde(default)]
    pub enabled: bool,
    /// ldaps://dc1.corp.local:636 (or ldap:// with StartTLS off: lab only)
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub bind_dn: String,
    /// sealed at rest; never returned
    #[serde(default)]
    pub password: String,
    /// DC=corp,DC=local
    #[serde(default)]
    pub base_dn: String,
    #[serde(default)]
    pub tls_insecure: bool,
    /// comma list matched (case-insensitive, contains) against job titles
    #[serde(default)]
    pub executive_titles: String,
    #[serde(default)]
    pub last_sync: i64,
    #[serde(default)]
    pub last_error: String,
    #[serde(default)]
    pub counts: HashMap<String, u64>,
}

#[derive(clickhouse::Row, Serialize, Deserialize, Clone, Debug, Default)]
pub struct AdObject {
    pub kind: String,
    pub dn: String,
    pub sam: String,
    pub upn: String,
    pub display: String,
    pub title: String,
    pub department: String,
    pub ou: String,
    pub groups: Vec<String>,
    pub privileged: u8,
    /// the privileged groups it is a (nested) member of
    pub via: Vec<String>,
    pub service: u8,
    pub executive: u8,
    pub enabled: u8,
    pub uac: u32,
    pub admin_count: u8,
    pub spns: Vec<String>,
    pub delegate_to: Vec<String>,
    pub enc_types: u32,
    pub os: String,
    /// Unix seconds; 0 = never / unknown
    pub last_logon: u64,
    pub pwd_last_set: u64,
    pub created: u64,
    pub synced_at: u64,
}

// ───────────────────────── reading AD ─────────────────────────

/// FILETIME (100 ns since 1601) to Unix seconds; 0 and "never" stay 0.
pub fn filetime(v: &str) -> u64 {
    let n: u64 = v.trim().parse().unwrap_or(0);
    if n == 0 || n == i64::MAX as u64 { 0 } else { (n / 10_000_000).saturating_sub(11_644_473_600) }
}

/// Generalized time ("20240131120000.0Z") to Unix seconds.
pub fn gentime(v: &str) -> u64 {
    chrono::NaiveDateTime::parse_from_str(v.get(..14).unwrap_or(""), "%Y%m%d%H%M%S").map(|t| t.and_utc().timestamp().max(0) as u64).unwrap_or(0)
}

/// "CN=Domain Admins,CN=Users,DC=x" → "Domain Admins" (escaped commas kept).
pub fn cn(dn: &str) -> String {
    let first = split_rdn(dn).0;
    first.split_once('=').map(|(_, v)| v.replace("\\,", ",")).unwrap_or_default()
}

fn split_rdn(dn: &str) -> (&str, &str) {
    let b = dn.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' {
            i += 2;
            continue;
        }
        if b[i] == b',' {
            return (&dn[..i], &dn[i + 1..]);
        }
        i += 1;
    }
    (dn, "")
}

fn executive(title: &str, list: &str) -> bool {
    let t = format!(" {} ", title.to_lowercase());
    let list = if list.trim().is_empty() { DEFAULT_EXEC_TITLES } else { list };
    list.split(',').map(|w| w.trim().to_lowercase()).filter(|w| !w.is_empty()).any(|w| {
        // short words (ceo, vp) must be whole words; longer ones may be part of the title
        if w.len() <= 4 { t.split(|c: char| !c.is_alphanumeric()).any(|x| x == w) } else { t.contains(&w) }
    })
}

/// One LDAP entry as an object (privilege is filled in afterwards).
pub fn object(kind: &str, e: &SearchEntry, exec_titles: &str, now: u64) -> AdObject {
    let one = |k: &str| e.attrs.get(k).and_then(|v| v.first()).cloned().unwrap_or_default();
    let all = |k: &str| e.attrs.get(k).cloned().unwrap_or_default();
    let uac: u32 = one("userAccountControl").parse().unwrap_or(0);
    let sam = one("sAMAccountName");
    let classes: Vec<String> = all("objectClass").iter().map(|c| c.to_lowercase()).collect();
    let spns = all("servicePrincipalName");
    let lower = sam.to_lowercase();
    let msa = classes.iter().any(|c| c.starts_with("msds-") && c.contains("managedserviceaccount"));
    let service = kind == "user" && (msa || !spns.is_empty() || lower.starts_with("svc") || lower.starts_with("sa_") || lower.ends_with("_svc") || lower.contains("service"));
    let title = one("title");
    AdObject {
        kind: kind.into(),
        dn: e.dn.clone(),
        upn: one("userPrincipalName"),
        display: one("displayName"),
        department: one("department"),
        ou: split_rdn(&e.dn).1.to_string(),
        groups: all("memberOf").iter().map(|g| cn(g)).collect(),
        service: service as u8,
        executive: (kind == "user" && executive(&title, exec_titles)) as u8,
        title,
        enabled: (uac & UAC_DISABLED == 0) as u8,
        uac,
        admin_count: (one("adminCount") == "1") as u8,
        spns,
        delegate_to: all("msDS-AllowedToDelegateTo"),
        enc_types: one("msDS-SupportedEncryptionTypes").parse().unwrap_or(0),
        os: one("operatingSystem"),
        last_logon: filetime(&one("lastLogonTimestamp")),
        pwd_last_set: filetime(&one("pwdLastSet")),
        created: gentime(&one("whenCreated")),
        synced_at: now,
        sam,
        ..Default::default()
    }
}

const ATTRS: [&str; 17] = [
    "sAMAccountName", "userPrincipalName", "displayName", "title", "department", "memberOf", "userAccountControl", "adminCount",
    "servicePrincipalName", "msDS-AllowedToDelegateTo", "msDS-SupportedEncryptionTypes", "operatingSystem", "lastLogonTimestamp",
    "pwdLastSet", "whenCreated", "objectClass", "distinguishedName",
];

async fn search(ldap: &mut ldap3::Ldap, base: &str, filter: &str, attrs: &[&str]) -> Result<Vec<SearchEntry>, String> {
    let adapters: Vec<Box<dyn Adapter<_, _>>> = vec![Box::new(EntriesOnly::new()), Box::new(PagedResults::new(500))];
    let mut s = ldap.streaming_search_with(adapters, base, Scope::Subtree, filter, attrs.to_vec()).await.map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    while let Some(e) = s.next().await.map_err(|e| e.to_string())? {
        out.push(SearchEntry::construct(e));
    }
    s.finish().await.success().map_err(|e| e.to_string())?;
    Ok(out)
}

/// An LDAP filter value with the special characters escaped (RFC 4515).
fn esc(v: &str) -> String {
    ldap3::ldap_escape(v).into_owned()
}

/// Reads the directory: every user, managed service account and computer, with privilege.
pub async fn read_directory(s: &Settings, password: &str) -> Result<Vec<AdObject>, String> {
    let settings = LdapConnSettings::new().set_no_tls_verify(s.tls_insecure).set_conn_timeout(std::time::Duration::from_secs(15));
    let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &s.url).await.map_err(|e| format!("connect {}: {e}", s.url))?;
    ldap3::drive!(conn);
    ldap.simple_bind(&s.bind_dn, password).await.map_err(|e| e.to_string())?.success().map_err(|e| format!("bind refused: {e}"))?;
    let now = chrono::Utc::now().timestamp().max(0) as u64;
    let mut out = Vec::new();
    let users = search(&mut ldap, &s.base_dn, "(|(&(objectCategory=person)(objectClass=user))(objectClass=msDS-GroupManagedServiceAccount)(objectClass=msDS-ManagedServiceAccount))", &ATTRS).await?;
    out.extend(users.iter().map(|e| object("user", e, &s.executive_titles, now)));
    let computers = search(&mut ldap, &s.base_dn, "(&(objectCategory=computer)(!(objectClass=msDS-GroupManagedServiceAccount))(!(objectClass=msDS-ManagedServiceAccount)))", &ATTRS).await?;
    out.extend(computers.iter().map(|e| object("computer", e, &s.executive_titles, now)));

    // privileged: nested members of the built-in admin groups (LDAP_MATCHING_RULE_IN_CHAIN)
    let names = PRIVILEGED_GROUPS.iter().map(|g| format!("(cn={})", esc(g))).collect::<String>();
    let groups = search(&mut ldap, &s.base_dn, &format!("(&(objectClass=group)(|{names}))"), &["cn", "distinguishedName"]).await?;
    let mut via: HashMap<String, Vec<String>> = HashMap::new();
    for g in &groups {
        let gname = cn(&g.dn);
        for m in search(&mut ldap, &s.base_dn, &format!("(memberOf:1.2.840.113556.1.4.1941:={})", esc(&g.dn)), &["distinguishedName"]).await? {
            via.entry(m.dn.to_lowercase()).or_default().push(gname.clone());
        }
        out.push(AdObject { kind: "group".into(), dn: g.dn.clone(), sam: gname.clone(), display: gname, privileged: 1, enabled: 1, ou: split_rdn(&g.dn).1.to_string(), synced_at: now, ..Default::default() });
    }
    let _ = ldap.unbind().await;
    for o in out.iter_mut().filter(|o| o.kind != "group") {
        if let Some(v) = via.get(&o.dn.to_lowercase()) {
            o.privileged = 1;
            o.via = v.clone();
        }
    }
    Ok(out)
}

// ───────────────────────── findings (the AD security report) ─────────────────────────

#[derive(Serialize, Debug)]
pub struct Finding {
    pub id: &'static str,
    pub title: &'static str,
    /// critical | high | medium | low
    pub severity: &'static str,
    pub why: &'static str,
    pub fix: &'static str,
    pub count: usize,
    /// account names, privileged first, at most 50
    pub objects: Vec<String>,
}

/// The AD weak points in `objs` at time `now` (Unix seconds). Only findings with objects.
pub fn findings(objs: &[AdObject], now: u64) -> Vec<Finding> {
    let enabled_users: Vec<&AdObject> = objs.iter().filter(|o| o.kind == "user" && o.enabled == 1).collect();
    let older = |t: u64, days: u64| t == 0 || now.saturating_sub(t) > days * DAY;
    let mut out = Vec::new();
    let mut add = |id, title, severity, why, fix, mut hit: Vec<&AdObject>| {
        if hit.is_empty() {
            return;
        }
        hit.sort_by_key(|o| (std::cmp::Reverse(o.privileged), o.sam.to_lowercase()));
        out.push(Finding { id, title, severity, why, fix, count: hit.len(), objects: hit.iter().take(50).map(|o| o.sam.clone()).collect() });
    };
    let krbtgt = objs.iter().filter(|o| o.kind == "user" && o.sam.eq_ignore_ascii_case("krbtgt") && older(o.pwd_last_set, 180)).collect();
    add("krbtgt_old", "krbtgt password older than 180 days", "high",
        "Anyone who once stole the krbtgt hash can still forge Kerberos tickets (golden tickets) until its password is changed.",
        "Reset the krbtgt password twice, some hours apart (Microsoft's New-KrbtgtKeys script).", krbtgt);
    add("stale_admins", "Privileged accounts not used for 90 days", "high",
        "Enabled admin accounts nobody uses are an easy, unnoticed way in.",
        "Disable them or remove them from the admin groups.",
        enabled_users.iter().copied().filter(|o| o.privileged == 1 && older(o.last_logon, 90)).collect());
    add("admin_old_password", "Privileged accounts with a password older than a year", "high",
        "Old admin passwords are more likely to have leaked or been cracked.",
        "Change them; use a password manager or LAPS / gMSA for admin and service accounts.",
        enabled_users.iter().copied().filter(|o| o.privileged == 1 && older(o.pwd_last_set, 365)).collect());
    add("kerberoastable", "Kerberoastable accounts (user accounts with an SPN)", "high",
        "Any domain user can request a ticket for these accounts and crack their password offline.",
        "Use group managed service accounts, or long random passwords (25+ characters) and AES only.",
        enabled_users.iter().copied().filter(|o| !o.spns.is_empty() && !o.sam.eq_ignore_ascii_case("krbtgt") && !o.sam.ends_with('$')).collect());
    add("asrep_roastable", "Accounts that do not need Kerberos pre-authentication", "high",
        "Anyone can ask the domain controller for data encrypted with these passwords and crack it offline (AS-REP roasting).",
        "Turn on 'Kerberos pre-authentication' (clear 'Do not require Kerberos preauthentication').",
        enabled_users.iter().copied().filter(|o| o.uac & UAC_NO_PREAUTH != 0).collect());
    add("unconstrained_delegation", "Unconstrained delegation outside domain controllers", "critical",
        "A server with unconstrained delegation keeps the Kerberos tickets of everyone who connects; taking it over gives their identities, admins included.",
        "Use constrained or resource-based delegation; put admins in Protected Users.",
        objs.iter().filter(|o| o.enabled == 1 && o.uac & UAC_UNCONSTRAINED != 0 && o.uac & UAC_DC == 0).collect());
    add("protocol_transition", "Constrained delegation with protocol transition", "medium",
        "These accounts can get tickets for any user to the listed services without that user's password.",
        "Check each is needed; prefer resource-based constrained delegation.",
        objs.iter().filter(|o| o.enabled == 1 && o.uac & UAC_PROTOCOL_TRANSITION != 0 && !o.delegate_to.is_empty()).collect());
    add("weak_kerberos", "Weak Kerberos encryption (DES only or RC4 only)", "medium",
        "DES and RC4 tickets are much easier to crack than AES ones.",
        "Allow AES 128/256 on the accounts and remove DES (msDS-SupportedEncryptionTypes, 'Use only DES' cleared).",
        objs.iter().filter(|o| o.enabled == 1 && (o.uac & UAC_DES_ONLY != 0 || (o.enc_types != 0 && o.enc_types & 0x18 == 0))).collect());
    add("reversible_password", "Passwords stored with reversible encryption", "high",
        "The password can be read back in clear text from the directory.",
        "Clear 'Store password using reversible encryption' and change the password.",
        enabled_users.iter().copied().filter(|o| o.uac & UAC_REVERSIBLE != 0).collect());
    add("password_not_required", "Accounts that may have an empty password", "high",
        "The 'password not required' flag lets the account have no password at all.",
        "Clear the flag (userAccountControl PASSWD_NOTREQD) and set a password.",
        enabled_users.iter().copied().filter(|o| o.uac & UAC_PWD_NOT_REQUIRED != 0).collect());
    add("password_never_expires", "Passwords that never expire", "medium",
        "These passwords may be years old; privileged ones first.",
        "Clear 'Password never expires', or use gMSA for service accounts.",
        enabled_users.iter().copied().filter(|o| o.uac & UAC_DONT_EXPIRE != 0 && !o.sam.ends_with('$')).collect());
    add("adminsdholder_leftover", "AdminSDHolder leftovers (adminCount=1, no longer an admin)", "low",
        "These accounts keep admin-style protection and permissions after leaving the admin groups, and are often forgotten.",
        "Clear adminCount and re-enable permission inheritance on them.",
        enabled_users.iter().copied().filter(|o| o.admin_count == 1 && o.privileged == 0 && !o.sam.eq_ignore_ascii_case("krbtgt")).collect());
    add("inactive_users", "Enabled users not seen for 90 days", "low",
        "Unused accounts (leavers, old test accounts) can be taken over without anyone noticing.",
        "Disable them after checking with their owners.",
        enabled_users.iter().copied().filter(|o| o.service == 0 && older(o.last_logon, 90) && older(o.created, 90) && !o.sam.eq_ignore_ascii_case("krbtgt") && !o.sam.eq_ignore_ascii_case("guest")).collect());
    add("inactive_computers", "Enabled computers not seen for 90 days", "low",
        "Old computer accounts can be reused to get into the domain.",
        "Disable and later delete them.",
        objs.iter().filter(|o| o.kind == "computer" && o.enabled == 1 && older(o.last_logon, 90)).collect());
    let order = |s: &str| match s { "critical" => 0, "high" => 1, "medium" => 2, _ => 3 };
    out.sort_by_key(|f| (order(f.severity), std::cmp::Reverse(f.count)));
    out
}

// ───────────────────────── storage ─────────────────────────

pub async fn load(state: &AppState, tenant: &str) -> Settings {
    let rows = state.db.tenant_client(tenant).query("SELECT doc FROM siem_ad_settings FINAL WHERE id = ? LIMIT 1").bind(SETTINGS_ID).fetch_all::<String>().await.unwrap_or_default();
    rows.first().and_then(|d| serde_json::from_str(d).ok()).unwrap_or_default()
}

async fn store(state: &AppState, tenant: &str, s: &Settings) -> Result<(), String> {
    state
        .db
        .tenant_client(tenant)
        .query("INSERT INTO siem_ad_settings (id, doc, version) VALUES (?, ?, ?)")
        .bind(SETTINGS_ID)
        .bind(serde_json::to_string(s).unwrap_or_default())
        .bind(chrono::Utc::now().timestamp_micros().max(0) as u64)
        .execute()
        .await
        .map_err(|e| e.to_string())
}

/// The objects of the latest sync.
pub async fn objects(state: &AppState, tenant: &str) -> Vec<AdObject> {
    state
        .db
        .tenant_client(tenant)
        .query("SELECT ?fields FROM siem_ad_objects FINAL WHERE synced_at = (SELECT max(synced_at) FROM siem_ad_objects)")
        .fetch_all::<AdObject>()
        .await
        .unwrap_or_default()
}

/// (privileged, executive, enabled) per lower-case account name (sAMAccountName and UPN), for UEBA.
pub async fn user_flags(state: &AppState, tenant: &str) -> HashMap<String, (bool, bool, bool)> {
    let mut m = HashMap::new();
    for o in objects(state, tenant).await.into_iter().filter(|o| o.kind == "user") {
        let f = (o.privileged == 1, o.executive == 1, o.enabled == 1);
        if !o.upn.is_empty() {
            m.insert(o.upn.to_lowercase(), f);
        }
        m.insert(o.sam.to_lowercase(), f);
    }
    m
}

/// Reads AD into `siem_ad_objects` and records the result in the settings.
pub async fn sync(state: &AppState, tenant: &str) -> Result<HashMap<String, u64>, String> {
    let mut s = load(state, tenant).await;
    if s.url.is_empty() || s.base_dn.is_empty() {
        return Err("Active Directory is not set up".into());
    }
    let r = read_directory(&s, &provigil_common::secrets::open(&s.password)).await;
    s.last_sync = chrono::Utc::now().timestamp();
    let out = match r {
        Ok(mut objs) => {
            // users imported from CSV (asset_coverage.rs) stay unless AD now has them
            let have: std::collections::HashSet<String> = objs.iter().map(|o| o.sam.to_lowercase()).collect();
            let now = objs.first().map(|o| o.synced_at).unwrap_or_default();
            let kept: Vec<AdObject> = objects(state, tenant).await.into_iter()
                .filter(|o| o.dn.starts_with("csv:") && !have.contains(&o.sam.to_lowercase()))
                .map(|mut o| { o.synced_at = now; o })
                .collect();
            objs.extend(kept);
            let mut ins = state.db.tenant_client(tenant).insert("siem_ad_objects").map_err(|e| e.to_string())?;
            for o in &objs {
                ins.write(o).await.map_err(|e| e.to_string())?;
            }
            ins.end().await.map_err(|e| e.to_string())?;
            let mut c: HashMap<String, u64> = HashMap::new();
            for o in &objs {
                *c.entry(o.kind.clone()).or_default() += 1;
                if o.privileged == 1 && o.kind == "user" {
                    *c.entry("privileged".into()).or_default() += 1;
                }
                if o.service == 1 {
                    *c.entry("service".into()).or_default() += 1;
                }
                if o.executive == 1 {
                    *c.entry("executive".into()).or_default() += 1;
                }
            }
            s.last_error.clear();
            s.counts = c.clone();
            Ok(c)
        }
        Err(e) => {
            s.last_error = e.clone();
            Err(e)
        }
    };
    let _ = store(state, tenant, &s).await;
    out
}

/// Every 10 minutes: tenants whose directory was last read 6 hours ago or more.
pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(600)).await;
            let mut tenants: Vec<String> = state.tenants.read().unwrap().iter().filter(|t| t.active).map(|t| crate::tenancy::normalize_tenant(&t.id)).collect();
            tenants.push(crate::tenancy::DEFAULT_TENANT.to_string());
            tenants.dedup();
            for t in tenants.into_iter().filter(|t| crate::licence::client_has(&state, t, provigil_common::modules::UEBA)) {
                let s = load(&state, &t).await;
                if s.enabled && chrono::Utc::now().timestamp() - s.last_sync >= SYNC_EVERY {
                    match sync(&state, &t).await {
                        Ok(c) => tracing::info!("AD sync for {t}: {c:?}"),
                        Err(e) => tracing::warn!("AD sync for {t}: {e}"),
                    }
                }
            }
        }
    });
}

// ───────────────────────── API ─────────────────────────

fn err(code: StatusCode, m: impl Into<String>) -> Response {
    (code, Json(json!({ "status": "error", "message": m.into() }))).into_response()
}

fn public(s: &Settings) -> Value {
    let mut v = serde_json::to_value(s).unwrap_or_default();
    v["password_set"] = json!(!s.password.is_empty());
    v["password"] = json!("");
    v
}

/// `GET /api/v1/ad/settings`
pub async fn get_settings(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>) -> Response {
    let tenant = ctx.scope();
    if !ctx.can_manage(&tenant) {
        return tenancy::forbidden();
    }
    Json(json!({ "status": "ok", "settings": public(&load(&state, &tenant).await) })).into_response()
}

/// `PUT /api/v1/ad/settings`: an empty password keeps the stored one.
pub async fn put_settings(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, JsonBody(mut s): JsonBody<Settings>) -> Response {
    let tenant = ctx.scope();
    if !ctx.can_manage(&tenant) {
        return tenancy::forbidden();
    }
    s.url = s.url.trim().to_string();
    if s.enabled && !(s.url.starts_with("ldaps://") || s.url.starts_with("ldap://")) {
        return err(StatusCode::BAD_REQUEST, "The address must start with ldaps:// (or ldap:// in a lab)");
    }
    if s.enabled && (s.bind_dn.trim().is_empty() || s.base_dn.trim().is_empty()) {
        return err(StatusCode::BAD_REQUEST, "Bind account and search base are needed");
    }
    let old = load(&state, &tenant).await;
    s.password = if s.password.is_empty() { old.password } else { provigil_common::secrets::seal(&s.password) };
    (s.last_sync, s.last_error, s.counts) = (old.last_sync, old.last_error, old.counts);
    match store(&state, &tenant, &s).await {
        Ok(()) => Json(json!({ "status": "ok", "settings": public(&s) })).into_response(),
        Err(e) => err(StatusCode::SERVICE_UNAVAILABLE, e),
    }
}

/// `POST /api/v1/ad/sync`: reads the directory now.
pub async fn post_sync(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>) -> Response {
    let tenant = ctx.scope();
    if !ctx.can_manage(&tenant) {
        return tenancy::forbidden();
    }
    match sync(&state, &tenant).await {
        Ok(c) => Json(json!({ "status": "ok", "counts": c })).into_response(),
        Err(e) => err(StatusCode::BAD_GATEWAY, e),
    }
}

#[derive(Deserialize)]
pub struct ObjectsQuery {
    #[serde(default)]
    kind: String,
    /// privileged | service | executive | disabled
    #[serde(default)]
    filter: String,
    #[serde(default)]
    q: String,
}

/// `GET /api/v1/ad/objects`: at most 1,000.
pub async fn get_objects(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>, Query(p): Query<ObjectsQuery>) -> Response {
    let q = p.q.to_lowercase();
    let mut v: Vec<AdObject> = objects(&state, &ctx.scope())
        .await
        .into_iter()
        .filter(|o| p.kind.is_empty() || o.kind == p.kind)
        .filter(|o| match p.filter.as_str() {
            "privileged" => o.privileged == 1,
            "service" => o.service == 1,
            "executive" => o.executive == 1,
            "disabled" => o.enabled == 0,
            _ => true,
        })
        .filter(|o| q.is_empty() || [&o.sam, &o.upn, &o.display, &o.title, &o.department, &o.ou].iter().any(|f| f.to_lowercase().contains(&q)))
        .collect();
    v.sort_by_key(|o| (std::cmp::Reverse(o.privileged), std::cmp::Reverse(o.executive), o.sam.to_lowercase()));
    let total = v.len();
    v.truncate(1000);
    Json(json!({ "status": "ok", "total": total, "objects": v })).into_response()
}

/// `GET /api/v1/ad/report`: the AD weak points of the latest sync.
pub async fn get_report(State(state): State<AppState>, Extension(ctx): Extension<AuthCtx>) -> Response {
    let tenant = ctx.scope();
    let objs = objects(&state, &tenant).await;
    let s = load(&state, &tenant).await;
    let f = findings(&objs, chrono::Utc::now().timestamp().max(0) as u64);
    let by = |k: &str| objs.iter().filter(|o| o.kind == k).count();
    Json(json!({
        "status": "ok",
        "last_sync": s.last_sync, "last_error": s.last_error, "configured": !s.url.is_empty(),
        "summary": {
            "users": by("user"), "computers": by("computer"),
            "privileged": objs.iter().filter(|o| o.kind == "user" && o.privileged == 1 && o.enabled == 1).count(),
            "service": objs.iter().filter(|o| o.service == 1 && o.enabled == 1).count(),
            "executive": objs.iter().filter(|o| o.executive == 1 && o.enabled == 1).count(),
            "disabled": objs.iter().filter(|o| o.kind == "user" && o.enabled == 0).count(),
        },
        "findings": f,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(dn: &str, attrs: &[(&str, &[&str])]) -> SearchEntry {
        SearchEntry {
            dn: dn.into(),
            attrs: attrs.iter().map(|(k, v)| (k.to_string(), v.iter().map(|s| s.to_string()).collect())).collect(),
            bin_attrs: HashMap::new(),
        }
    }

    #[test]
    fn reading_entries() {
        assert_eq!(filetime("133500000000000000"), 1_705_526_400);
        assert_eq!(filetime("0"), 0);
        assert_eq!(filetime("9223372036854775807"), 0);
        assert_eq!(gentime("20240131120000.0Z"), 1_706_702_400);
        assert_eq!(cn("CN=Smith\\, John,OU=Sales,DC=corp,DC=local"), "Smith, John");
        let e = entry("CN=svc_sql,OU=Service,DC=corp,DC=local", &[
            ("sAMAccountName", &["svc_sql"]), ("userAccountControl", &["66048"]), ("servicePrincipalName", &["MSSQLSvc/db1:1433"]),
            ("memberOf", &["CN=SQL Admins,OU=Groups,DC=corp,DC=local"]), ("objectClass", &["top", "person", "user"]),
        ]);
        let o = object("user", &e, "", 1);
        assert_eq!((o.service, o.enabled, o.ou.as_str(), o.groups[0].as_str()), (1, 1, "OU=Service,DC=corp,DC=local", "SQL Admins"));
        assert!(o.uac & UAC_DONT_EXPIRE != 0);
        let ceo = object("user", &entry("CN=Ann,DC=x", &[("title", &["CEO"]), ("userAccountControl", &["514"])]), "", 1);
        assert_eq!((ceo.executive, ceo.enabled), (1, 0));
        let dev = object("user", &entry("CN=Bo,DC=x", &[("title", &["Developer"])]), "", 1);
        assert_eq!(dev.executive, 0, "'developer' does not contain a whole executive word");
        let dir = object("user", &entry("CN=Cy,DC=x", &[("title", &["Sales Director"])]), "", 1);
        assert_eq!(dir.executive, 1);
    }

    #[test]
    fn ad_weak_points() {
        let now = 1_800_000_000u64;
        let u = |sam: &str, uac: u32, f: &dyn Fn(&mut AdObject)| {
            let mut o = AdObject { kind: "user".into(), sam: sam.into(), uac, enabled: (uac & 2 == 0) as u8, last_logon: now - DAY, pwd_last_set: now - DAY, created: now - 400 * DAY, ..Default::default() };
            f(&mut o);
            o
        };
        let objs = vec![
            u("krbtgt", 0x202, &|o| { o.enabled = 1; o.uac = 0x200; o.pwd_last_set = now - 400 * DAY; o.spns = vec!["kadmin/changepw".into()]; }),
            u("old.admin", 0x200, &|o| { o.privileged = 1; o.last_logon = now - 200 * DAY; }),
            u("svc_sql", 0x10200, &|o| { o.spns = vec!["MSSQLSvc/db1".into()]; o.service = 1; }),
            u("legacy", 0x400200, &|_| {}),
            u("left.user", 0x200, &|o| { o.admin_count = 1; }),
            u("ok.user", 0x200, &|_| {}),
            AdObject { kind: "computer".into(), sam: "APP01$".into(), uac: 0x81000, enabled: 1, last_logon: now - DAY, ..Default::default() },
            AdObject { kind: "computer".into(), sam: "DC01$".into(), uac: 0x82000, enabled: 1, last_logon: now - DAY, ..Default::default() },
        ];
        let f = findings(&objs, now);
        let get = |id: &str| f.iter().find(|x| x.id == id).map(|x| x.objects.clone()).unwrap_or_default();
        assert_eq!(f[0].id, "unconstrained_delegation");
        assert_eq!(get("unconstrained_delegation"), ["APP01$"], "domain controllers are expected to delegate");
        assert_eq!(get("krbtgt_old"), ["krbtgt"]);
        assert_eq!(get("stale_admins"), ["old.admin"]);
        assert_eq!(get("kerberoastable"), ["svc_sql"], "krbtgt is not Kerberoastable");
        assert_eq!(get("asrep_roastable"), ["legacy"]);
        assert_eq!(get("password_never_expires"), ["svc_sql"]);
        assert_eq!(get("adminsdholder_leftover"), ["left.user"]);
        assert_eq!(get("inactive_users"), ["old.admin"]);
    }
}
