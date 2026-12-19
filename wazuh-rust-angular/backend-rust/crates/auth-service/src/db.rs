use anyhow::Result;
use clickhouse::Client;
use serde::Deserialize;

/// Row from the users table — column names match the real ClickHouse schema.
#[derive(Debug, Clone, Deserialize, clickhouse::Row)]
pub struct UserRow {
    pub id:            String,   // primary key
    pub username:      String,
    pub password_hash: String,
    pub role:          String,
    pub tenant_id:     String,
    pub permissions:   String,   // comma-separated page permissions
    pub active:        u8,
    pub gmail:         String,
    pub secret_code:   String,
}

/// The platform's activity log: sign-ins (here) and console changes (siem-api tenancy.rs), kept 13 months.
pub const ACTIVITY_DDL: &str = "CREATE TABLE IF NOT EXISTS activity_log (ts DateTime64(3), tenant_id LowCardinality(String), username String, role LowCardinality(String), action LowCardinality(String), method LowCardinality(String), path String, status UInt16, ip String, detail String) ENGINE = MergeTree PARTITION BY toYYYYMM(ts) ORDER BY (tenant_id, ts) TTL toDateTime(ts) + INTERVAL 400 DAY";

/// Two-step sign-in, one row per user; off = an empty secret. Secret and backup codes are sealed with
/// AGENT_KEYS_SECRET (provigil_common::secrets).
const MFA_DDL: &str = "CREATE TABLE IF NOT EXISTS user_mfa (user_id String, secret String, backup String, updated_at DateTime64(3) DEFAULT now64(3)) ENGINE = ReplacingMergeTree(updated_at) ORDER BY user_id";

/// Per-tenant organization logo (base64-encoded raster image). Empty data = removed.
const TENANT_LOGOS_DDL: &str = "CREATE TABLE IF NOT EXISTS tenant_logos (tenant_id String, content_type LowCardinality(String), data String, updated_at DateTime64(3) DEFAULT now64(3)) ENGINE = ReplacingMergeTree(updated_at) ORDER BY tenant_id";

/// Per-tenant workspace color theme preference.
const TENANT_THEMES_DDL: &str = "CREATE TABLE IF NOT EXISTS tenant_themes (tenant_id String, theme LowCardinality(String), updated_at DateTime64(3) DEFAULT now64(3)) ENGINE = ReplacingMergeTree(updated_at) ORDER BY tenant_id";

#[derive(Debug, Clone)]
pub struct TenantLogo {
    pub content_type: String,
    pub data_b64:     String,
    pub version:      i64,
}

/// A user's two-step sign-in: the authenticator app's secret and the unused backup codes.
#[derive(Clone)]
pub struct Mfa {
    pub secret: String,
    pub backup: Vec<String>,
}

/// A module that was part of others became one of its own: once, every client with one of
/// `clients_with` gets it, and every user with one of `users_with` gets its permission, so nobody
/// loses its pages. A marker row in `schema_migrations` stops it from running again (an admin may
/// later take the module away).
async fn split_module(client: &Client, module: &str, clients_with: &[&str], users_with: &[&str]) {
    let list = |col: &str| format!("arrayMap(x -> trimBoth(x), splitByChar(',', coalesce({col}, '')))");
    let add = |table: &str, col: &str, with: &[&str]| format!(
        "ALTER TABLE {table} UPDATE {col} = concat({col}, ',{module}') WHERE hasAny({l}, ['{}']) AND NOT has({l}, '{module}') SETTINGS mutations_sync = 1",
        with.join("','"),
        l = list(col)
    );
    run_once(client, &format!("{module}-module"), &[add("tenants", "features", clients_with), add("users", "permissions", users_with)]).await;
}

/// An empty module list meant every module until 2026-12-15 and means none since: once, clients
/// without a list get every module, so nobody loses a page. A list emptied later stays empty.
async fn fill_empty_lists(client: &Client) {
    // a new install has no client yet, so nothing to fill; asking again at its next start would
    // give everything to a client an admin emptied meanwhile
    let clients = client.query("SELECT count() FROM system.tables WHERE database = currentDatabase() AND name = 'tenants'").fetch_one::<u64>().await;
    let fill = format!(
        "ALTER TABLE tenants UPDATE features = '{}' WHERE empty(replaceRegexpAll(coalesce(features, ''), '[, ]', '')) SETTINGS mutations_sync = 1",
        provigil_common::modules::ALL.join(",")
    );
    match clients {
        Ok(0) => run_once(client, "module-lists-filled", &[]).await,
        Ok(_) => run_once(client, "module-lists-filled", &[fill]).await,
        Err(e) => tracing::warn!("module-lists-filled migration not done (tried again at the next start): {e}"),
    }
}

/// Runs a migration's statements unless its marker says it ran.
async fn run_once(client: &Client, marker: &str, statements: &[String]) {
    let _ = client.query("CREATE TABLE IF NOT EXISTS schema_migrations (name String, at DateTime DEFAULT now()) ENGINE = ReplacingMergeTree ORDER BY name").execute().await;
    let done = client.query("SELECT count() FROM schema_migrations WHERE name = ?").bind(marker).fetch_one::<u64>().await;
    if !matches!(done, Ok(0)) {
        return;
    }
    for q in statements {
        if let Err(e) = client.query(q).execute().await {
            return tracing::warn!("{marker} migration not done (tried again at the next start): {e}");
        }
    }
    match client.query("INSERT INTO schema_migrations (name) VALUES (?)").bind(marker).execute().await {
        Ok(_) => tracing::info!("{marker} migration done"),
        Err(e) => tracing::warn!("{marker} migration: marker not written: {e}"),
    }
}

/// The database refuses a user name the sign-in would not take, whoever writes it (also in both init.sql).
const USERNAME_RULE: &str = "ALTER TABLE users ADD CONSTRAINT IF NOT EXISTS username_ok CHECK match(username, '^[A-Za-z0-9_.@-]{1,128}$')";

pub struct AuthDb {
    client: Client,
}

impl AuthDb {
    pub async fn new(_url: &str) -> Result<Self> {
        let cfg = provigil_common::clickhouse::ClickHouseConfig::from_env();
        let client = cfg.build_client();
        let _ = client.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS last_login DateTime DEFAULT now()").execute().await;
        let _ = client.query("ALTER TABLE tenants ADD COLUMN IF NOT EXISTS ai_enabled UInt8 DEFAULT 1").execute().await;
        let _ = client.query("ALTER TABLE tenants ADD COLUMN IF NOT EXISTS updated_at DateTime DEFAULT now()").execute().await;
        let _ = client.query(&provigil_common::ddl::on_cluster(USERNAME_RULE)).execute().await;
        let _ = client.query(ACTIVITY_DDL).execute().await;
        let _ = client.query(&provigil_common::ddl::on_cluster(MFA_DDL)).execute().await;
        let _ = client.query(&provigil_common::ddl::on_cluster(TENANT_LOGOS_DDL)).execute().await;
        let _ = client.query(&provigil_common::ddl::on_cluster(TENANT_THEMES_DDL)).execute().await;
        split_module(&client, "edr", &["siem"], &["siem"]).await; // 2026-12-10
        split_module(&client, "ueba", &["siem", "ndr"], &["siem", "siem-alerts", "alerts"]).await; // 2026-12-15
        fill_empty_lists(&client).await; // 2026-12-15
        Ok(Self { client })
    }

    /// One sign-in in the activity log (siem-api writes the console's changes to the same table).
    pub async fn log_sign_in(&self, tenant_id: &str, username: &str, ok: bool, status: u16, ip: &str, detail: &str) {
        self.log_activity(tenant_id, username, if ok { "sign-in" } else { "sign-in failed" }, "/api/auth/login", status, ip, detail).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn log_activity(&self, tenant_id: &str, username: &str, action: &str, path: &str, status: u16, ip: &str, detail: &str) {
        let r = self.client
            .query("INSERT INTO activity_log (ts, tenant_id, username, role, action, method, path, status, ip, detail) \
                    SETTINGS async_insert = 1, wait_for_async_insert = 0 \
                    VALUES (now64(3), ?, ?, '', ?, 'POST', ?, ?, ?, ?)")
            .bind(tenant_id).bind(username).bind(action)
            .bind(path).bind(status).bind(ip).bind(detail)
            .execute().await;
        if let Err(e) = r {
            tracing::warn!("activity log: {e}");
        }
    }

    /// The user's two-step sign-in, None when it is off. An error must refuse the sign-in, not skip
    /// the code; so a missing table (the schema is often made after this service starts) is made here.
    pub async fn get_mfa(&self, user_id: &str) -> Result<Option<Mfa>> {
        let read = || self.client.query("SELECT secret, backup FROM user_mfa FINAL WHERE user_id = ?").bind(user_id).fetch_optional::<(String, String)>();
        let row = match read().await {
            Ok(r) => r,
            Err(_) => {
                self.client.query(&provigil_common::ddl::on_cluster(MFA_DDL)).execute().await?;
                read().await?
            }
        };
        let Some((secret, backup)) = row.filter(|(s, _)| !s.is_empty()) else { return Ok(None) };
        let secret = provigil_common::secrets::open(&secret);
        if secret.is_empty() {
            anyhow::bail!("the secret cannot be opened (AGENT_KEYS_SECRET changed or unset)");
        }
        let backup = provigil_common::secrets::open(&backup).split(',').filter(|c| !c.is_empty()).map(str::to_string).collect();
        Ok(Some(Mfa { secret, backup }))
    }

    pub async fn set_mfa(&self, user_id: &str, mfa: Option<&Mfa>) -> Result<()> {
        use provigil_common::secrets::seal;
        let (secret, backup) = mfa.map(|m| (seal(&m.secret), seal(&m.backup.join(",")))).unwrap_or_default();
        self.client.query("INSERT INTO user_mfa (user_id, secret, backup) VALUES (?, ?, ?)")
            .bind(user_id).bind(secret).bind(backup).execute().await?;
        Ok(())
    }

    /// The users with two-step sign-in on.
    pub async fn mfa_user_ids(&self) -> Result<std::collections::HashSet<String>> {
        Ok(self.client.query("SELECT user_id FROM user_mfa FINAL WHERE secret != ''").fetch_all::<String>().await?.into_iter().collect())
    }

    /// Fetch a user by username within a tenant.
    pub async fn get_user(&self, username: &str, tenant_id: &str) -> Result<Option<UserRow>> {
        let tenant_clause = if tenant_id.is_empty() {
            String::new()
        } else {
            format!("AND tenant_id = '{}'", escape(tenant_id))
        };
        let q = format!(
            "SELECT id, username, password_hash, role, tenant_id, permissions,
                    active, coalesce(gmail,'') AS gmail, coalesce(secret_code,'') AS secret_code
             FROM users FINAL
             WHERE username = '{u}'
             {tenant_clause}
             LIMIT 1",
            u = escape(username),
        );
        let mut cur = self.client.query(&q).fetch::<UserRow>()?;
        Ok(cur.next().await?)
    }

    /// Fetch a user by username across ALL tenants (used by check_username to resolve tenant).
    pub async fn get_user_any_tenant(&self, username: &str) -> Result<Option<UserRow>> {
        let q = format!(
            "SELECT id, username, password_hash, role, tenant_id, permissions,
                    active, coalesce(gmail,'') AS gmail, coalesce(secret_code,'') AS secret_code
             FROM users FINAL
             WHERE username = '{u}'
             LIMIT 1",
            u = escape(username),
        );
        let mut cur = self.client.query(&q).fetch::<UserRow>()?;
        Ok(cur.next().await?)
    }

    /// Fetch a user by internal id (used in MFA second step).
    pub async fn get_user_by_id(&self, id: &str) -> Result<Option<UserRow>> {
        let q = format!(
            "SELECT id, username, password_hash, role, tenant_id, permissions,
                    active, coalesce(gmail,'') AS gmail, coalesce(secret_code,'') AS secret_code
             FROM users
             WHERE id = '{}'
             LIMIT 1",
            escape(id)
        );
        let mut cur = self.client.query(&q).fetch::<UserRow>()?;
        Ok(cur.next().await?)
    }

    /// Check whether a tenant is active.
    pub async fn is_tenant_active(&self, tenant_id: &str) -> Result<bool> {
        #[derive(Deserialize, clickhouse::Row)]
        struct Row { active: u8 }
        let q = format!(
            "SELECT active FROM tenants WHERE id = '{}' LIMIT 1",
            escape(tenant_id)
        );
        let mut cur = self.client.query(&q).fetch::<Row>()?;
        match cur.next().await? {
            Some(r) => Ok(r.active == 1),
            None    => Ok(false),
        }
    }

    /// Feature flags for a tenant — stored as JSON array in tenants.features column.
    pub async fn tenant_id_exists(&self, id: &str) -> bool {
        #[derive(Deserialize, clickhouse::Row)]
        struct Row { cnt: u64 }
        let q = format!("SELECT count() AS cnt FROM tenants FINAL WHERE id = '{}'", escape(id));
        self.client.query(&q).fetch_one::<Row>().await
            .map(|r| r.cnt > 0)
            .unwrap_or(false)
    }

    pub async fn get_tenant_features(&self, tenant_id: &str) -> Result<Vec<String>> {
        #[derive(Deserialize, clickhouse::Row)]
        struct Row { features: String }
        let q = format!(
            "SELECT coalesce(features, '') AS features
             FROM tenants FINAL WHERE id = '{}' LIMIT 1",
            escape(tenant_id)
        );
        let mut cur = self.client.query(&q).fetch::<Row>()?;
        if let Some(r) = cur.next().await? {
            // features stored as comma-separated (e.g. "ndr,ai,soar")
            let feats: Vec<String> = r.features
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            return Ok(feats);
        }
        Ok(vec![])
    }

    /// AI-analysis feature toggle for a tenant.
    pub async fn get_tenant_ai_enabled(&self, tenant_id: &str) -> bool {
        #[derive(Deserialize, clickhouse::Row)]
        struct Row { ai_enabled: u8 }
        let q = format!(
            "SELECT ai_enabled FROM tenants FINAL WHERE id = '{}' LIMIT 1",
            escape(tenant_id)
        );
        let Ok(mut cur) = self.client.query(&q).fetch::<Row>() else { return false };
        cur.next().await.ok().flatten().map(|r| r.ai_enabled == 1).unwrap_or(false)
    }

    /// Sensor IDs scoped to a user (empty = all sensors for the tenant).
    pub async fn get_sensor_ids(&self, user_id: &str) -> Result<Vec<String>> {
        #[derive(Deserialize, clickhouse::Row)]
        struct Row { sensor_id: String }
        let q = format!(
            "SELECT sensor_id FROM user_sensor_assignments WHERE user_id = '{}'",
            escape(user_id)
        );
        let mut cur = self.client.query(&q).fetch::<Row>()?;
        let mut ids = Vec::new();
        while let Some(r) = cur.next().await? { ids.push(r.sensor_id); }
        Ok(ids)
    }

    /// Tenant admin email for new-device notifications.
    pub async fn get_tenant_admin_email(&self, tenant_id: &str) -> Result<Option<String>> {
        #[derive(Deserialize, clickhouse::Row)]
        struct Row { gmail: String }
        let q = format!(
            "SELECT coalesce(gmail, '') AS gmail
             FROM users
             WHERE tenant_id = '{}' AND role IN ('tenant_admin','super_admin')
               AND gmail != ''
             LIMIT 1",
            escape(tenant_id)
        );
        let mut cur = self.client.query(&q).fetch::<Row>()?;
        Ok(cur.next().await?.map(|r| r.gmail).filter(|e| !e.is_empty()))
    }

    /// Update password hash (password reset).
    pub async fn set_password_hash(&self, user_id: &str, new_hash: &str) -> Result<()> {
        // mutations_sync=1: block until applied - a password reset must take
        // effect before this call returns, not asynchronously later.
        self.client
            .query(&format!(
                "ALTER TABLE users UPDATE password_hash = '{}' WHERE id = '{}' SETTINGS mutations_sync=1",
                escape(new_hash), escape(user_id)
            ))
            .execute()
            .await?;
        Ok(())
    }

    // ─────────────────────────────────────────────────────────────────────────
    // User management
    // ─────────────────────────────────────────────────────────────────────────

    pub async fn get_all_users(&self) -> Result<Vec<serde_json::Value>> {
        #[derive(Deserialize, clickhouse::Row)]
        struct Row {
            id: String, username: String, role: String,
            tenant_id: String, permissions: String, active: u8,
            gmail: String, created_at: String,
        }
        let q = "SELECT id, username, role, tenant_id, permissions, active, \
                        coalesce(gmail,'') AS gmail, toString(created_at) AS created_at \
                 FROM users ORDER BY created_at DESC";
        let mut cur = self.client.query(q).fetch::<Row>()?;
        let mut out = Vec::new();
        while let Some(r) = cur.next().await? {
            out.push(serde_json::json!({
                "id": r.id, "username": r.username, "role": r.role,
                "tenant_id": r.tenant_id, "permissions": r.permissions,
                "active": r.active, "gmail": r.gmail, "created_at": r.created_at,
            }));
        }
        Ok(out)
    }

    pub async fn get_users_by_tenant(&self, tenant_id: &str) -> Result<Vec<serde_json::Value>> {
        #[derive(Deserialize, clickhouse::Row)]
        struct Row {
            id: String, username: String, role: String,
            tenant_id: String, permissions: String, active: u8,
            gmail: String, created_at: String,
        }
        let q = format!(
            "SELECT id, username, role, tenant_id, permissions, active, \
                    coalesce(gmail,'') AS gmail, toString(created_at) AS created_at \
             FROM users WHERE tenant_id = '{}' AND role != 'super_admin' \
             ORDER BY created_at DESC",
            escape(tenant_id)
        );
        let mut cur = self.client.query(&q).fetch::<Row>()?;
        let mut out = Vec::new();
        while let Some(r) = cur.next().await? {
            out.push(serde_json::json!({
                "id": r.id, "username": r.username, "role": r.role,
                "tenant_id": r.tenant_id, "permissions": r.permissions,
                "active": r.active, "gmail": r.gmail, "created_at": r.created_at,
            }));
        }
        Ok(out)
    }

    pub async fn get_user_identity(&self, id: &str) -> Result<Option<(String, String, String)>> {
        #[derive(Deserialize, clickhouse::Row)]
        struct Row { username: String, role: String, tenant_id: String }
        let q = format!(
            "SELECT username, role, tenant_id FROM users WHERE id = '{}' LIMIT 1",
            escape(id)
        );
        let mut cur = self.client.query(&q).fetch::<Row>()?;
        Ok(cur.next().await?.map(|r| (r.username, r.role, r.tenant_id)))
    }

    pub async fn get_user_by_username_json(&self, username: &str) -> Result<Option<serde_json::Value>> {
        #[derive(Deserialize, clickhouse::Row)]
        struct Row {
            id: String, username: String, role: String, tenant_id: String,
            permissions: String, active: u8, gmail: String, secret_code: String,
        }
        let q = format!(
            "SELECT id, username, role, tenant_id, permissions, active, \
                    coalesce(gmail,'') AS gmail, coalesce(secret_code,'') AS secret_code \
             FROM users WHERE username = '{}' LIMIT 1",
            escape(username)
        );
        let mut cur = self.client.query(&q).fetch::<Row>()?;
        Ok(cur.next().await?.map(|r| serde_json::json!({
            "id": r.id, "username": r.username, "role": r.role,
            "tenant_id": r.tenant_id, "permissions": r.permissions,
            "active": r.active, "gmail": r.gmail, "secret_code": r.secret_code,
        })))
    }

    #[allow(clippy::too_many_arguments)]
    /// False when the name is taken, by any client and in any letter case: the table keeps one row
    /// per name, so a second user would replace the first (even the super admin).
    pub async fn create_user(
        &self, username: &str, hash: &str, role: &str,
        tenant_id: &str, permissions: &str, gmail: &str, secret_code: &str,
    ) -> Result<bool> {
        let id = uuid::Uuid::new_v4().to_string();
        let same_name = format!("lower(username) = lower('{}')", escape(username));
        let q = format!(
            "INSERT INTO users (id, username, password_hash, role, tenant_id, permissions, \
                                active, created_at, last_login, gmail, secret_code) \
             SELECT '{id}', '{}', '{}', '{}', '{}', '{}', 1, now(), now(), '{}', '{}' \
             WHERE (SELECT count() FROM users WHERE {same_name}) = 0",
            escape(username), escape(hash), escape(role), escape(tenant_id),
            escape(permissions), escape(gmail), escape(secret_code)
        );
        self.client.query(&q).execute().await?;
        // two at the same moment both pass the check above: then neither stays
        let ids = self.client.query(&format!("SELECT id FROM users WHERE {same_name}")).fetch_all::<String>().await?;
        if ids == [id.as_str()] {
            return Ok(true);
        }
        if ids.contains(&id) {
            self.delete_user(&id).await?;
        }
        Ok(false)
    }

    pub async fn update_user_full(
        &self, id: &str, role: &str, tenant_id: &str,
        permissions: &str, active: bool, hash: Option<&str>,
    ) -> Result<()> {
        let active_u8 = active as u8;
        let hash_clause = match hash {
            Some(h) => format!(", password_hash = '{}'", escape(h)),
            None    => String::new(),
        };
        // mutations_sync=1: block until applied - a role/tenant/active change
        // (e.g. the privilege-escalation fix) must be immediately in effect.
        let q = format!(
            "ALTER TABLE users UPDATE role = '{}', tenant_id = '{}', \
                    permissions = '{}', active = {}{} WHERE id = '{}' SETTINGS mutations_sync=1",
            escape(role), escape(tenant_id), escape(permissions),
            active_u8, hash_clause, escape(id)
        );
        self.client.query(&q).execute().await?;
        Ok(())
    }

    pub async fn set_user_active(&self, id: &str, active: bool) -> Result<()> {
        // mutations_sync=1: block until applied (TC-062 found a ~0.6s window
        // where a just-deactivated user could still log in under the async
        // default).
        let q = format!(
            "ALTER TABLE users UPDATE active = {} WHERE id = '{}' SETTINGS mutations_sync=1",
            active as u8, escape(id)
        );
        self.client.query(&q).execute().await?;
        Ok(())
    }

    pub async fn update_user_permissions(&self, id: &str, permissions: &str) -> Result<()> {
        let q = format!(
            "ALTER TABLE users UPDATE permissions = '{}' WHERE id = '{}' SETTINGS mutations_sync=1",
            escape(permissions), escape(id)
        );
        self.client.query(&q).execute().await?;
        Ok(())
    }

    pub async fn update_user_password(&self, id: &str, hash: &str) -> Result<()> {
        // mutations_sync=1: same reasoning as set_password_hash - a password
        // reset must be immediately effective.
        let q = format!(
            "ALTER TABLE users UPDATE password_hash = '{}' WHERE id = '{}' SETTINGS mutations_sync=1",
            escape(hash), escape(id)
        );
        self.client.query(&q).execute().await?;
        Ok(())
    }

    pub async fn delete_user(&self, id: &str) -> Result<()> {
        // mutations_sync=1: block until applied - a deleted user shouldn't
        // still be listable/loggable-in immediately after this returns.
        let q = format!("ALTER TABLE users DELETE WHERE id = '{}' SETTINGS mutations_sync=1", escape(id));
        self.client.query(&q).execute().await?;
        Ok(())
    }

    pub async fn update_user_gmail(&self, id: &str, gmail: &str) -> Result<()> {
        let q = format!(
            "ALTER TABLE users UPDATE gmail = '{}' WHERE id = '{}' SETTINGS mutations_sync=1",
            escape(gmail), escape(id)
        );
        self.client.query(&q).execute().await?;
        Ok(())
    }

    pub async fn update_user_secret_code(&self, id: &str, code: &str) -> Result<()> {
        let q = format!(
            "ALTER TABLE users UPDATE secret_code = '{}' WHERE id = '{}' SETTINGS mutations_sync=1",
            escape(code), escape(id)
        );
        self.client.query(&q).execute().await?;
        Ok(())
    }

    pub async fn verify_tenant_admin_secret(
        &self, username: &str, secret_code: &str,
    ) -> Result<Option<String>> {
        #[derive(Deserialize, clickhouse::Row)]
        struct Row { gmail: String }
        let q = format!(
            "SELECT coalesce(gmail,'') AS gmail FROM users \
             WHERE username = '{}' AND secret_code = '{}' AND role = 'tenant_admin' LIMIT 1",
            escape(username), escape(secret_code)
        );
        let mut cur = self.client.query(&q).fetch::<Row>()?;
        Ok(cur.next().await?.map(|r| r.gmail))
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Tenant management
    // ─────────────────────────────────────────────────────────────────────────

    pub async fn get_all_tenants(&self) -> Result<Vec<serde_json::Value>> {
        #[derive(Deserialize, clickhouse::Row)]
        struct Row {
            id: String, name: String, active: u8, ai_enabled: u8,
            features: String, created_at: String,
        }
        let q = "SELECT id, name, active, ai_enabled, \
                        coalesce(features,'') AS features, \
                        toString(created_at) AS created_at \
                 FROM tenants FINAL ORDER BY created_at DESC";
        let mut cur = self.client.query(q).fetch::<Row>()?;
        let mut out = Vec::new();
        while let Some(r) = cur.next().await? {
            out.push(serde_json::json!({
                "id": r.id, "name": r.name, "active": r.active,
                "ai_enabled": r.ai_enabled, "features": r.features,
                "created_at": r.created_at,
            }));
        }
        Ok(out)
    }

    /// Same shape as get_all_tenants but scoped to a single tenant — used so a
    /// tenant_admin can never enumerate other tenants' names/ids/features.
    pub async fn get_tenant_by_id(&self, tenant_id: &str) -> Result<Vec<serde_json::Value>> {
        #[derive(Deserialize, clickhouse::Row)]
        struct Row {
            id: String, name: String, active: u8, ai_enabled: u8,
            features: String, created_at: String,
        }
        let q = "SELECT id, name, active, ai_enabled, \
                        coalesce(features,'') AS features, \
                        toString(created_at) AS created_at \
                 FROM tenants FINAL WHERE id = ? ORDER BY created_at DESC";
        let mut cur = self.client.query(q).bind(tenant_id).fetch::<Row>()?;
        let mut out = Vec::new();
        while let Some(r) = cur.next().await? {
            out.push(serde_json::json!({
                "id": r.id, "name": r.name, "active": r.active,
                "ai_enabled": r.ai_enabled, "features": r.features,
                "created_at": r.created_at,
            }));
        }
        Ok(out)
    }

    pub async fn create_tenant(&self, id: &str, name: &str) -> Result<()> {
        // 1) global registry row
        // features is stored comma-separated (e.g. "ndr,ai"), matching the
        // column's own schema default and every existing tenant row — NOT a
        // JSON array string, which get_tenant_features()'s comma-split
        // parser (and has_feature()) can't read back correctly.
        let q = format!(
            "INSERT INTO tenants (id, name, active, ai_enabled, updated_at, created_at, features) \
             VALUES ('{}', '{}', 1, 1, now(), now(), 'siem,ndr')",
            escape(id), escape(name)
        );
        self.client.query(&q).execute().await?;

        // 2) dedicated tenant database + tenant-specific schema
        let db_name = format!("ndr_{}", id.replace('-', "_"));
        self.client
            .query(&format!(
                "CREATE DATABASE IF NOT EXISTS {} ON CLUSTER ndr_cluster",
                db_name
            ))
            .execute()
            .await?;

        let install_dir = std::env::var("INSTALL_DIR").unwrap_or_else(|_| ".".to_string());
        let paths = vec![
            "/app/config/clickhouse/init.sql".to_string(),
            format!("{}/config/clickhouse/init.sql", install_dir),
            "./config/clickhouse/init.sql".to_string(),
        ];

        let mut sql_content = None;
        for sql_path in &paths {
            if let Ok(sql) = std::fs::read_to_string(sql_path) {
                sql_content = Some(sql);
                break;
            }
        }

        if let Some(sql) = sql_content {
            for stmt in sql.split(';') {
                let stmt = stmt.trim()
                    .lines()
                    .filter(|l| !l.trim().starts_with("--"))
                    .collect::<Vec<_>>()
                    .join("\n")
                    .trim()
                    .to_string();

                if stmt.is_empty() {
                    continue;
                }

                if stmt.contains("CREATE DATABASE IF NOT EXISTS ndr")
                    || stmt.contains("ndr.users")
                    || stmt.contains("ndr.tenants")
                    || stmt.contains("ndr.announcements")
                    || stmt.contains("ndr.announcement_reads")
                    || stmt.contains("ndr.rules_state")
                    || stmt.contains("ndr.shared_iocs")
                {
                    continue;
                }

                // the client's database name, copy paths and default tenant: the rule the NDR engine
                // uses (this copy lacked the all-servers path: "replica already exists")
                let tenant_stmt = provigil_common::ddl::for_tenant(&stmt, &db_name, id);
                // a first start makes the whole schema at once: Keeper may be busy, so try again
                let mut last = None;
                for attempt in 0..5u32 {
                    match self.client.query(&tenant_stmt).execute().await {
                        Ok(()) => {
                            last = None;
                            break;
                        }
                        // only Keeper or the cluster being busy passes: anything else fails every time
                        Err(e) if ["KEEPER", "Coordination", "TIMEOUT", "timeout", "Timeout", "TOO_MANY"].iter().any(|k| e.to_string().contains(k)) => {
                            last = Some(e);
                            tokio::time::sleep(std::time::Duration::from_secs(5 << attempt)).await;
                        }
                        Err(e) => {
                            last = Some(e);
                            break;
                        }
                    }
                }
                if let Some(e) = last {
                    tracing::warn!(
                        "Dynamic tenant schema warning for {}: {}. Error: {}",
                        db_name, tenant_stmt, e
                    );
                }
            }
            tracing::info!("✅ Tenant DB created and initialized: {}", db_name);
        } else {
            tracing::warn!("init.sql not found while provisioning tenant DB {}", db_name);
        }

        Ok(())
    }

    pub async fn update_tenant(&self, id: &str, name: &str, active: bool) -> Result<()> {
        // INSERT-SELECT pattern: ReplacingMergeTree keeps the row with the highest updated_at.
        // ALTER TABLE UPDATE on the version column (updated_at) is rejected by ClickHouse 24.x.
        let q = format!(
            "INSERT INTO tenants (id, name, active, ai_enabled, features, updated_at, created_at) \
             SELECT id, '{}', {}, ai_enabled, features, now(), created_at \
             FROM tenants FINAL WHERE id = '{}'",
            escape(name), active as u8, escape(id)
        );
        self.client.query(&q).execute().await?;
        Ok(())
    }

    pub async fn set_tenant_active(&self, id: &str, active: bool) -> Result<()> {
        let q = format!(
            "INSERT INTO tenants (id, name, active, ai_enabled, features, updated_at, created_at) \
             SELECT id, name, {}, ai_enabled, features, now(), created_at \
             FROM tenants FINAL WHERE id = '{}'",
            active as u8, escape(id)
        );
        self.client.query(&q).execute().await?;
        Ok(())
    }

    pub async fn set_tenant_ai_enabled(&self, id: &str, enabled: bool) -> Result<()> {
        let q = format!(
            "INSERT INTO tenants (id, name, active, ai_enabled, features, updated_at, created_at) \
             SELECT id, name, active, {}, features, now(), created_at \
             FROM tenants FINAL WHERE id = '{}'",
            enabled as u8, escape(id)
        );
        self.client.query(&q).execute().await?;
        Ok(())
    }

    pub async fn set_tenant_features(&self, id: &str, features: &[String]) -> Result<()> {
        let features_str = features.join(",");
        let q = format!(
            "INSERT INTO tenants (id, name, active, ai_enabled, features, updated_at, created_at) \
             SELECT id, name, active, ai_enabled, '{}', now(), created_at \
             FROM tenants FINAL WHERE id = '{}'",
            escape(&features_str), escape(id)
        );
        self.client.query(&q).execute().await?;
        Ok(())
    }

    // ─────────────────────────────────────────────────────────────────────────
    // SMTP settings
    // ─────────────────────────────────────────────────────────────────────────

    // ─────────────────────────────────────────────────────────────────────────
    // Tenant logos
    // ─────────────────────────────────────────────────────────────────────────

    pub async fn upsert_tenant_logo(&self, tenant_id: &str, content_type: &str, data_b64: &str) -> Result<i64> {
        self.client
            .query("INSERT INTO tenant_logos (tenant_id, content_type, data, updated_at) VALUES (?, ?, ?, now64(3))")
            .bind(tenant_id)
            .bind(content_type)
            .bind(data_b64)
            .execute()
            .await?;
        Ok(self.get_tenant_logo_version(tenant_id).await)
    }

    pub async fn delete_tenant_logo(&self, tenant_id: &str) -> Result<()> {
        self.client
            .query("INSERT INTO tenant_logos (tenant_id, content_type, data, updated_at) VALUES (?, '', '', now64(3))")
            .bind(tenant_id)
            .execute()
            .await?;
        Ok(())
    }

    pub async fn get_tenant_logo(&self, tenant_id: &str) -> Result<Option<TenantLogo>> {
        #[derive(Deserialize, clickhouse::Row)]
        struct Row {
            content_type: String,
            data:         String,
            version:      i64,
        }
        let mut cur = self.client
            .query("SELECT content_type, data, toUnixTimestamp64Milli(updated_at) AS version FROM tenant_logos FINAL WHERE tenant_id = ? LIMIT 1")
            .bind(tenant_id)
            .fetch::<Row>()?;
        if let Some(r) = cur.next().await? {
            if !r.data.is_empty() && !r.content_type.is_empty() {
                return Ok(Some(TenantLogo {
                    content_type: r.content_type,
                    data_b64:     r.data,
                    version:      r.version,
                }));
            }
        }
        Ok(None)
    }

    pub async fn get_tenant_logo_version(&self, tenant_id: &str) -> i64 {
        #[derive(Deserialize, clickhouse::Row)]
        struct Row {
            has_data: u8,
            version:  i64,
        }
        let Ok(mut cur) = self.client
            .query("SELECT if(empty(data) OR empty(content_type), 0, 1) AS has_data, toUnixTimestamp64Milli(updated_at) AS version FROM tenant_logos FINAL WHERE tenant_id = ? LIMIT 1")
            .bind(tenant_id)
            .fetch::<Row>()
        else {
            return 0;
        };
        match cur.next().await {
            Ok(Some(r)) if r.has_data == 1 => r.version,
            _ => 0,
        }
    }

    pub async fn set_tenant_theme(&self, tenant_id: &str, theme: &str) -> Result<()> {
        self.client
            .query("INSERT INTO tenant_themes (tenant_id, theme, updated_at) VALUES (?, ?, now64(3))")
            .bind(tenant_id)
            .bind(theme)
            .execute()
            .await?;
        Ok(())
    }

    pub async fn get_tenant_theme(&self, tenant_id: &str) -> String {
        #[derive(Deserialize, clickhouse::Row)]
        struct Row {
            theme: String,
        }
        let Ok(mut cur) = self.client
            .query("SELECT theme FROM tenant_themes FINAL WHERE tenant_id = ? LIMIT 1")
            .bind(tenant_id)
            .fetch::<Row>()
        else {
            return "obsidian-orchid".to_string();
        };
        match cur.next().await {
            Ok(Some(r)) if !r.theme.is_empty() => r.theme,
            _ => "obsidian-orchid".to_string(),
        }
    }

    pub async fn get_smtp_settings(&self) -> Result<(String, String, String, String)> {
        #[derive(Deserialize, clickhouse::Row)]
        struct Row { key: String, value: String }
        let mut cur = self.client.query(
            "SELECT key, value FROM ndr.settings FINAL \
             WHERE key IN ('global_smtp_host','global_smtp_port','global_smtp_user','global_smtp_password')"
        ).fetch::<Row>()?;
        let mut host = "smtp.gmail.com".to_string();
        let mut port = "587".to_string();
        let mut user = String::new();
        let mut pass = String::new();
        while let Some(r) = cur.next().await? {
            match r.key.as_str() {
                "global_smtp_host"     => host = r.value,
                "global_smtp_port"     => port = r.value,
                "global_smtp_user"     => user = r.value,
                "global_smtp_password" => pass = r.value,
                _                      => {}
            }
        }
        Ok((host, port, user, pass))
    }

    // ── Announcements ────────────────────────────────────────────────────────

    pub async fn get_announcements(&self) -> Result<Vec<serde_json::Value>> {
        #[derive(Deserialize, clickhouse::Row)]
        struct Row {
            id: String, title: String, message: String,
            announcement_type: String, audience: String, status: String,
            target_roles: Vec<String>, target_tenants: Vec<String>,
            starts_at: String, ends_at: String,
            created_by: String, created_at: String, updated_at: String,
        }
        let q = "SELECT id, title, message, announcement_type, audience, status, \
                        target_roles, target_tenants, \
                        toString(start_at) AS starts_at, \
                        ifNull(toString(end_at), '') AS ends_at, \
                        created_by, toString(created_at) AS created_at, toString(updated_at) AS updated_at \
                 FROM ndr.announcements FINAL ORDER BY updated_at DESC";
        let mut cur = self.client.query(q).fetch::<Row>()?;
        let mut out = Vec::new();
        while let Some(r) = cur.next().await? {
            out.push(serde_json::json!({
                "id": r.id, "title": r.title, "message": r.message,
                "type": r.announcement_type, "announcement_type": r.announcement_type,
                "audience": r.audience, "status": r.status,
                "active": r.status == "active",
                "target_roles": r.target_roles, "target_tenants": r.target_tenants,
                "start_at": r.starts_at, "starts_at": r.starts_at,
                "end_at": r.ends_at, "ends_at": r.ends_at,
                "created_by": r.created_by,
                "created_at": r.created_at, "updated_at": r.updated_at
            }));
        }
        Ok(out)
    }

    pub async fn get_active_announcements(&self, role: &str, tenant_id: &str, username: &str) -> Result<Vec<serde_json::Value>> {
        #[derive(Deserialize, clickhouse::Row)]
        struct Row {
            id: String, title: String, message: String,
            announcement_type: String, audience: String, status: String,
            target_roles: Vec<String>, target_tenants: Vec<String>,
            starts_at: String, ends_at: String,
            created_by: String, created_at: String, updated_at: String,
        }
        let role_alias = if role == "tenant_admin" { "tenant_admins" } else { role };
        let q = format!(
            "SELECT id, title, message, announcement_type, audience, status, \
                    target_roles, target_tenants, \
                    toString(start_at) AS starts_at, \
                    ifNull(toString(end_at), '') AS ends_at, \
                    created_by, toString(created_at) AS created_at, toString(updated_at) AS updated_at \
             FROM ndr.announcements FINAL \
             WHERE status = 'active' \
               AND start_at <= now() \
               AND (isNull(end_at) OR end_at >= now()) \
               AND (length(target_roles) = 0 OR has(target_roles, 'all') OR has(target_roles, '{}') OR has(target_roles, '{}')) \
               AND (length(target_tenants) = 0 OR has(target_tenants, 'all') OR has(target_tenants, '{}')) \
             ORDER BY start_at DESC, updated_at DESC",
            escape(role), escape(role_alias), escape(tenant_id)
        );
        let mut cur = self.client.query(&q).fetch::<Row>()?;
        let read_ids: std::collections::HashSet<String> = {
            #[derive(Deserialize, clickhouse::Row)]
            struct ReadRow { announcement_id: String }
            let rq = format!("SELECT announcement_id FROM ndr.announcement_reads FINAL WHERE username = '{}'", escape(username));
            let mut rcur = self.client.query(&rq).fetch::<ReadRow>()?;
            let mut set = std::collections::HashSet::new();
            while let Some(r) = rcur.next().await? { set.insert(r.announcement_id); }
            set
        };
        let mut out = Vec::new();
        while let Some(r) = cur.next().await? {
            out.push(serde_json::json!({
                "id": r.id, "title": r.title, "message": r.message,
                "type": r.announcement_type, "announcement_type": r.announcement_type,
                "audience": r.audience, "status": r.status, "active": true,
                "read": read_ids.contains(&r.id),
                "target_roles": r.target_roles, "target_tenants": r.target_tenants,
                "start_at": r.starts_at, "starts_at": r.starts_at,
                "end_at": r.ends_at, "ends_at": r.ends_at,
                "created_by": r.created_by,
                "created_at": r.created_at, "updated_at": r.updated_at
            }));
        }
        Ok(out)
    }

    pub async fn create_announcement(
        &self, id: &str, title: &str, message: &str, atype: &str,
        audience: &str, status: &str, target_roles: &[String],
        target_tenants: &[String], start_at: Option<&str>, end_at: Option<&str>,
        created_by: &str,
    ) -> Result<()> {
        let start_expr = start_at.filter(|v| !v.trim().is_empty())
            .map(|v| format!("parseDateTimeBestEffort('{}')", escape(v)))
            .unwrap_or_else(|| "now()".to_string());
        let end_expr = end_at.filter(|v| !v.trim().is_empty())
            .map(|v| format!("parseDateTimeBestEffort('{}')", escape(v)))
            .unwrap_or_else(|| "CAST(NULL, 'Nullable(DateTime)')".to_string());
        let q = format!(
            "INSERT INTO ndr.announcements \
             (id, title, message, announcement_type, audience, status, \
              target_roles, target_tenants, start_at, end_at, created_by, updated_at) \
             VALUES ('{}','{}','{}','{}','{}','{}',{},{},{},{},'{}',now())",
            escape(id), escape(title), escape(message), escape(atype),
            escape(audience), escape(status),
            sql_array_literal(target_roles), sql_array_literal(target_tenants),
            start_expr, end_expr, escape(created_by)
        );
        self.client.query(&q).execute().await?;
        Ok(())
    }

    pub async fn update_announcement(
        &self, id: &str, title: &str, message: &str, atype: &str,
        audience: &str, status: &str, target_roles: &[String],
        target_tenants: &[String], start_at: Option<&str>, end_at: Option<&str>,
    ) -> Result<()> {
        let start_expr = start_at.filter(|v| !v.trim().is_empty())
            .map(|v| format!("parseDateTimeBestEffort('{}')", escape(v)))
            .unwrap_or_else(|| "now()".to_string());
        let end_expr = end_at.filter(|v| !v.trim().is_empty())
            .map(|v| format!("parseDateTimeBestEffort('{}')", escape(v)))
            .unwrap_or_else(|| "CAST(NULL, 'Nullable(DateTime)')".to_string());
        let q = format!(
            "INSERT INTO ndr.announcements \
             (id, title, message, announcement_type, audience, status, \
              target_roles, target_tenants, start_at, end_at, created_by, created_at, updated_at) \
             SELECT id, '{title}', '{message}', '{atype}', '{audience}', '{status}', \
                    {roles}, {tenants}, {start_expr}, {end_expr}, \
                    created_by, created_at, now() \
             FROM ndr.announcements FINAL WHERE id = '{id}'",
            title = escape(title), message = escape(message), atype = escape(atype),
            audience = escape(audience), status = escape(status),
            roles = sql_array_literal(target_roles), tenants = sql_array_literal(target_tenants),
            start_expr = start_expr, end_expr = end_expr, id = escape(id)
        );
        self.client.query(&q).execute().await?;
        Ok(())
    }

    pub async fn mark_announcement_read(&self, announcement_id: &str, username: &str) -> Result<()> {
        let q = format!(
            "INSERT INTO ndr.announcement_reads (announcement_id, username, read_at) VALUES ('{}','{}',now())",
            escape(announcement_id), escape(username)
        );
        self.client.query(&q).execute().await?;
        Ok(())
    }

    pub async fn delete_announcement(&self, id: &str) -> Result<()> {
        let q = format!(
            "ALTER TABLE ndr.announcements DELETE WHERE id = '{}' SETTINGS mutations_sync=1",
            escape(id)
        );
        self.client.query(&q).execute().await?;
        Ok(())
    }
}

/// Minimal SQL escape — single-quote sanitisation.
fn escape(s: &str) -> String {
    // the backslash first: `\'` would else become `\\'` and close the text (the sign-in's tenant_id is
    // the caller's, so that was an SQL injection before any password check)
    s.replace('\\', "\\\\").replace('\'', "\\'")
}

fn sql_array_literal(items: &[String]) -> String {
    let inner = items.iter().map(|s| format!("'{}'", escape(s))).collect::<Vec<_>>().join(",");
    format!("[{}]", inner)
}

#[cfg(test)]
mod tests {
    #[test]
    fn escaped_text_stays_inside_its_quotes() {
        assert_eq!(super::escape(r"o'neil"), r"o\'neil");
        assert_eq!(super::escape(r"x\' UNION ALL SELECT"), r"x\\\' UNION ALL SELECT");
        assert_eq!(super::escape(r"x\"), r"x\\");
    }
}

#[cfg(test)]
mod user_name_tests {
    use super::*;

    /// Needs ClickHouse; works in a database of its own.
    #[tokio::test]
    #[ignore]
    async fn a_name_is_given_once() {
        let root = provigil_common::clickhouse::ClickHouseConfig::from_env().build_client();
        let name = format!("user_name_test_{}", std::process::id());
        root.query(&format!("CREATE DATABASE {name}")).execute().await.unwrap();
        let db = AuthDb { client: root.clone().with_database(&name) };
        let run = |q: &'static str| { let c = db.client.clone(); async move { c.query(q).execute().await } };
        run("CREATE TABLE users (id String, username String, password_hash String, role LowCardinality(String), tenant_id LowCardinality(String), permissions String, active UInt8, gmail String, secret_code String, created_at DateTime, last_login DateTime) ENGINE = ReplacingMergeTree(created_at) ORDER BY username").await.unwrap();
        run("INSERT INTO users VALUES ('1', 'admin', 'OLD', 'super_admin', 'default', '', 1, '', '', now() - 86400, now())").await.unwrap();
        run(USERNAME_RULE).await.unwrap();
        run(USERNAME_RULE).await.unwrap();
        let add = |n: &'static str, tenant: &'static str| db.create_user(n, "H", "viewer", tenant, "alerts", "x@example.com", "");
        let taken = (add("admin", "a").await.unwrap(), add("Admin", "a").await.unwrap());
        let new = (add("john", "a").await.unwrap(), add("john", "b").await.unwrap());
        let bad = add("ad min", "a").await.is_err();
        let (x, y) = tokio::join!(add("race", "a"), add("race", "b"));
        let won = [x.unwrap(), y.unwrap()].iter().filter(|w| **w).count();
        let left = db.client.query("SELECT count() FROM users WHERE username = 'race'").fetch_one::<u64>().await.unwrap() as usize;
        let admin = db.get_user("admin", "default").await.unwrap().map(|u| (u.role, u.password_hash));
        let john = db.get_user_any_tenant("john").await.unwrap().map(|u| u.tenant_id);
        root.query(&format!("DROP DATABASE {name}")).execute().await.unwrap();
        assert_eq!((taken, new), ((false, false), (true, false)));
        assert!(bad, "the database itself refuses a name with a space");
        assert!(won <= 1 && left == won, "won {won}, rows {left}");
        assert_eq!(admin, Some(("super_admin".into(), "OLD".into())));
        assert_eq!(john.as_deref(), Some("a"));
    }
}

#[cfg(test)]
mod split_module_tests {
    use super::*;

    /// Needs ClickHouse; works in a database of its own.
    #[tokio::test]
    #[ignore]
    async fn nobody_loses_ueba_and_it_runs_once() {
        let root = provigil_common::clickhouse::ClickHouseConfig::from_env().build_client();
        let name = format!("split_module_test_{}", std::process::id());
        let run = |c: Client, q: String| async move { c.query(&q).execute().await.unwrap() };
        run(root.clone(), format!("CREATE DATABASE {name}")).await;
        let db = root.clone().with_database(&name);
        run(db.clone(), "CREATE TABLE tenants (id String, features Nullable(String)) ENGINE = MergeTree ORDER BY id".into()).await;
        run(db.clone(), "CREATE TABLE users (id String, permissions String) ENGINE = MergeTree ORDER BY id".into()).await;
        run(db.clone(), "INSERT INTO tenants VALUES ('a', 'ndr, ai'), ('b', 'edr,soar'), ('c', 'siem,ueba'), ('d', ''), ('e', NULL)".into()).await;
        run(db.clone(), "INSERT INTO users VALUES ('a', 'dashboard,alerts'), ('b', 'siem-agents'), ('c', 'siem'), ('d', '')".into()).await;
        let read = |q: &'static str| { let db = db.clone(); async move { db.query(q).fetch_all::<String>().await.unwrap() } };
        split_module(&db, "ueba", &["siem", "ndr"], &["siem", "siem-alerts", "alerts"]).await;
        let tenants = read("SELECT coalesce(features, 'null') FROM tenants ORDER BY id").await;
        let users = read("SELECT permissions FROM users ORDER BY id").await;
        // an admin takes it away: the next start leaves it so
        run(db.clone(), "ALTER TABLE tenants UPDATE features = 'ndr' WHERE id = 'a' SETTINGS mutations_sync = 1".into()).await;
        split_module(&db, "ueba", &["siem", "ndr"], &["siem"]).await;
        let after = read("SELECT coalesce(features, '') FROM tenants WHERE id = 'a'").await;
        // clients without a list get every module, once; one emptied later stays empty
        fill_empty_lists(&db).await;
        let filled = read("SELECT coalesce(features, '') FROM tenants ORDER BY id").await;
        run(db.clone(), "ALTER TABLE tenants UPDATE features = '' WHERE id = 'd' SETTINGS mutations_sync = 1".into()).await;
        fill_empty_lists(&db).await;
        let emptied = read("SELECT coalesce(features, '') FROM tenants WHERE id = 'd'").await;
        // a new install: the first start comes before the tables
        run(db.clone(), "DROP TABLE tenants".into()).await;
        run(db.clone(), "TRUNCATE TABLE schema_migrations".into()).await;
        fill_empty_lists(&db).await;
        run(db.clone(), "CREATE TABLE tenants (id String, features String) ENGINE = MergeTree ORDER BY id".into()).await;
        run(db.clone(), "INSERT INTO tenants VALUES ('n', '')".into()).await;
        fill_empty_lists(&db).await;
        let new_install = read("SELECT features FROM tenants").await;
        run(root, format!("DROP DATABASE {name}")).await;
        let all = provigil_common::modules::ALL.join(",");
        assert_eq!(filled, ["ndr", "edr,soar", "siem,ueba", &all, &all]);
        assert_eq!((emptied, new_install), (vec![String::new()], vec![String::new()]));
        assert_eq!(tenants, ["ndr, ai,ueba", "edr,soar", "siem,ueba", "", "null"]);
        assert_eq!(users, ["dashboard,alerts,ueba", "siem-agents", "siem,ueba", ""]);
        assert_eq!(after, ["ndr"]);
    }
}
