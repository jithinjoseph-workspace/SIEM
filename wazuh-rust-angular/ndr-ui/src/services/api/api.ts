import { inject, Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { catchError, forkJoin, map, Observable, of } from 'rxjs';
import { AuthService } from '../auth/auth';

export interface SensorAssignment {
  user_id: string;
  sensor_id: string;
}

export interface SensorKey {
  id: string;
  key_prefix: string;
  key?: string;
  tenant_id: string;
  name: string;
  hostname?: string;
  interface?: string;
  os?: string;
  'agent-z'?: string;
  'agent-s'?: string;
  vector?: string;
  arkime?: string;
  arkime_url?: string;
  active: boolean;
  created_at: string;
  last_seen: string;
}

export type SensorControlCommand = 'start' | 'stop' | 'restart';

export interface Announcement {
  id: string;
  title: string;
  message: string;
  type: 'info' | 'maintenance' | 'update' | 'critical';
  audience: 'all' | 'tenant_admins' | 'tenant';
  tenant_id?: string;
  starts_at?: string;
  ends_at?: string;
  start_at?: string;
  end_at?: string;
  active: boolean;
  read?: boolean;
  status?: string;
  target_roles?: string[];
  target_tenants?: string[];
  created_at: string;
  updated_at?: string;
}

export interface SupportMessage {
  id: string;
  tenant_id: string;
  sender_username: string;
  sender_role: string;
  subject: string;
  category: string;
  message: string;
  status: string;
  admin_reply: string;
  replied_by: string;
  forwarded: number;
  forwarded_by: string;
  deleted: number;
  priority?: string;
  context_ref?: string;
  assigned_to?: string;
  resolved_by?: string;
  reply_count?: number;
  created_at: string;
  updated_at: string;
  replied_at: string;
  forwarded_at: string;
}

export interface SupportReply {
  id: string;
  ticket_id: string;
  tenant_id: string;
  author_username: string;
  author_role: string;
  body: string;
  is_internal: boolean;
  created_at: string;
}

interface AnnouncementListResponse {
  status?: string;
  announcements?: Announcement[];
  message?: string;
}

interface SensorKeyListResponse {
  status?: string;
  keys?: SensorKey[];
  message?: string;
}

interface SupportMessageListResponse {
  status?: string;
  messages?: SupportMessage[];
  message?: string;
}

@Injectable({
  providedIn: 'root'
})
export class Api {
  // Relative base so requests route correctly in every environment:
  // - Dev: Angular CLI proxy forwards /api → localhost:3000
  // - Production: nginx proxies /api → ndr_engines upstream
  // Never use an absolute URL here — it breaks remote browser access.
  private readonly baseUrl = '/api';
  /** The NDR engine (the proxy maps /api/ndr/x to its /api/x); runs only when NDR is licensed. */
  private readonly ndrUrl = '/api/ndr';

  private auth = inject(AuthService);

  constructor(private http: HttpClient) { }

  getDashboardStats(): Observable<any> {
    return this.http.get(`${this.baseUrl}/health`);
  }

  /** The newest alerts (500); with an IP, those from or to it (filtered by the server). */
  getAlerts(srcIp?: string): Observable<any[]> {
    const params = srcIp ? { params: { src_ip: srcIp } } : {};
    return this.http.get<any[]>(`${this.ndrUrl}/hits`, params);
  }

  /** Network (NDR) alerts per time slice and severity: 24h (hourly), 7d or 30d (daily), oldest first. */
  getNdrHitsTimeline(range: string): Observable<any> {
    return this.http.get(`${this.baseUrl}/hits/timeline`, { params: { range, source: 'ndr' } });
  }

  getInterfaces(): Observable<string[]> {
    return this.http.get<string[]>(`${this.ndrUrl}/interfaces`);
  }

  /** The local sensor's services and its gateway. */
  getAgentStatus(): Observable<any> {
    return this.http.get(`${this.ndrUrl}/agent-status`);
  }

  getInterface(): Observable<any> {
    return this.http.get(`${this.ndrUrl}/interface`);
  }

  setInterface(iface: string): Observable<any> {
    return this.http.post(`${this.ndrUrl}/interface`, { interface: iface });
  }

  startServices(): Observable<any> {
    return this.http.post(`${this.ndrUrl}/start`, {});
  }

  stopServices(): Observable<any> {
    return this.http.post(`${this.ndrUrl}/stop`, {});
  }

  getStats(): Observable<any> {
    return this.http.get(`${this.baseUrl}/stats`);
  }

  // The NDR engine's own figures (network hits and flows), for the NDR pages; the calls above
  // are siem-api's platform figures.
  getNdrStats(): Observable<any> {
    return this.http.get(`${this.ndrUrl}/stats`);
  }

  getNdrTopIps(): Observable<any> {
    return this.http.get(`${this.ndrUrl}/top-ips`);
  }

  getNdrSeverity(): Observable<any> {
    return this.http.get(`${this.ndrUrl}/severity`);
  }

  getNdrHealth(): Observable<any> {
    return this.http.get(`${this.ndrUrl}/health`);
  }

  getNdrStatsTimeline(): Observable<number[]> {
    return this.http
      .get<{ status?: string; points?: number[]; message?: string }>(`${this.ndrUrl}/stats/timeline`)
      .pipe(map(response => response.points || []));
  }

  /** The rules of the NDR engine (`ndr`) or of siem-api: each engine reloads its own rules on a change. */
  private rulesUrl(ndr?: boolean): string {
    return ndr ? this.ndrUrl : this.baseUrl;
  }

  getUnifiedStats(): Observable<any> {
    return this.http.get(`${this.baseUrl}/stats/unified`);
  }

  /** Newest network events; `type` is a protocol log ("rdp", "kerberos", "modbus"...). */
  getRecentEvents(hours?: number, type?: string, limit?: number): Observable<any[]> {
    const params: Record<string, string> = {};
    if (hours) params['hours'] = String(hours);
    if (type) params['type'] = type;
    if (limit) params['limit'] = String(limit);
    return this.http.get<any[]>(`${this.ndrUrl}/events`, { params });
  }

  getTopIps(): Observable<any> {
    return this.http.get(`${this.baseUrl}/top-ips`);
  }

  getSeverity(): Observable<any> {
    return this.http.get(`${this.baseUrl}/severity`);
  }

  // Platform-wide totals across every tenant — super admin only.
  getSeverityAllTenants(): Observable<any> {
    return this.http.get(`${this.baseUrl}/admin/severity-all-tenants`);
  }

  getStatsAllTenants(): Observable<any> {
    return this.http.get(`${this.baseUrl}/admin/stats-all-tenants`);
  }

  getTopIpsAllTenants(): Observable<any> {
    return this.http.get(`${this.baseUrl}/admin/top-ips-all-tenants`);
  }

  getProtocolsAllTenants(): Observable<any> {
    return this.http.get(`${this.baseUrl}/admin/protocols-all-tenants`);
  }

  getThreatIntelAllTenants(): Observable<any> {
    return this.http.get(`${this.baseUrl}/admin/threat-intel-all-tenants`);
  }

  getThreatMapAllTenants(): Observable<any> {
    return this.http.get(`${this.baseUrl}/admin/threat-map-all-tenants`);
  }

  getEntityScores(): Observable<any[]> {
    return this.http.get<any[]>(`${this.ndrUrl}/entity-scores`);
  }

  getNetworkMap(mode?: string, limit?: number): Observable<any> {
    let url = `${this.ndrUrl}/network-map`;
    const params: string[] = [];
    if (mode) params.push(`mode=${encodeURIComponent(mode)}`);
    if (limit !== undefined) params.push(`limit=${limit}`);
    if (params.length) url += '?' + params.join('&');
    return this.http.get(url);
  }

  getNetworkMapNode(ip: string): Observable<any> {
    return this.http.get(`${this.ndrUrl}/network-map/node/${encodeURIComponent(ip)}`);
  }

  searchNetworkMap(query: string): Observable<string[]> {
    return this.http.get<string[]>(`${this.ndrUrl}/network-map/search?q=${encodeURIComponent(query)}`);
  }

  getScaleStatus(): Observable<any> {
    return this.http.get(`${this.baseUrl}/scale-status`);
  }
  getRules(ndr?: boolean): Observable<any[]> {
    return this.http.get<any[]>(`${this.rulesUrl(ndr)}/rules`);
  }

  searchRules(q: string, ndr?: boolean): Observable<any[]> {
    return this.http.get<any[]>(`${this.rulesUrl(ndr)}/rules?q=${encodeURIComponent(q)}`);
  }

  // Paginated rule listing — used by the analyst Rules page so it doesn't
  // pull the entire (1000+ row) rule set on every load. X-Total-Count /
  // X-Active-Count let the caller show accurate summary stats even though
  // only one page of rows actually came back.
  getRulesPage(limit: number, offset: number, q?: string, order?: 'desc', ndr?: boolean): Observable<{ rules: any[]; total: number; activeTotal: number }> {
    let url = `${this.rulesUrl(ndr)}/rules?limit=${limit}&offset=${offset}`;
    if (q) url += `&q=${encodeURIComponent(q)}`;
    if (order) url += `&order=${order}`;
    return this.http.get<any[]>(url, { observe: 'response' }).pipe(
      map(resp => ({
        rules: resp.body || [],
        total: parseInt(resp.headers.get('X-Total-Count') || '0', 10),
        activeTotal: parseInt(resp.headers.get('X-Active-Count') || '0', 10),
      }))
    );
  }



  createRule(rule: any, ndr?: boolean): Observable<any> {
    return this.http.post(`${this.rulesUrl(ndr)}/rules`, rule);
  }

  deleteRule(id: string, ndr?: boolean): Observable<any> {
    return this.http.delete(`${this.rulesUrl(ndr)}/rules/${id}`);
  }



  getThreatIntel(): Observable<any> {
    return this.http.get(`${this.ndrUrl}/threat-intel`);
  }

  /** with `q`: what matches it among every listed IP, not only those the map shows */
  getThreatIntelMap(q = ''): Observable<any> {
    return this.http.get(`${this.baseUrl}/threat-intel-map`, { params: q ? { q } : {} });
  }

  lookupIoc(ip: string): Observable<any> {
    return this.http.get(`${this.ndrUrl}/threat-intel/${ip}`);
  }

  getWatchlistIocs(): Observable<any> {
    return this.http.get(`${this.ndrUrl}/threat-intel/watchlist`);
  }

  deleteWatchlistIoc(value: string): Observable<any> {
    return this.http.delete(`${this.ndrUrl}/threat-intel/watchlist/${encodeURIComponent(value)}`);
  }

  getThreatMap(): Observable<any> {
    return this.http.get(`${this.ndrUrl}/threat-map`);
  }
  reloadRules(ndr?: boolean): Observable<any> {
    return this.http.post(`${this.rulesUrl(ndr)}/rules/reload`, {});
  }
  getRuleSync(ndr?: boolean): Observable<any> {
    return this.http.get(`${this.rulesUrl(ndr)}/rules/sync-community`);
  }
  syncCommunityRules(ndr?: boolean): Observable<any> {
    return this.http.post(`${this.rulesUrl(ndr)}/rules/sync-community`, {});
  }

  getRuleHitCounts(ndr?: boolean): Observable<{ [ruleName: string]: number }> {
    return this.http.get<{ [ruleName: string]: number }>(`${this.rulesUrl(ndr)}/rules/hit-counts`);
  }

  getRuleById(id: string, ndr?: boolean): Observable<any> {
    return this.http.get(`${this.rulesUrl(ndr)}/rules/${id}`);
  }

  toggleRule(id: string, enabled: boolean, ndr?: boolean): Observable<any> {
    return this.http.post(
      `${this.rulesUrl(ndr)}/rules/${id}/toggle`,
      { enabled }
    );
  }

  exportReport(format: string, hours: number = 24): void {
    const url = `${this.ndrUrl}/export?format=${format}&hours=${hours}`;

    this.http.get(url, { responseType: 'blob', observe: 'response' })
      .subscribe(response => {
        const blob = response.body;
        if (!blob) return;

        const contentDisposition = response.headers.get('content-disposition');
        const filename = contentDisposition?.match(/filename="(.+)"/)?.[1]
          ?? `ndr-report.${format}`;

        const objectUrl = URL.createObjectURL(blob);
        const link = document.createElement('a');
        link.href = objectUrl;
        link.download = filename;
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
        URL.revokeObjectURL(objectUrl);
      });
  }

  exportNetworkLogs(format: string, hours: number = 24): void {
    const url = `${this.ndrUrl}/export-logs?format=${format}&hours=${hours}`;

    this.http.get(url, { responseType: 'blob', observe: 'response' })
      .subscribe(response => {
        const blob = response.body;
        if (!blob) return;

        const contentDisposition = response.headers.get('content-disposition');
        const filename = contentDisposition?.match(/filename="(.+)"/)?.[1]
          ?? `ndr-logs.${format}`;

        const objectUrl = URL.createObjectURL(blob);
        const link = document.createElement('a');
        link.href = objectUrl;
        link.download = filename;
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
        URL.revokeObjectURL(objectUrl);
      });
  }

  getPlaybooks(): Observable<any> {
    return this.http.get(`${this.baseUrl}/soar/status`);
  }

  // The NDR engine's detection thresholds and sensitive countries (siem-api only answers "ok").
  getSettings(): Observable<any> {
    return this.http.get(`${this.ndrUrl}/settings`);
  }

  updateSettings(data: any): Observable<any> {
    return this.http.post(`${this.ndrUrl}/settings`, data);
  }

  getGlobalSmtp(): Observable<any> {
    return this.http.get(`${this.baseUrl}/settings/smtp`);
  }

  updateGlobalSmtp(data: any): Observable<any> {
    return this.http.post(`${this.baseUrl}/settings/smtp`, data);
  }

  testGlobalSmtp(to: string): Observable<any> {
    return this.http.post(`${this.baseUrl}/settings/smtp/test`, { to });
  }

  getAiConfig(): Observable<any> {
    return this.http.get(`${this.baseUrl}/settings/ai`);
  }

  updateAiConfig(data: any): Observable<any> {
    return this.http.post(`${this.baseUrl}/settings/ai`, data);
  }

  listAiProviders(): Observable<any> {
    return this.http.get(`${this.baseUrl}/settings/ai/providers`);
  }

  saveAiProvider(data: any): Observable<any> {
    return this.http.post(`${this.baseUrl}/settings/ai/providers`, data);
  }

  deleteAiProvider(name: string): Observable<any> {
    return this.http.delete(`${this.baseUrl}/settings/ai/providers/${encodeURIComponent(name)}`);
  }

  testAiProvider(data: any): Observable<any> {
    return this.http.post(`${this.baseUrl}/settings/ai/providers/test`, data);
  }

  getTrustedCloudSettings(): Observable<any> {
    return this.http.get(`${this.ndrUrl}/settings/trusted-cloud`);
  }

  updateTrustedCloudSettings(data: {keywords?: string[], domains?: string[]}): Observable<any> {
    return this.http.put(`${this.ndrUrl}/settings/trusted-cloud`, data);
  }

  approveTrustedCloudSuggestion(org: string): Observable<any> {
    return this.http.post(`${this.ndrUrl}/settings/trusted-cloud/suggestions/approve`, { org });
  }

  rejectTrustedCloudSuggestion(org: string): Observable<any> {
    return this.http.post(`${this.ndrUrl}/settings/trusted-cloud/suggestions/reject`, { org });
  }

  suppressAlert(srcIp: string, dstIp: string, communityId: string, tag: string, durationHours = 24): Observable<any> {
    return this.http.post<any>(`${this.ndrUrl}/ai-suppressions`, {
      src_ip: srcIp, dst_ip: dstIp, community_id: communityId, tag, duration_hours: durationHours
    }).pipe(map(res => {
      // The engine reports a failed save as HTTP 200 with {"error": ...}; without this the
      // caller would treat it as saved and the alert would come back on the next refresh.
      if (!res || res.error || res.ok !== true) throw new Error(res?.error || 'Suppression was not saved');
      return res;
    }));
  }

  // Alert triage (new): rule + AI review that produces recommendations only.
  getTriage(): Observable<any>            { return this.http.get(`${this.ndrUrl}/triage`); }
  runTriage(): Observable<any>            { return this.http.post(`${this.ndrUrl}/triage/run`, {}); }
  applyTriage(id: string, hours = 24): Observable<any> { return this.http.post(`${this.ndrUrl}/triage/${id}/apply`, { hours }); }
  dismissTriage(id: string): Observable<any> { return this.http.post(`${this.ndrUrl}/triage/${id}/dismiss`, {}); }

  getActiveSuppressions(): Observable<any[]> {
    return this.http.get<any[]>(`${this.ndrUrl}/ai-suppressions`);
  }

  // Trusted domains are the NDR engine's; it reports a failure as 200 with `error`.
  private readonly failOnError = map((r: any) => {
    if (r?.error) throw new Error(r.error);
    return r;
  });

  listTrustedDomains(): Observable<any> {
    return this.http.get(`${this.ndrUrl}/trusted-domains`).pipe(this.failOnError);
  }

  addTrustedDomain(domain: string, category: string, tenantId: string, note: string): Observable<any> {
    return this.http.post(`${this.ndrUrl}/trusted-domains`, {
      domain, category, tenant_id: tenantId, note
    }).pipe(this.failOnError);
  }

  deleteTrustedDomain(domain: string, tenantId: string): Observable<any> {
    return this.http.post(`${this.ndrUrl}/trusted-domains/delete`, {
      domain, tenant_id: tenantId
    }).pipe(this.failOnError);
  }

  aiSuggestTrustedDomains(): Observable<any> {
    return this.http.post(`${this.ndrUrl}/trusted-domains/ai-suggest`, {}).pipe(this.failOnError);
  }

  getAssets(): Observable<any[]> {
    return this.http.get<any[]>(`${this.ndrUrl}/assets`);
  }

  getIpamSubnets(): Observable<any[]> {
    return this.http.get<any[]>(`${this.ndrUrl}/ipam/subnets`);
  }

  updateAsset(ip: string, payload: any): Observable<any> {
    return this.http.put(`${this.ndrUrl}/assets/${ip}`, payload);
  }

  setAssetTrusted(ip: string, trusted: boolean): Observable<any> {
    return this.http.patch(`${this.ndrUrl}/assets/${ip}/trusted`, { trusted });
  }

  togglePlaybook(data: any): Observable<any> {
    return this.http.post(`${this.ndrUrl}/soar/playbook/toggle`, data);
  }
  createPlaybook(data: any): Observable<any> {
    return this.http.post(
      `${this.ndrUrl}/soar/playbook/create`, data);
  }

  getIntegrations(): Observable<any> {
    return this.http.get(
      `${this.baseUrl}/soar/integrations`);
  }

  saveIntegration(data: any): Observable<any> {
    return this.http.post(
      `${this.baseUrl}/soar/integrations`, data);
  }

  testIntegration(data: any): Observable<any> {
    return this.http.post(
      `${this.baseUrl}/soar/integrations/test`, data);
  }

  toggleIntegration(data: any): Observable<any> {
    return this.http.post(
      `${this.baseUrl}/soar/integrations/toggle`, data);
  }

  deleteIntegration(data: any): Observable<any> {
    return this.http.post(
      `${this.baseUrl}/soar/integrations/delete`, data);
  }

  // User management
  getUsers(): Observable<any> {
    return this.http.get(`${this.baseUrl}/auth/users`);
  }

  createUser(data: any): Observable<any> {
    return this.http.post(`${this.baseUrl}/auth/users`, data);
  }

  updateUser(id: string, data: any): Observable<any> {
    return this.http.put(`${this.baseUrl}/auth/users/${id}`, data);
  }

  updateProfileGmail(gmail: string): Observable<any> {
    return this.http.put(`${this.baseUrl}/auth/me/gmail`, { gmail });
  }

  regenerateSecretCode(): Observable<any> {
    return this.http.post(`${this.baseUrl}/auth/me/regenerate-secret`, {});
  }

  setUserStatus(id: string, active: boolean): Observable<any> {
    return this.http.post(`${this.baseUrl}/auth/users/${id}/status`, { active });
  }

  /** The roles the signed-in admin may give, with the permissions each starts with. */
  getUserRoles(): Observable<{ roles: { role: string; permissions: string[] }[] }> {
    return this.http.get<any>(`${this.baseUrl}/auth/users/roles`);
  }

  resetUserPassword(id: string, password: string): Observable<any> {
    return this.http.post(`${this.baseUrl}/auth/users/${id}/password`, { password });
  }

  /** Turns off another user's two-step sign-in (lost phone and backup codes). */
  resetUserMfa(id: string): Observable<any> {
    return this.http.post(`${this.baseUrl}/auth/mfa/reset/${id}`, {});
  }

  // Forgot password flow
  forgotVerifySecret(username: string, secret_code: string): Observable<any> {
    return this.http.post(`${this.baseUrl}/auth/forgot/verify-secret`, { username, secret_code });
  }

  forgotSendOtp(username: string, gmail: string): Observable<any> {
    return this.http.post(`${this.baseUrl}/auth/forgot/send-otp`, { username, gmail });
  }

  forgotResetPassword(username: string, otp: string, new_password: string): Observable<any> {
    return this.http.post(`${this.baseUrl}/auth/forgot/reset-password`, { username, otp, new_password });
  }

  /** Self-service password change — verifies old_password server-side, no session required.
   *  Used to force a real password onto the default seed accounts on first login. */
  selfResetPassword(username: string, tenant_id: string, old_password: string, new_password: string): Observable<any> {
    return this.http.post(`${this.baseUrl}/auth/reset-password`, { username, tenant_id, old_password, new_password });
  }


  deleteUser(id: string): Observable<any> {
    return this.http.delete(`${this.baseUrl}/auth/users/${id}`);
  }

  // Tenant management
  getTenants(): Observable<any> {
    return this.http.get(`${this.baseUrl}/auth/tenants`);
  }

  createTenant(data: any): Observable<any> {
    return this.http.post(`${this.baseUrl}/auth/tenants`, data);
  }

  updateTenant(id: string, data: any): Observable<any> {
    return this.http.put(`${this.baseUrl}/auth/tenants/${id}`, data);
  }

  setTenantStatus(id: string, active: boolean): Observable<any> {
    return this.http.post(`${this.baseUrl}/auth/tenants/${id}/status`, { active });
  }

  setTenantAiEnabled(id: string, enabled: boolean): Observable<any> {
    return this.http.post(`${this.baseUrl}/auth/tenants/${id}/ai-enabled`, { enabled });
  }

  getTenantFeatures(): Observable<any> {
    return this.http.get(`${this.baseUrl}/tenant/features`);
  }

  setTenantFeatures(tenantId: string, features: string[]): Observable<any> {
    return this.http.post(`${this.baseUrl}/auth/tenants/${tenantId}/features`, { features });
  }

  generateLicense(payload: {
    tenant_id: string; tenant_name: string;
    features: string[]; max_sensors: number; expires_days: number;
    max_pcs?: number; max_eps?: number;
    admin_user?: string;
  }): Observable<any> {
    return this.http.post(`${this.baseUrl}/license/generate`, payload);
  }

  /** The customer's installer zip (licence.jwt, install.sh, README) for a licence this server signed. */
  downloadInstaller(token: string): Observable<Blob> {
    return this.http.post(`${this.baseUrl}/license/installer`, { token }, { responseType: 'blob' });
  }

  getLicensePublicKey(): Observable<any> {
    return this.http.get(`${this.baseUrl}/license/public-key`);
  }

  getLicenses(tenantId?: string): Observable<any> {
    const url = tenantId
      ? `${this.baseUrl}/licenses?tenant_id=${encodeURIComponent(tenantId)}`
      : `${this.baseUrl}/licenses`;
    return this.http.get(url);
  }

  deleteLicense(id: string): Observable<any> {
    return this.http.delete(`${this.baseUrl}/licenses/${encodeURIComponent(id)}`);
  }

  getAnnouncements(): Observable<Announcement[]> {
    return this.http
      .get<AnnouncementListResponse>(`${this.baseUrl}/announcements`)
      .pipe(map(response => {
        if (response.status && response.status !== 'ok') {
          throw new Error(response.message || 'Failed to load announcements');
        }
        return response.announcements || [];
      }));
  }

  getActiveAnnouncements(): Observable<Announcement[]> {
    return this.http
      .get<AnnouncementListResponse>(`${this.baseUrl}/announcements/active`)
      .pipe(map(response => {
        if (response.status && response.status !== 'ok') {
          throw new Error(response.message || 'Failed to load active announcements');
        }
        return response.announcements || [];
      }));
  }

  createAnnouncement(data: Partial<Announcement>): Observable<any> {
    return this.http.post(`${this.baseUrl}/announcements`, data);
  }

  updateAnnouncement(id: string, data: Partial<Announcement>): Observable<any> {
    return this.http.put(`${this.baseUrl}/announcements/${id}`, data);
  }

  markAnnouncementRead(id: string): Observable<any> {
    return this.http.post(`${this.baseUrl}/announcements/${id}/read`, {});
  }

  deleteAnnouncement(id: string): Observable<any> {
    return this.http.delete(`${this.baseUrl}/announcements/${id}`);
  }

  /** The SIEM's services and, when NDR runs, its analysis engines (siem-api only knows the first). */
  getEngines(): Observable<any> {
    return forkJoin([
      this.http.get<any>(`${this.baseUrl}/admin/engines`),
      this.http.get<any>(`${this.ndrUrl}/admin/engines`).pipe(catchError(() => of({ engines: [] }))),
    ]).pipe(map(([siem, ndr]) => {
      const engines = [...(siem?.engines ?? []), ...(ndr?.engines ?? [])];
      return { ...siem, engines, count: engines.length };
    }));
  }

  getPlatformTelemetry(): Observable<any> {
    return this.http.get(`${this.baseUrl}/admin/telemetry`);
  }

  /** Health checks of this installation's servers (platform admins). */
  getServerHealth(): Observable<any> {
    return this.http.get(`${this.baseUrl}/admin/health`);
  }

  /** Managed sites' latest health reports (platform admins). */
  getManagedSites(): Observable<any> {
    return this.http.get(`${this.baseUrl}/admin/sites`);
  }

  /** This installation's licence and the usage it is measured against (platform admins). */
  getInstallationLicence(): Observable<any> {
    return this.http.get(`${this.baseUrl}/license`);
  }

  installLicence(token: string): Observable<any> {
    return this.http.post(`${this.baseUrl}/license`, { token });
  }

  /** Per-tenant usage over the last 24 h (platform admins). */
  getUsage(): Observable<any> {
    return this.http.get(`${this.baseUrl}/admin/usage`);
  }

  getClientErrors(): Observable<any> {
    return this.http.get(`${this.ndrUrl}/admin/client-errors`);
  }


  /** Kafka is the NDR engines' (the SIEM has none: its answer is shown when NDR does not run). */
  getKafkaStatus(): Observable<any> {
    return this.http.get(`${this.ndrUrl}/monitor/kafka`)
      .pipe(catchError(() => this.http.get(`${this.baseUrl}/monitor/kafka`)));
  }

  getLeaderStatus(): Observable<any> {
    return this.http.get(`${this.baseUrl}/admin/leader-status`);
  }

  /** Only the NDR engines scale (the host starts or stops them); without NDR, siem-api says so. */
  scaleEngines(action: string, engine?: string): Observable<any> {
    return this.http.post(`${this.ndrUrl}/admin/engines/scale`, { action, engine })
      .pipe(catchError(() => this.http.post(`${this.baseUrl}/admin/engines/scale`, { action, engine })));
  }

  getSensorKeys(): Observable<SensorKey[]> {
    return this.http
      .get<SensorKeyListResponse | SensorKey[]>(`${this.baseUrl}/sensor-keys`)
      .pipe(map(response => {
        if (Array.isArray(response)) {
          return response;
        }
        if (response.status && response.status !== 'ok') {
          throw new Error(response.message || 'Failed to load sensor keys');
        }
        return response.keys || [];
      }));
  }

  // Real per-sensor event counts (last 1h) for the caller's own tenant,
  // keyed by sensor_id (== key_prefix). Used to show actual sensor
  // throughput instead of a placeholder online/offline flag.
  getSensorEventCounts(): Observable<Record<string, number>> {
    return this.http
      .get<{ status?: string; counts?: Record<string, number>; message?: string }>(`${this.baseUrl}/sensor-keys/event-counts`)
      .pipe(map(response => response.counts || {}));
  }

  // Real per-minute event counts (last 60 minutes) for the caller's own
  // tenant — a genuine history for an ingestion sparkline, not simulated.
  /** The last 60 minutes of events per minute from log sources (siem) and agents (edr). */
  getIngest(): Observable<{ siem: number[]; edr: number[]; alerts_1h: number }> {
    return this.http.get<{ siem: number[]; edr: number[]; alerts_1h: number }>(`${this.baseUrl}/stats/ingest`);
  }

  getStatsTimeline(): Observable<number[]> {
    return this.http
      .get<{ status?: string; points?: number[]; message?: string }>(`${this.baseUrl}/stats/timeline`)
      .pipe(map(response => response.points || []));
  }

  // Real IP most recently seen from each sensor's own traffic (no IP is
  // stored on sensor_keys itself — this is derived from actual events).
  getSensorRecentIps(): Observable<Record<string, string>> {
    return this.http
      .get<{ status?: string; ips?: Record<string, string>; message?: string }>(`${this.baseUrl}/sensor-keys/recent-ips`)
      .pipe(map(response => response.ips || {}));
  }

  createSensorKey(tenantId: string, name: string): Observable<any> {
    return this.http.post(`${this.ndrUrl}/sensor-keys`, {
      tenant_id: tenantId,
      name,
    });
  }

  revokeSensorKey(id: string): Observable<any> {
    return this.http.delete(`${this.ndrUrl}/sensor-keys/${id}`);
  }

  reactivateSensorKey(id: string): Observable<any> {
    return this.http.post(`${this.ndrUrl}/sensor-keys/${id}/reactivate`, {});
  }

  controlSensor(command: SensorControlCommand, tenantId: string, sensorId: string): Observable<any> {
    return this.http.post(`${this.ndrUrl}/sensor/control`, {
      command,
      tenant_id: tenantId,
      sensor_id: sensorId,
    });
  }

  getSupportMessages(): Observable<SupportMessage[]> {
    return this.http
      .get<SupportMessageListResponse>(`${this.baseUrl}/support/messages`)
      .pipe(map(response => {
        if (response.status && response.status !== 'ok') {
          throw new Error(response.message || 'Failed to load support messages');
        }
        return response.messages || [];
      }));
  }

  createSupportMessage(data: { subject: string; category: string; message: string; priority?: string; context_ref?: string }): Observable<any> {
    return this.http.post(`${this.baseUrl}/support/messages`, data);
  }

  getSupportThread(id: string): Observable<SupportReply[]> {
    return this.http
      .get<{ status?: string; replies?: SupportReply[] }>(`${this.baseUrl}/support/messages/${id}/thread`)
      .pipe(map(res => res.replies || []));
  }

  reviewSupportMessage(id: string): Observable<any> {
    return this.http.post(`${this.baseUrl}/support/messages/${id}/review`, {});
  }

  replySupportMessage(id: string, reply: string, isInternal = false): Observable<any> {
    return this.http.post(`${this.baseUrl}/support/messages/${id}/reply`, { reply, is_internal: isInternal });
  }

  updateSupportStatus(id: string, data: { status?: string; priority?: string; assigned_to?: string }): Observable<any> {
    return this.http.post(`${this.baseUrl}/support/messages/${id}/status`, data);
  }

  forwardSupportMessage(id: string, note = ''): Observable<any> {
    return this.http.post(`${this.baseUrl}/support/messages/${id}/forward`, note ? { note } : {});
  }

  deleteSupportMessage(id: string): Observable<any> {
    return this.http.delete(`${this.baseUrl}/support/messages/${id}`);
  }

  // --- Native SOAR ---
  /** The SOAR tools the client's licence does not open, each with the module it lacks. */
  getSoarTools(): Observable<any> {
    return this.http.get(`${this.baseUrl}/soar/tools`);
  }
  getNativePlaybooks(): Observable<any> {
    return this.http.get(`${this.baseUrl}/soar/native/playbooks`);
  }
  /** Ready-made multi-step playbooks (ransomware, brute force, phishing, C2, exfiltration). */
  getPlaybookTemplates(): Observable<any> {
    return this.http.get(`${this.baseUrl}/soar/native/templates`);
  }
  createNativePlaybook(data: any): Observable<any> {
    return this.http.post(`${this.baseUrl}/soar/native/playbooks`, data);
  }
  updateNativePlaybook(id: string, data: any): Observable<any> {
    return this.http.put(`${this.baseUrl}/soar/native/playbooks/${id}`, data);
  }
  deleteNativePlaybook(id: string): Observable<any> {
    return this.http.delete(`${this.baseUrl}/soar/native/playbooks/${id}`);
  }
  getSoarCases(): Observable<any> {
    return this.http.get(`${this.baseUrl}/soar/cases`);
  }
  getActiveBlocks(): Observable<any> {
    return this.http.get(`${this.baseUrl}/blocks`);
  }
  createSoarCase(payload: any): Observable<any> {
    return this.http.post(`${this.baseUrl}/soar/cases`, payload);
  }
  updateSoarCase(id: string, payload: any): Observable<any> {
    return this.http.put(`${this.baseUrl}/soar/cases/${id}`, payload);
  }
  updateSoarCaseStatus(id: string, status: string): Observable<any> {
    return this.http.put(`${this.baseUrl}/soar/cases/${id}/status`, { status });
  }
  getSoarCaseComments(id: string): Observable<any> {
    return this.http.get(`${this.baseUrl}/soar/cases/${id}/comments`);
  }
  addSoarCaseComment(id: string, comment: string): Observable<any> {
    return this.http.post(`${this.baseUrl}/soar/cases/${id}/comments`, { comment });
  }
  getSoarRuns(): Observable<any> {
    return this.http.get(`${this.baseUrl}/soar/runs`);
  }

  getEventsByCid(cid: string): Observable<any> {
    return this.http.get(`${this.ndrUrl}/events/by-cid?cid=${encodeURIComponent(cid)}`);
  }

  triggerEvidenceCapture(communityId: string): Observable<any> {
    return this.http.post(`${this.ndrUrl}/evidence/trigger`, { community_id: communityId });
  }

  /** One page of AI analyses and suppressions. Without params: latest 50 analyses + 100 suppressions.
   *  a_limit=0 / s_limit=0 skip that part; the reply carries analyses_total / suppressions_total. */
  getAiActivity(p?: { a_limit?: number; a_offset?: number; s_limit?: number; s_offset?: number; severity?: string; q?: string; hours?: number }): Observable<any> {
    const params: Record<string, string> = {};
    for (const [k, v] of Object.entries(p ?? {})) {
      if (v !== undefined && v !== null && v !== '' && v !== 'ALL') params[k] = String(v);
    }
    return this.http.get(`${this.ndrUrl}/ai-activity`, { params });
  }

  /** The AI Activity briefing: fact summary, AI-worded when a provider is configured. */
  getAiBriefing(hours = 24, refresh = false): Observable<any> {
    const params: Record<string, string> = { hours: String(hours) };
    if (refresh) params['refresh'] = '1';
    return this.http.get(`${this.ndrUrl}/ai-activity/briefing`, { params });
  }

  /** What hiding this session, or every alert of its kind, would take away (computed on the server). */
  getSuppressionPreview(communityId: string): Observable<any> {
    return this.http.get(`${this.ndrUrl}/ai-activity/suppression-preview`, { params: { community_id: communityId } });
  }

  /** Hides a session or a pattern. The server re-checks the preview and refuses anything that must stay visible. */
  applyAiSuppression(communityId: string, scope: 'session' | 'pattern', hours: number): Observable<any> {
    return this.http.post<any>(`${this.ndrUrl}/ai-activity/suppress`, { community_id: communityId, scope, hours }).pipe(map(res => {
      if (!res || res.error || res.ok !== true) throw new Error(res?.error || 'Suppression was not saved');
      return res;
    }));
  }

  deactivateAiSuppression(id: string): Observable<any> {
    return this.http.patch(`${this.ndrUrl}/ai-suppressions/${id}/deactivate`, {});
  }

  deleteAiSuppression(id: string): Observable<any> {
    return this.http.delete(`${this.ndrUrl}/ai-suppressions/${id}`);
  }

  getProtocols(): Observable<any> {
    return this.http.get(`${this.ndrUrl}/protocols`);
  }

  /** Machine learning: the latest hourly run's hosts (most anomalous first) and peer groups. */
  getMlHosts(): Observable<any> {
    return this.http.get(`${this.ndrUrl}/ml/hosts`);
  }

  /** Machine learning: the supervised model trained on case verdicts, and its predictions. */
  getMlModel(): Observable<any> {
    return this.http.get(`${this.ndrUrl}/ml/model`);
  }

  updateIntegration(id: string, data: any): Observable<any> {
    return this.http.put(`${this.baseUrl}/soar/integrations/${id}`, data);
  }

  /** One page of predictions (newest first); the reply carries "total". */
  getThreatPredictions(limit = 20, offset = 0): Observable<any> {
    return this.http.get(`${this.ndrUrl}/threat/predictions`, { params: { limit: String(limit), offset: String(offset) } });
  }

  /** Past predictions about one indicator (URL or IP); without it, the newest of all. */
  getThreatPredictionsHistory(indicator?: string): Observable<any> {
    const params: Record<string, string> = indicator ? { indicator } : {};
    return this.http.get(`${this.ndrUrl}/threat/predictions/history`, { params });
  }

  getThreatPatterns(): Observable<any> {
    return this.http.get(`${this.ndrUrl}/threat/patterns`);
  }

  getThreatExposure(): Observable<any> {
    return this.http.get(`${this.ndrUrl}/threat/exposure`);
  }

  getSubnetRoles(): Observable<any> {
    return this.http.get(`${this.ndrUrl}/assets/subnet-roles`);
  }

  setSubnetRoles(roles: any): Observable<any> {
    return this.http.put(`${this.ndrUrl}/assets/subnet-roles`, roles);
  }

  addManualIoc(type: string, value: string, attacker_group?: string): Observable<any> {
    return this.http.post(`${this.ndrUrl}/threat-intel/add`, { type, value, attacker_group: attacker_group || '' });
  }

  getJiraTickets(config: { url: string; email: string; token: string; project_key: string }): Observable<any> {
    return this.http.post(`${this.ndrUrl}/soar/jira/tickets`, config);
  }

  // ── Sensor Assignments ────────────────────────────────────────────────────

  getSensorAssignments(): Observable<{ assignments: SensorAssignment[] }> {
    return this.http.get<{ assignments: SensorAssignment[] }>(`${this.ndrUrl}/sensors/assignments`);
  }

  assignSensor(user_id: string, sensor_id: string): Observable<any> {
    return this.http.post(`${this.ndrUrl}/sensors/assign`, { user_id, sensor_id });
  }

  unassignSensor(user_id: string, sensor_id: string): Observable<any> {
    return this.http.delete(`${this.ndrUrl}/sensors/assign`, { body: { user_id, sensor_id } });
  }

  // ── Blocks and isolations ─────────────────────────────────────────────────
  // Two servers: the NDR engine acts with the sensor (cut a connection, ARP), siem-api with
  // firewalls, clouds, switches and PC agents. Lists are joined; `server` says who holds an item.

  /** The items of both servers; one that fails or is not licensed leaves the other's. */
  private fromBoth(path: string): Observable<{ data: any[]; failed: boolean }> {
    const of1 = (server: 'siem' | 'ndr', url: string, licensed: boolean) => !licensed ? of({ items: [] as any[], failed: false }) :
      this.http.get<any>(`${url}/${path}`).pipe(
        map(r => ({ items: ((r?.data || []) as any[]).map(x => ({ ...x, server })), failed: r?.status === 'error' })),
        catchError(() => of({ items: [] as any[], failed: true })));
    return forkJoin([of1('siem', this.baseUrl, this.auth.hasFeature('soar') && this.auth.hasPermission('soar')), of1('ndr', this.ndrUrl, this.auth.hasFeature('ndr'))]).pipe(
      map(([a, b]) => ({
        data: [...a.items, ...b.items].sort((x, y) => Date.parse(y.created_at) - Date.parse(x.created_at)),
        failed: a.failed || b.failed,
      })));
  }

  /** Blocks in place or waiting for their agent. */
  listActiveBlocks(): Observable<{ data: any[]; failed: boolean }> {
    return this.fromBoth('blocks').pipe(map(r => ({ ...r, data: r.data.filter(b => b.server === 'siem' || b.status === 'active') })));
  }

  /** Blocks an address at the firewall and cloud. */
  manualBlock(data: { src_ip: string; duration_hours?: number; reason?: string }): Observable<any> {
    return this.http.post(`${this.baseUrl}/blocks/manual`, data);
  }

  /** The sensor resets the alert's TCP connection once; both sides can connect again. */
  cutConnection(community_id: string): Observable<any> {
    return this.http.post(`${this.ndrUrl}/blocks/manual`, { community_id });
  }

  revokeBlock(b: { id: string; server?: string }): Observable<any> {
    return this.http.post(`${b.server === 'ndr' ? this.ndrUrl : this.baseUrl}/blocks/revoke`, { id: b.id });
  }

  listIsolations(): Observable<{ data: any[]; failed: boolean }> {
    return this.fromBoth('isolations');
  }

  isolateDevice(data: {
    target_ip: string;
    gateway_ip?: string;
    enforcement?: string;
    quarantine_vlan?: number;
    reason?: string;
  }): Observable<any> {
    return this.http.post(`${data.enforcement === 'arp' ? this.ndrUrl : this.baseUrl}/isolate`, data);
  }

  unisolateDevice(i: { id: string; server?: string }): Observable<any> {
    return this.http.post(`${i.server === 'ndr' ? this.ndrUrl : this.baseUrl}/unisolate`, { id: i.id });
  }

  getIncidents(): Observable<any> {
    return this.http.get(`${this.ndrUrl}/incidents`);
  }

  updateIncidentStatus(id: string, status: string): Observable<any> {
    return this.http.post(`${this.ndrUrl}/incidents/${id}/status/${status}`, {});
  }

  getVersionStatus(): Observable<any> {
    return this.http.get(`${this.baseUrl}/admin/version`);
  }

  applyUpdate(): Observable<any> {
    return this.http.post(`${this.baseUrl}/admin/apply-update`, {});
  }

  getActiveSessions(): Observable<any> {
    return this.http.get(`${this.baseUrl}/admin/active-sessions`);
  }

  saveSiteLocation(site: { name: string; lat: number; lon: number }): Observable<any> {
    return this.http.put(`${this.baseUrl}/admin/site-location`, site);
  }

  forceLogoutUser(username: string): Observable<any> {
    return this.http.delete(`${this.baseUrl}/admin/sessions/${encodeURIComponent(username)}`);
  }

  forceLogoutSession(username: string, jti: string): Observable<any> {
    return this.http.delete(`${this.baseUrl}/admin/sessions/${encodeURIComponent(username)}/device`, { body: { jti } });
  }

  // ── TLS servers (JARM) ─────────────────────────────────────────────────────

  getTlsServers(): Observable<any> {
    return this.http.get(`${this.ndrUrl}/tls-servers`);
  }

  setTlsServers(enabled: boolean): Observable<any> {
    return this.http.put(`${this.ndrUrl}/tls-servers/setting`, { enabled });
  }

  // ── Honeypots ──────────────────────────────────────────────────────────────

  getHoneypots(): Observable<any> {
    return this.http.get(`${this.ndrUrl}/honeypots`);
  }

  addHoneypot(name: string, cidr: string, description: string): Observable<any> {
    return this.http.post(`${this.ndrUrl}/honeypots`, { name, cidr, description });
  }

  deleteHoneypot(id: string): Observable<any> {
    return this.http.delete(`${this.ndrUrl}/honeypots/${encodeURIComponent(id)}`);
  }

  // ── Retrospective Detection ─────────────────────────────────────────────

  getFiredRules(): Observable<any> {
    return this.http.get(`${this.ndrUrl}/retrospective/fired-rules`);
  }

  startRetroScan(rule_id: string, rule_name: string, rule_content: string, hours_back: number): Observable<any> {
    return this.http.post(`${this.ndrUrl}/retrospective/scan`, { rule_id, rule_name, rule_content, hours_back });
  }

  listRetroScans(): Observable<any> {
    return this.http.get(`${this.ndrUrl}/retrospective/scans`);
  }

  getRetroScan(id: string): Observable<any> {
    return this.http.get(`${this.ndrUrl}/retrospective/scans/${encodeURIComponent(id)}`);
  }


}
