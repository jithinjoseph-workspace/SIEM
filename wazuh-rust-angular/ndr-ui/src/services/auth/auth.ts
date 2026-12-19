import { Injectable, OnDestroy, signal } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Router } from '@angular/router';
import { Observable, of, tap, Subscription } from 'rxjs';
import { Websocket } from '../websocket/websocket';

import { reportRxjsError } from '../error-reporter/error-reporter';
import { Page, PAGES, pageLicensed, pagesAt } from '../../app/pages';
import { atLeast, Level, levelOf, parsePermissions } from './permissions';

export { EDR_PERMISSIONS } from './permissions';

@Injectable({ providedIn: 'root' })
export class AuthService implements OnDestroy {
  private baseUrl = '/api';
  private USER_KEY = 'ndr_user';

  /**
   * How often to poll /api/auth/me to detect account blocking.
   * 30 seconds is a deliberate balance: quick enough to evict a blocked user
   * promptly, low enough to not meaningfully increase server load.
   */
  private readonly SESSION_POLL_MS = 30_000;
  /** Why the server refused the last change, for the bar above the page (analyst-layout). */
  readonly refused = signal('');
  /** Version (epoch ms) of the current tenant's uploaded logo; 0 when none is set. */
  readonly tenantLogoVersion = signal<number>(this.readStoredLogoVersion());
  /** Active workspace color theme ID for the current tenant. */
  readonly tenantTheme = signal<string>(this.readStoredTheme());
  /** Optional unsaved preview theme while editing in Settings. */
  readonly previewTenantTheme = signal<string | null>(null);

  private sessionPollInterval: ReturnType<typeof setInterval> | null = null;
  private sessionPollSub: Subscription | null = null;

  /** Timestamp (ms) of last successful user data write — used to skip a redundant
   *  /api/auth/me round-trip in authGuard immediately after login. */
  private userDataFreshAt = 0;

  private readonly defaultRouteByPermission: Record<string, string> = {
    dashboard: '/analyst/dashboard',
    alerts: '/analyst/alerts',
    logs: '/analyst/logs',
    live: '/analyst/live',
    'network-map': '/analyst/network-map',
    rules: '/analyst/rules',
    intel: '/analyst/intel',
    health: '/analyst/health',
    setup: '/analyst/setup',
    soar: '/analyst/soar',
    settings: '/analyst/settings',
    evidence: '/analyst/evidence',
    assets: '/analyst/assets',
    'ai-activity': '/ai-activity',
    'ai-report': '/ai-report',
  };

  constructor(
    private http: HttpClient,
    private router: Router,
    private ws: Websocket,
  ) { }

  ngOnDestroy(): void {
    this.stopSessionPoll();
  }

  login(username: string, password: string): Observable<any> {
    return this.http.post(`${this.baseUrl}/auth/login`, {
      username, password
    }).pipe(tap(res => this.storeSignIn(res)));
  }

  /** The second step, when `login` answered `mfa_required`: the app's code or a backup code. */
  verifyMfa(mfa_session: string, code: string): Observable<any> {
    return this.http.post(`${this.baseUrl}/auth/mfa/verify`, { mfa_session, code }).pipe(tap(res => this.storeSignIn(res)));
  }

  private storeSignIn(res: any) {
    if (!res.user) return;
    if (res.user.token) {
      localStorage.setItem('ndr_token', res.user.token);
    }
    localStorage.setItem(this.USER_KEY, JSON.stringify({
      ...res.user,
      permissions: parsePermissions(res.user?.permissions),
      sensor_ids: res.user.sensor_ids ?? [],
      expires_at: res.user.expires_at,
    }));
    this.tenantLogoVersion.set(Number(res.user.tenant_logo_version ?? 0));
    if (res.user.tenant_theme) {
      this.tenantTheme.set(String(res.user.tenant_theme));
    }
    this.userDataFreshAt = Date.now();
  }

  /** True if user data was written within the last 10 seconds — authGuard can
   *  skip the /api/auth/me round-trip when this returns true. */
  isUserDataFresh(): boolean {
    return Date.now() - this.userDataFreshAt < 10_000;
  }

  /** Check if a username exists in the database (no auth required). */
  checkUsername(username: string): Observable<{ exists: boolean }> {
    return this.http.get<{ exists: boolean }>(
      `${this.baseUrl}/auth/check-username`,
      { params: { username } }
    );
  }


  logout() {
    // Stop polling before clearing state so any in-flight poll doesn't restart it
    this.stopSessionPoll();
    this.ws.disconnect();
    localStorage.removeItem(this.USER_KEY);
    localStorage.removeItem('ndr_token');
    sessionStorage.clear();
    this.tenantLogoVersion.set(0);
    this.tenantTheme.set('obsidian-orchid');
    this.previewTenantTheme.set(null);
    // Tell the backend to expire the httpOnly cookie (fire-and-forget;
    // navigation happens regardless of whether the request succeeds).
    this.http.post(`${this.baseUrl}/auth/logout`, {}, { withCredentials: true })
      .subscribe({ error: reportRxjsError });
    this.router.navigate(['/login'], { replaceUrl: true });
  }

  refreshUser(): Observable<any> {
    return this.http.get(`${this.baseUrl}/auth/me`).pipe(
      tap((res: any) => {
        if (res.status === 'ok' && res.user) {
          // Spread existing stored data first so sensor_ids / expires_at
          // (written at login) are preserved across polls — /api/auth/me
          // does not re-send those fields.
          const current = this.getUser() ?? {};
          localStorage.setItem(this.USER_KEY, JSON.stringify({
            ...current,
            ...res.user,
            permissions: parsePermissions(res.user.permissions),
          }));
          this.tenantLogoVersion.set(Number(res.user.tenant_logo_version ?? 0));
          if (res.user.tenant_theme) {
            this.tenantTheme.set(String(res.user.tenant_theme));
          }
          this.userDataFreshAt = Date.now();
        }
        // If backend returns USER_DISABLED via get_me (HTTP 200 with error body),
        // the authGuard already calls logout() when status !== 'ok'.
        // The auth-interceptor handles the 403 path (from auth_middleware).
      })
    );
  }

  private readStoredLogoVersion(): number {
    try {
      const raw = localStorage.getItem(this.USER_KEY);
      if (!raw) return 0;
      return Number(JSON.parse(raw)?.tenant_logo_version ?? 0);
    } catch {
      return 0;
    }
  }

  private readStoredTheme(): string {
    try {
      const raw = localStorage.getItem(this.USER_KEY);
      if (!raw) return 'obsidian-orchid';
      return String(JSON.parse(raw)?.tenant_theme || 'obsidian-orchid');
    } catch {
      return 'obsidian-orchid';
    }
  }

  private setLocalTheme(theme: string): void {
    this.tenantTheme.set(theme);
    this.previewTenantTheme.set(null);
    const current = this.getUser();
    if (current) {
      localStorage.setItem(this.USER_KEY, JSON.stringify({
        ...current,
        tenant_theme: theme,
      }));
    }
  }

  updateTenantTheme(tenantId: string, theme: string): Observable<any> {
    return this.http.put(
      `${this.baseUrl}/auth/tenants/${encodeURIComponent(tenantId)}/theme`,
      { theme },
      { withCredentials: true }
    ).pipe(
      tap((res: any) => {
        this.setLocalTheme(res?.theme || theme);
      })
    );
  }

  private setLocalLogoVersion(version: number): void {
    this.tenantLogoVersion.set(version);
    const current = this.getUser();
    if (current) {
      localStorage.setItem(this.USER_KEY, JSON.stringify({
        ...current,
        tenant_logo_version: version,
      }));
    }
  }

  uploadTenantLogo(tenantId: string, dataUrlOrBase64: string): Observable<any> {
    return this.http.put(
      `${this.baseUrl}/auth/tenants/${encodeURIComponent(tenantId)}/logo`,
      { data: dataUrlOrBase64 },
      { withCredentials: true }
    ).pipe(
      tap((res: any) => {
        if (res?.version) {
          this.setLocalLogoVersion(Number(res.version));
        }
      })
    );
  }

  deleteTenantLogo(tenantId: string): Observable<any> {
    return this.http.delete(
      `${this.baseUrl}/auth/tenants/${encodeURIComponent(tenantId)}/logo`,
      { withCredentials: true }
    ).pipe(
      tap(() => this.setLocalLogoVersion(0))
    );
  }

  getUser(): any {
    const u = localStorage.getItem(this.USER_KEY);
    if (!u) return null;

    try {
      const user = JSON.parse(u);
      return {
        ...user,
        permissions: parsePermissions(user?.permissions),
      };
    } catch {
      return null;
    }
  }

  isLoggedIn(): boolean {
    const user = this.getUser();
    if (!user) return false;
    if (!user.expires_at) return true; // legacy sessions without expires_at stored
    return user.expires_at > Date.now() / 1000;
  }

  /** Returns milliseconds until the session expires. Negative means already expired. */
  getTokenExpiresInMs(): number {
    const user = this.getUser();
    if (!user?.expires_at) return -1;
    return (user.expires_at * 1000) - Date.now();
  }

  isAdmin(): boolean {
    const role = this.getUser()?.role;
    return role === 'admin' || role === 'super_admin' || role === 'superadmin';
  }

  isTenantAdmin(): boolean {
    return this.getUser()?.role === 'tenant_admin';
  }

  /**
   * Returns the sensor IDs the current user is scoped to.
   * Reads directly from the JWT payload since sensor_ids are baked in at login.
   * Returns [] for unrestricted users (admins / tenant_admins) or when no token exists.
   */
  getSensorIds(): string[] {
    return this.getUser()?.sensor_ids ?? [];
  }

  isTenantAiEnabled(): boolean {
    const user = this.getUser();
    if (!user) return false;
    if (user.role === 'super_admin' || user.role === 'superadmin' || user.role === 'admin') return true;
    // switched on for the client AND the AI module in its licence (the servers check the same)
    return user.ai_enabled !== false && this.hasFeature('ai');
  }

  // Returns features licensed for this tenant (stored in user session after login).
  // super_admin always gets all features; others what the session names (empty: nothing).
  hasFeature(feature: string): boolean {
    const user = this.getUser();
    if (!user) return false;
    if (user.role === 'super_admin') return true;
    return (user.features ?? []).includes(feature);
  }

  getTenantFeatures(): string[] {
    const user = this.getUser();
    if (user?.role === 'super_admin') return ['ndr', 'siem', 'ai', 'soar'];
    return user?.features ?? [];
  }

  /** The user's level for a permission ('siem-alerts|alerts': the higher of the two); null: none. */
  level(permission: string): Level | null {
    const user = this.getUser();
    if (!user) return null;
    if (this.isAdmin() || user.role === 'tenant_admin') return 'full';
    return permission.split('|')
      .map(p => levelOf(user.permissions ?? [], p, user.role))
      .reduce((best, l) => l && (!best || atLeast(l, best)) ? l : best, null);
  }

  /** Whether the user has a permission, at `need` or above. */
  hasPermission(permission: string, need: Level = 'view'): boolean {
    return atLeast(this.level(permission), need);
  }

  /** What the user may do on the page at this address. */
  pageLevel(url: string): Level {
    const page = pagesAt(url).find(p => p.permission && this.mayOpen(p));
    return page ? this.level(page.permission!) ?? 'view' : 'full';
  }

  getDefaultRoute(): string {
    const user = this.getUser();
    if (!user) return '/login';
    if (this.isAdmin()) return '/admin';
    if (user.role === 'tenant_admin') return '/tenant-admin';

    return this.analystHomeRoute();
  }

  /** Where an analyst starts: the Overview when NDR, SIEM or EDR is licensed, else the first menu
   *  page of a product they may open. */
  analystHomeRoute(): string {
    if (this.canOpen('/analyst/dashboard')) return '/analyst/dashboard';
    return PAGES.find(p => p.menu?.[0] && this.mayOpen(p))?.route ?? '/analyst/settings';
  }

  /** Whether the client's licence and the user's permissions open this address (app/pages.ts). */
  canOpen(url: string): boolean {
    const pages = pagesAt(url);
    return !pages.length || pages.some(p => this.mayOpen(p));
  }

  mayOpen(page: Page): boolean {
    if (!pageLicensed(page, m => m === 'ai' ? this.isTenantAiEnabled() : this.hasFeature(m))) return false;
    // the Overview shows the parts of each product the user has
    if (page.route === '/analyst/dashboard') {
      return (this.hasFeature('ndr') && this.hasPermission('dashboard'))
        || (this.hasFeature('siem') && this.hasPermission('siem-dashboard'))
        || this.hasFeature('edr');
    }
    return !page.permission || this.hasPermission(page.permission, page.level);
  }

  // ── Session Poll ─────────────────────────────────────────────────────────

  /**
   * Start a recurring poll of /api/auth/me every SESSION_POLL_MS milliseconds.
   *
   * This is the primary mechanism for detecting a live-session block:
   *   - If the user is blocked, the backend returns { code: "USER_DISABLED" }
   *     which the authGuard's refreshUser() call treats as a non-ok status
   *     and calls logout().
   *   - Additionally auth_middleware returns HTTP 403 on any other API call,
   *     which the auth-interceptor catches and calls logout() for.
   *
   * Only meaningful for analyst/viewer roles — admins are never blocked.
   * Safe to call multiple times; only one interval is ever active.
   */
  startSessionPoll(): void {
    if (this.sessionPollInterval !== null) return; // already running

    this.sessionPollInterval = setInterval(() => {
      if (!this.isLoggedIn()) {
        // Token expired; clean up instead of spamming the backend
        this.stopSessionPoll();
        return;
      }

      // Reuse the same observable that authGuard uses.
      // The tap() inside refreshUser() updates localStorage on success.
      // On error: auth-interceptor handles 403 USER_DISABLED → logout().
      // On non-ok status (USER_DISABLED via 200): authGuard logic applies
      // on the next navigation; for immediate eviction we check here too.
      this.sessionPollSub?.unsubscribe();
      this.sessionPollSub = this.refreshUser().subscribe({
        next: (res: any) => {
          if (res.status !== 'ok') {
            // Covers USER_DISABLED returned as HTTP 200 from get_me
            this.logout();
          }
        },
        error: () => {
          // HTTP errors (401/403) are already handled by auth-interceptor.
          // No additional action needed here.
        }
      });
    }, this.SESSION_POLL_MS);
  }

  /**
   * Stop the session poll and clean up subscriptions.
   * Called automatically by logout() and ngOnDestroy().
   */
  stopSessionPoll(): void {
    if (this.sessionPollInterval !== null) {
      clearInterval(this.sessionPollInterval);
      this.sessionPollInterval = null;
    }
    this.sessionPollSub?.unsubscribe();
    this.sessionPollSub = null;
  }
}
