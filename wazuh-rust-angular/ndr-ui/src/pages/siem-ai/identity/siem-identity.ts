import { Component, OnDestroy, OnInit, computed, inject, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { HttpClient } from '@angular/common/http';

/**
 * Identity: users ranked by risk (GET /api/v1/ueba/users), the Active Directory security
 * report (GET /api/v1/ad/report), the directory itself (GET /api/v1/ad/objects) and the
 * AD connection (GET/PUT /api/v1/ad/settings, POST /api/v1/ad/sync). siem-api: ad.rs, ueba_identity.rs.
 */
@Component({
  selector: 'app-siem-identity',
  standalone: true,
  imports: [CommonModule, FormsModule],
  templateUrl: './siem-identity.html',
})
export class SiemIdentity implements OnInit, OnDestroy {
  private http = inject(HttpClient);

  tab = signal<'users' | 'all' | 'sessions' | 'live' | 'report' | 'directory' | 'settings'>('users');
  error = signal('');
  busy = signal(false);

  days = 7;
  users = signal<any[]>([]);

  report = signal<any>(null);
  openFinding = signal<string | null>(null);

  kind = 'user';
  filter = '';
  q = '';
  objects = signal<any[]>([]);
  total = signal(0);

  settings: any = null;
  saved = signal('');

  // every user (GET /api/v1/ueba/all-users), sessions (/sessions), live activity (/activity): ueba_users.rs
  allUsers = signal<any[]>([]);
  allMeta = signal<any>({});
  allQ = signal('');
  onlyFlagged = signal(false);
  shownUsers = computed(() => {
    const q = this.allQ().toLowerCase();
    return this.allUsers().filter(u => (!this.onlyFlagged() || u.flagged) && (!q || (u.user + ' ' + u.department + ' ' + u.title).toLowerCase().includes(q))).slice(0, 1000);
  });
  sessions = signal<any[]>([]);
  sessionNote = signal('');
  sessDays = 1;
  sessUser = '';
  sessAll = false;
  live = signal<any[]>([]);
  liveUser = '';
  liveMinutes = 15;
  private liveTimer?: ReturnType<typeof setInterval>;

  ngOnInit() { this.loadUsers(); }
  ngOnDestroy() { clearInterval(this.liveTimer); }

  show(t: 'users' | 'all' | 'sessions' | 'live' | 'report' | 'directory' | 'settings') {
    this.tab.set(t);
    this.error.set('');
    clearInterval(this.liveTimer);
    if (t === 'users') this.loadUsers();
    if (t === 'all') this.loadAll();
    if (t === 'sessions') this.loadSessions();
    if (t === 'live') { this.loadLive(); this.liveTimer = setInterval(() => this.loadLive(), 10_000); }
    if (t === 'report') this.loadReport();
    if (t === 'directory') this.loadObjects();
    if (t === 'settings') this.loadSettings();
  }

  private fail = (e: any) => { this.busy.set(false); this.error.set(e?.error?.message || e?.message || 'Request failed'); };

  loadUsers() {
    this.busy.set(true);
    this.http.get<any>('/api/v1/ueba/users', { params: { days: this.days } }).subscribe({
      next: r => { this.busy.set(false); r.status === 'ok' ? this.users.set(r.users || []) : this.error.set(r.message || 'Error'); },
      error: this.fail,
    });
  }

  loadAll() {
    this.busy.set(true);
    this.http.get<any>('/api/v1/ueba/all-users', { params: { days: this.days } }).subscribe({
      next: r => { this.busy.set(false); r.status === 'ok' ? (this.allUsers.set(r.users || []), this.allMeta.set(r)) : this.error.set(r.message || 'Error'); },
      error: this.fail,
    });
  }

  loadSessions() {
    this.busy.set(true);
    const params: any = { days: this.sessDays, all: this.sessAll };
    if (this.sessUser.trim()) params.user = this.sessUser.trim();
    this.http.get<any>('/api/v1/ueba/sessions', { params }).subscribe({
      next: r => { this.busy.set(false); r.status === 'ok' ? (this.sessions.set(r.sessions || []), this.sessionNote.set(r.note || '')) : this.error.set(r.message || 'Error'); },
      error: this.fail,
    });
  }

  loadLive() {
    const params: any = { minutes: this.liveMinutes };
    if (this.liveUser.trim()) params.user = this.liveUser.trim();
    this.http.get<any>('/api/v1/ueba/activity', { params }).subscribe({
      next: r => r.status === 'ok' ? this.live.set(r.events || []) : this.error.set(r.message || 'Error'),
      error: this.fail,
    });
  }

  watch(user: string) { this.liveUser = user; this.show('live'); }
  sessionsOf(user: string) { this.sessUser = user; this.show('sessions'); }
  time(ms: number | null) { return ms ? new Date(ms).toLocaleString() : ''; }
  dur(m: number | null) { return m == null ? '' : m < 60 ? `${m} min` : `${Math.floor(m / 60)} h ${m % 60} min`; }

  loadReport() {
    this.busy.set(true);
    this.http.get<any>('/api/v1/ad/report').subscribe({ next: r => { this.busy.set(false); this.report.set(r); }, error: this.fail });
  }

  loadObjects() {
    this.busy.set(true);
    this.http.get<any>('/api/v1/ad/objects', { params: { kind: this.kind, filter: this.filter, q: this.q } }).subscribe({
      next: r => { this.busy.set(false); this.objects.set(r.objects || []); this.total.set(r.total || 0); },
      error: this.fail,
    });
  }

  loadSettings() {
    this.http.get<any>('/api/v1/ad/settings').subscribe({ next: r => this.settings = r.settings, error: this.fail });
  }

  save() {
    this.saved.set('');
    this.busy.set(true);
    this.http.put<any>('/api/v1/ad/settings', this.settings).subscribe({
      next: r => { this.busy.set(false); this.settings = r.settings; this.saved.set('Saved'); },
      error: this.fail,
    });
  }

  syncNow() {
    this.saved.set('');
    this.busy.set(true);
    this.http.post<any>('/api/v1/ad/sync', {}).subscribe({
      next: r => { this.busy.set(false); this.saved.set('Read ' + Object.entries(r.counts || {}).map(([k, v]) => `${v} ${k}`).join(', ')); this.loadSettings(); },
      error: e => { this.fail(e); this.loadSettings(); },
    });
  }

  when(ts: number): string { return ts ? new Date(ts * 1000).toLocaleString() : 'never'; }

  riskClass(r: number): string {
    return r >= 70 ? 'text-red-400' : r >= 40 ? 'text-amber-400' : 'text-slate-300';
  }

  sevClass(s: string): string {
    return ({ critical: 'bg-red-500/20 text-red-300', high: 'bg-orange-500/20 text-orange-300',
              medium: 'bg-amber-500/20 text-amber-300' } as any)[s] || 'bg-slate-700/50 text-slate-300';
  }
}
