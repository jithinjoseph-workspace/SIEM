import { Component, OnInit, inject, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { HttpClient } from '@angular/common/http';
import { AuthService } from '../../../services/auth/auth';

/**
 * Executive comparison and access reports (siem-api executive.rs and activity.rs):
 * GET /api/v1/executive/compare, GET /api/v1/audit/{entitlements,user-activity,activity}.
 */
type Tab = 'executive' | 'entitlements' | 'users' | 'log';

@Component({
  selector: 'app-reports-center',
  standalone: true,
  imports: [CommonModule, FormsModule],
  templateUrl: './reports-center.html',
  styleUrls: ['./reports-center.css'],
})
export class ReportsCenter implements OnInit {
  private http = inject(HttpClient);
  private auth = inject(AuthService);

  readonly admin = this.auth.isAdmin() || this.auth.isTenantAdmin();
  tab = signal<Tab>('executive');
  error = signal('');
  busy = signal(false);

  // executive
  days = 7;
  earlier = '';
  cmp = signal<any>(null);
  readonly figures: { key: string; label: string; better: 'down' | 'up'; hours?: boolean }[] = [
    { key: 'alerts', label: 'Alerts', better: 'down' },
    { key: 'critical', label: 'Critical alerts (level 13+)', better: 'down' },
    { key: 'high', label: 'High alerts (level 10–12)', better: 'down' },
    { key: 'hosts_high', label: 'Hosts with high alerts', better: 'down' },
    { key: 'detections', label: 'Network detections', better: 'down' },
    { key: 'serious', label: 'High / critical network detections', better: 'down' },
    { key: 'opened', label: 'Cases opened', better: 'down' },
    { key: 'closed', label: 'Cases closed', better: 'up' },
    { key: 'hours_to_close', label: 'Mean hours to close a case', better: 'down', hours: true },
    { key: 'posture', label: 'Posture score', better: 'up' },
  ];

  // access reports
  rows = signal<any[]>([]);
  hours = 168;
  userDays = 30;
  user = '';
  action = '';
  readonly actions = ['sign-in', 'sign-in failed', 'change', 'create / run', 'delete', 'download', 'refused'];

  ngOnInit() { this.loadExecutive(); }

  show(t: Tab) {
    this.tab.set(t);
    this.rows.set([]);
    if (t === 'executive') this.loadExecutive(); else this.loadAccess();
  }

  loadExecutive() {
    this.busy.set(true); this.error.set('');
    const p = `days=${this.days}` + (this.earlier ? `&earlier=${this.earlier}` : '');
    this.http.get<any>(`/api/v1/executive/compare?${p}`).subscribe({
      next: r => { this.cmp.set(r); this.busy.set(false); },
      error: e => { this.error.set(e?.error?.message || 'Could not load the comparison'); this.busy.set(false); },
    });
  }

  delta(f: { key: string; better: 'down' | 'up' }): { text: string; good: boolean | null } {
    const a = this.cmp()?.current?.[f.key], b = this.cmp()?.earlier?.[f.key];
    if (a == null || b == null) return { text: '—', good: null };
    if (a === b) return { text: 'no change', good: null };
    const pct = b ? Math.round((a - b) / b * 100) : null;
    const text = pct == null ? 'new' : `${pct > 0 ? '+' : ''}${pct}%`;
    return { text, good: (a < b) === (f.better === 'down') };
  }

  value(p: any, f: { key: string; hours?: boolean }) {
    const v = p?.[f.key];
    if (v == null) return '—';
    return f.hours || f.key === 'posture' ? Number(v).toFixed(1) : Number(v).toLocaleString();
  }

  private accessUrl(csv = false): string {
    const t = this.tab();
    const fmt = csv ? 'format=csv&' : '';
    if (t === 'entitlements') return `/api/v1/audit/entitlements?${fmt}`;
    if (t === 'users') return `/api/v1/audit/user-activity?${fmt}days=${this.userDays}`;
    return `/api/v1/audit/activity?${fmt}hours=${this.hours}&user=${encodeURIComponent(this.user)}&action=${encodeURIComponent(this.action)}`;
  }

  loadAccess() {
    this.busy.set(true); this.error.set('');
    this.http.get<any>(this.accessUrl()).subscribe({
      next: r => { this.rows.set(r.rows || []); this.busy.set(false); },
      error: e => { this.error.set(e?.error?.message || 'Could not load the report'); this.busy.set(false); },
    });
  }

  download() {
    this.http.get(this.accessUrl(true), { responseType: 'blob' }).subscribe({
      next: b => {
        const a = document.createElement('a');
        a.href = URL.createObjectURL(b);
        a.download = `${this.tab()}-${new Date().toISOString().slice(0, 10)}.csv`;
        a.click();
        URL.revokeObjectURL(a.href);
      },
      error: () => this.error.set('Could not download the report'),
    });
  }

  flagClass(f: string) {
    return f === 'admin' ? 'bg-amber-900/40 text-amber-300' : f === 'dormant' || f === 'never signed in' ? 'bg-red-900/40 text-red-300' : 'bg-slate-800 text-slate-300';
  }
}
