import { Component, OnDestroy, OnInit, inject, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { HttpClient } from '@angular/common/http';
import { ActivatedRoute, RouterLink } from '@angular/router';
import { LucideAngularModule, Database, Archive, RotateCcw, RefreshCw, HardDrive, Clock } from 'lucide-angular';

/**
 * Retention & Archive (specs/provigil-retention.md R3, R4).
 * Super admin (route data admin): archive settings, archive state, every client's policy, restores.
 * Tenant admin: their own policy (read only) and their own restores.
 */
@Component({
  selector: 'app-retention',
  standalone: true,
  imports: [CommonModule, FormsModule, RouterLink, LucideAngularModule],
  templateUrl: './retention.html',
  styleUrl: './retention.css',
})
export class Retention implements OnInit, OnDestroy {
  DatabaseIcon  = Database;
  ArchiveIcon   = Archive;
  RestoreIcon   = RotateCcw;
  RefreshIcon   = RefreshCw;
  DriveIcon     = HardDrive;
  ClockIcon     = Clock;
  private http = inject(HttpClient);
  readonly admin = !!inject(ActivatedRoute).snapshot.data['admin'];
  readonly tables = ['siem_events', 'siem_alerts', 'ndr_events', 'ndr_hits'];

  error = signal<string | null>(null);
  note = signal<string | null>(null);
  archive = signal<any>(null);
  form: any = { endpoint: '', region: 'us-east-1', bucket: '', access_key: '', secret_key: '', archive_days: 365, enabled: false };
  chain = signal<{ chain_ok: boolean; broken: string[]; files: any[] } | null>(null);
  retention = signal<{ defaults: any; clients: any[]; warm_volume: boolean; disks?: any[] } | null>(null);
  /** policy rows being edited: '' keeps the default */
  edits: Record<string, { events_days: string; alerts_days: string; warm_days: string; archive_days: string }> = {};
  restores = signal<{ keep_days: number; max_gb: number; restores: any[] } | null>(null);
  ask: any = { tables: { siem_events: true } as Record<string, boolean>, from: '', to: '', db: '' };
  busy = signal(false);
  private timer: any = null;

  ngOnInit() {
    this.load();
    // a running restore finishes in the background
    this.timer = setInterval(() => this.loadRestores(), 15000);
  }

  ngOnDestroy() {
    clearInterval(this.timer);
  }

  private fail = (e: any) => this.error.set(e?.error?.error || 'The request failed.');

  load() {
    this.error.set(null);
    if (this.admin) {
      this.http.get<any>('/api/admin/archive').subscribe({
        next: (a) => {
          this.archive.set(a);
          this.form = { endpoint: a.endpoint, region: a.region || 'us-east-1', bucket: a.bucket, access_key: a.access_key, secret_key: '', archive_days: a.archive_days || 365, enabled: a.enabled };
        },
        error: this.fail,
      });
      this.http.get<any>('/api/admin/archive/manifest?limit=50').subscribe({ next: (m) => this.chain.set(m), error: () => {} });
    }
    this.http.get<any>(this.admin ? '/api/admin/retention' : '/api/siem/retention').subscribe({
      next: (r) => {
        this.retention.set(r);
        const s = (v: any) => (v === null || v === undefined ? '' : String(v));
        this.edits = {};
        for (const c of r.clients) this.edits[c.db] = { events_days: s(c.policy.events_days), alerts_days: s(c.policy.alerts_days), warm_days: s(c.policy.warm_days), archive_days: s(c.policy.archive_days) };
        if (!this.ask.db && r.clients.length) this.ask.db = r.clients[0].db;
      },
      error: this.fail,
    });
    this.loadRestores();
  }

  loadRestores() {
    this.http.get<any>('/api/siem/archive/restores').subscribe({ next: (r) => this.restores.set(r), error: () => {} });
  }

  testArchive() {
    this.busy.set(true);
    this.note.set(null);
    this.error.set(null);
    this.http.post<any>('/api/admin/archive/test', this.form).subscribe({
      next: (r) => { this.busy.set(false); r.ok ? this.note.set('The bucket answers and has Object Lock.') : this.error.set(r.error); },
      error: (e) => { this.busy.set(false); this.fail(e); },
    });
  }

  saveArchive() {
    this.busy.set(true);
    this.note.set(null);
    this.error.set(null);
    this.http.put<any>('/api/admin/archive', this.form).subscribe({
      next: () => { this.busy.set(false); this.note.set('Archive settings saved.'); this.load(); },
      error: (e) => { this.busy.set(false); this.fail(e); },
    });
  }

  savePolicy(db: string) {
    const e = this.edits[db];
    const n = (v: string) => (String(v ?? '').trim() === '' ? null : Number(v));
    this.http.put<any>(`/api/admin/retention/${encodeURIComponent(db)}`, { events_days: n(e.events_days), alerts_days: n(e.alerts_days), warm_days: n(e.warm_days), archive_days: n(e.archive_days) }).subscribe({
      next: () => { this.note.set(`Retention of ${db} saved.`); this.load(); },
      error: this.fail,
    });
  }

  startRestore() {
    const tables = this.tables.filter((t) => this.ask.tables[t]);
    this.error.set(null);
    this.note.set(null);
    this.http.post<any>('/api/siem/archive/restore', { tables, from: this.ask.from, to: this.ask.to, db: this.admin ? this.ask.db : '' }).subscribe({
      next: (r) => { this.note.set(`Restore ${r.id} started: ${r.files} files, ${this.gb(r.bytes)}.`); this.loadRestores(); },
      error: this.fail,
    });
  }

  removeRestore(id: string) {
    if (!confirm(`Remove restore ${id}? Its restored tables are dropped now.`)) return;
    this.http.delete(`/api/siem/archive/restores/${id}`).subscribe({ next: () => this.loadRestores(), error: this.fail });
  }

  gb(bytes: number): string {
    return bytes >= 1 << 30 ? (bytes / (1 << 30)).toFixed(1) + ' GB' : (bytes / (1 << 20)).toFixed(1) + ' MB';
  }

  days(d: number): string {
    return d === 0 ? 'for ever' : `${d} days`;
  }
}
