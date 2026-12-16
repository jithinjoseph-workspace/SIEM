import { Component, OnInit, computed, inject, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { HttpClient } from '@angular/common/http';

/**
 * Asset coverage: every device from the sensors, agents, AD and the client's own inventory,
 * marked managed / AD only / unmanaged / not seen (siem-api asset_coverage.rs:
 * GET /api/v1/assets/coverage, POST /api/v1/assets/inventory, POST /api/v1/assets/users).
 */
@Component({
  selector: 'app-siem-coverage',
  standalone: true,
  imports: [CommonModule, FormsModule],
  templateUrl: './siem-coverage.html',
  styles: [`
    :host {
      display: block;
      min-height: 100%;
      background: #050507;
      color: #f4f4f5;
      font-family: var(--font-sans, 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif);
    }
    table th { font-size: 11px; color: #a1a1aa; text-transform: uppercase; letter-spacing: 0.04em; }
    table td { font-size: 12.5px; }
    table tbody tr:hover { background: rgba(255, 255, 255, 0.03); }
  `],
})
export class SiemCoverage implements OnInit {
  private http = inject(HttpClient);

  devices = signal<any[]>([]);
  summary = signal<any>({});
  error = signal('');
  busy = signal(false);
  status = signal('');
  q = signal('');
  importMsg = signal('');
  vulns = signal<any[]>([]);
  scanned = signal<any[]>([]);
  scanMsg = signal('');

  readonly labels: Record<string, string> = { managed: 'Managed (agent)', ad_only: 'In AD, no agent', unmanaged: 'Seen only on the network', not_seen: 'In inventory, not seen' };
  readonly statuses = Object.keys(this.labels);

  shown = computed(() => {
    const q = this.q().toLowerCase();
    return this.devices().filter(d => (!this.status() || d.status === this.status())
      && (!q || [d.ip, d.name, d.zone, d.owner, d.os].some((f: string) => (f || '').toLowerCase().includes(q)))).slice(0, 2000);
  });

  ngOnInit() { this.load(); }

  load() {
    this.busy.set(true);
    this.http.get<any>('/api/v1/assets/coverage').subscribe({
      next: r => { this.busy.set(false); this.devices.set(r.devices || []); this.summary.set(r.summary || {}); },
      error: e => { this.busy.set(false); this.error.set(e?.error?.message || 'Request failed'); },
    });
    this.http.get<any>('/api/v1/vulnerabilities/passive').subscribe({ next: r => this.vulns.set(r.findings || []), error: () => {} });
    this.http.get<any>('/api/v1/vulnerabilities/imported').subscribe({ next: r => this.scanned.set(r.findings || []), error: () => {} });
  }

  upload(kind: 'inventory' | 'users', ev: Event) {
    const file = (ev.target as HTMLInputElement).files?.[0];
    if (!file) return;
    this.importMsg.set('');
    file.text().then(csv => this.http.post<any>(`/api/v1/assets/${kind}`, { csv }).subscribe({
      next: r => { this.importMsg.set(`Imported ${r.imported} ${kind === 'users' ? 'users' : 'rows'}`); this.load(); },
      error: e => this.importMsg.set(e?.error?.message || 'Import failed'),
    }));
    (ev.target as HTMLInputElement).value = '';
  }

  importScan(ev: Event) {
    const input = ev.target as HTMLInputElement;
    const file = input.files?.[0];
    if (!file) return;
    this.scanMsg.set('Reading…');
    const reader = new FileReader();
    reader.onload = () => {
      const b64 = String(reader.result).split(',')[1] || '';
      this.http.post<any>('/api/v1/vulnerabilities/import', { filename: file.name, content_base64: b64 }).subscribe({
        next: r => { this.scanMsg.set(`Imported ${r.imported} findings on ${r.hosts} hosts from ${r.scanner}`); this.load(); },
        error: e => this.scanMsg.set(e?.error?.message || 'Import failed'),
      });
    };
    reader.readAsDataURL(file);
    input.value = '';
  }

  when(ts: number): string { return ts ? new Date(ts * 1000).toLocaleString() : ''; }

  badge(s: string): string {
    return ({ managed: 'bg-emerald-500/20 text-emerald-300', ad_only: 'bg-amber-500/20 text-amber-300',
              unmanaged: 'bg-red-500/20 text-red-300' } as any)[s] || 'bg-slate-600/40 text-slate-300';
  }
}
