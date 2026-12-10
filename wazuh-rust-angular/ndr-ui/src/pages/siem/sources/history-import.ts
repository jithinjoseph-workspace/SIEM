import { Component, OnDestroy, OnInit, inject, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { HttpClient } from '@angular/common/http';

/** History import from Splunk / Elasticsearch / QRadar (siem-api history_import.rs). */
@Component({
  selector: 'app-history-import',
  standalone: true,
  imports: [CommonModule, FormsModule],
  template: `
<div class="ingest-card">
  <h3>Import history from another SIEM</h3>
  <p class="hint">Reads up to 90 days of Windows events from Splunk, Elasticsearch / OpenSearch or QRadar, with their own times,
    so user baselines start with history. Other records are stored with their own time for search and retro hunts (not run through the live rules); records without a time are skipped. The credentials are used for this import only and not stored.</p>
  <div class="ingest-row" style="flex-wrap: wrap; gap: 8px">
    <label>System
      <select [(ngModel)]="f.kind"><option value="splunk">Splunk</option><option value="elastic">Elasticsearch / OpenSearch</option><option value="qradar">QRadar</option></select></label>
    <label style="flex: 1">Address <input [(ngModel)]="f.url" [placeholder]="f.kind === 'splunk' ? 'https://splunk:8089' : f.kind === 'elastic' ? 'https://elastic:9200' : 'https://qradar'" style="width: 100%" /></label>
    <label *ngIf="f.kind !== 'qradar'">User <input [(ngModel)]="f.username" /></label>
    <label *ngIf="f.kind !== 'qradar'">Password <input type="password" [(ngModel)]="f.password" autocomplete="off" /></label>
    <label>{{ f.kind === 'qradar' ? 'Service token' : 'Or token / API key' }} <input type="password" [(ngModel)]="f.token" autocomplete="off" /></label>
    <label style="flex: 1">{{ f.kind === 'splunk' ? 'Search' : f.kind === 'elastic' ? 'Index' : 'AQL condition' }}
      <input [(ngModel)]="f.query" [placeholder]="f.kind === 'splunk' ? 'index=wineventlog' : f.kind === 'elastic' ? 'winlogbeat-*' : 'LOGSOURCETYPENAME(devicetype) ILIKE \\'%Windows%\\''" style="width: 100%" /></label>
    <label>Days <input type="number" min="1" max="90" [(ngModel)]="f.days" style="width: 70px" /></label>
    <label><input type="checkbox" [(ngModel)]="f.tls_insecure" /> Accept any certificate</label>
    <button type="button" (click)="start()">Start import</button>
  </div>
  <div class="hint" role="status" *ngIf="msg()">{{ msg() }}</div>
  <div *ngFor="let j of jobs()" class="ingest-row">
    <span>{{ j.kind }} · {{ j.url }} · {{ j.days }} days</span>
    <span>{{ j.state }}: {{ j.analysed }} Windows events analysed, {{ j.stored || 0 }} other records stored, {{ j.skipped }} skipped of {{ j.read }} read</span>
    <span *ngIf="j.error" style="color: #f87171">{{ j.error }}</span>
  </div>
</div>`,
})
export class HistoryImport implements OnInit, OnDestroy {
  private http = inject(HttpClient);
  f: any = { kind: 'splunk', url: '', username: '', password: '', token: '', query: '', days: 30, tls_insecure: false };
  jobs = signal<any[]>([]);
  msg = signal('');
  private timer: any;

  ngOnInit() {
    this.load();
    this.timer = setInterval(() => { if (this.jobs().some(j => j.state === 'running')) this.load(); }, 5000);
  }

  ngOnDestroy() { clearInterval(this.timer); }

  load() { this.http.get<any>('/api/v1/siem/history-import').subscribe({ next: r => this.jobs.set(r.jobs || []), error: () => {} }); }

  start() {
    this.msg.set('');
    this.http.post<any>('/api/v1/siem/history-import', this.f).subscribe({
      next: () => { this.f.password = ''; this.f.token = ''; this.load(); },
      error: e => this.msg.set(e?.error?.message || 'Not started'),
    });
  }
}
