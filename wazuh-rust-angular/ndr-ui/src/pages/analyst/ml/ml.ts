import { Component, OnInit, ChangeDetectorRef } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { forkJoin, of, catchError } from 'rxjs';
import { Api } from '../../../services/api/api';
import { ModelBuilder } from './model-builder';

/** Feature names from ml/mod.rs, in plain words for the table headers. */
const LABELS: Record<string, string> = {
  connections: 'Connections', bytes_out: 'Sent', bytes_in: 'Received', destinations: 'Hosts talked to',
  dst_ports: 'Ports', external_destinations: 'External addresses', failed_share: 'Failed', night_share: 'Night',
  dns_lookups: 'DNS lookups', nxdomain_share: 'Unknown names', app_protocols: 'Protocols', admin_sessions: 'Admin sessions',
};
const RATIO = new Set(['failed_share', 'night_share', 'nxdomain_share']);
const BYTES = new Set(['bytes_out', 'bytes_in']);

@Component({
  selector: 'app-ml',
  standalone: true,
  imports: [CommonModule, FormsModule, ModelBuilder],
  templateUrl: './ml.html',
  styleUrl: './ml.css',
})
export class Ml implements OnInit {
  tab: 'hosts' | 'groups' | 'model' = 'hosts';
  loading = false;
  error = '';
  hosts: any[] = [];
  groups: any[] = [];
  runTs = 0;
  threshold = 0.62;
  model: any = null;
  needs = '';
  predictions: any[] = [];
  onlyFlagged = true;
  query = '';
  open: string | null = null;
  readonly featureKeys = Object.keys(LABELS);
  readonly labels = LABELS;

  constructor(private api: Api, private cdr: ChangeDetectorRef) {}

  ngOnInit() { this.load(); }

  load() {
    this.loading = true;
    this.error = '';
    forkJoin({
      h: this.api.getMlHosts().pipe(catchError(() => of({ status: 'error' }))),
      m: this.api.getMlModel().pipe(catchError(() => of({ status: 'error' }))),
    }).subscribe(({ h, m }: any) => {
      if (h.status === 'ok') {
        this.hosts = h.hosts ?? [];
        this.groups = h.groups ?? [];
        this.runTs = h.run_ts ?? 0;
        this.threshold = h.anomaly_threshold ?? 0.62;
      } else {
        this.error = 'Machine learning results are not available yet.';
      }
      if (m.status === 'ok') {
        this.model = m.model;
        this.needs = m.needs ?? '';
        this.predictions = m.predictions ?? [];
      }
      this.loading = false;
      this.cdr.markForCheck();
    });
  }

  flagged(h: any): boolean { return (h.reasons?.length ?? 0) > 0 && (h.anomaly >= this.threshold || h.peer_outlier); }

  get shownHosts(): any[] {
    const q = this.query.trim().toLowerCase();
    return this.hosts.filter(h => (!this.onlyFlagged || this.flagged(h)) && (!q || h.src_ip.includes(q) || h.reasons?.some((r: string) => r.toLowerCase().includes(q))));
  }

  get flaggedCount(): number { return this.hosts.filter(h => this.flagged(h)).length; }

  get weights(): { name: string; w: number }[] {
    return Object.entries(this.model?.weights ?? {}).map(([name, w]) => ({ name, w: w as number })).sort((a, b) => Math.abs(b.w) - Math.abs(a.w));
  }

  fmt(key: string, v: number): string {
    if (v == null) return '–';
    if (RATIO.has(key)) return `${Math.round(v * 100)}%`;
    if (BYTES.has(key)) {
      const u = ['B', 'KB', 'MB', 'GB', 'TB'];
      let i = 0;
      while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
      return i ? `${v.toFixed(1)} ${u[i]}` : `${Math.round(v)} B`;
    }
    return Math.round(v).toLocaleString();
  }

  when(ts: number): string { return ts ? new Date(ts * 1000).toLocaleString() : '–'; }
  pct(v: number): string { return `${Math.round((v ?? 0) * 100)}%`; }
  toggle(ip: string) { this.open = this.open === ip ? null : ip; }
}
