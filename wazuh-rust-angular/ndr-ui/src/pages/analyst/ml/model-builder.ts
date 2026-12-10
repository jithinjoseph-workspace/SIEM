import { Component, OnInit, inject, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { HttpClient } from '@angular/common/http';

/**
 * Build your own model (ndr-engine ml/custom.rs): features, algorithm, window and threshold,
 * a preview on this client's hosts, and the hourly run (GET|PUT /api/ml/custom-models,
 * POST /api/ml/custom-models/preview; through /api/ndr).
 */
const BUILTIN: { key: string; label: string }[] = [
  { key: 'connections', label: 'Connections' }, { key: 'bytes_out', label: 'Bytes sent' }, { key: 'bytes_in', label: 'Bytes received' },
  { key: 'destinations', label: 'Distinct destinations' }, { key: 'dst_ports', label: 'Distinct ports' },
  { key: 'external_destinations', label: 'Distinct internet destinations' }, { key: 'failed_share', label: 'Share of failed connections' },
  { key: 'night_share', label: 'Share at night (23:00–05:00)' }, { key: 'dns_lookups', label: 'DNS lookups' },
  { key: 'nxdomain_share', label: 'Share of non-existent names' }, { key: 'app_protocols', label: 'Application protocols' },
  { key: 'admin_sessions', label: 'Remote admin / Windows sessions' },
];

@Component({
  selector: 'app-model-builder',
  standalone: true,
  imports: [CommonModule, FormsModule],
  templateUrl: './model-builder.html',
})
export class ModelBuilder implements OnInit {
  private http = inject(HttpClient);
  private readonly url = '/api/ndr/ml/custom-models';

  readonly builtin = BUILTIN;
  readonly aggs = [{ v: 'count', l: 'Count of events' }, { v: 'destinations', l: 'Distinct destinations' }, { v: 'ports', l: 'Distinct ports' }, { v: 'bytes_out', l: 'Bytes sent' }, { v: 'bytes_in', l: 'Bytes received' }];
  models = signal<any[]>([]);
  canEdit = signal(false);
  editing = signal<any | null>(null);
  preview = signal<any>(null);
  error = signal('');
  busy = signal(false);

  ngOnInit() { this.load(); }

  load() {
    this.http.get<any>(this.url).subscribe({
      next: r => { this.models.set(r.models || []); this.canEdit.set(!!r.can_edit); },
      error: () => this.models.set([]),
    });
  }

  add() {
    this.preview.set(null);
    this.editing.set({ name: '', enabled: false, algorithm: 'isolation', window_hours: 24, threshold: 0, min_connections: 10, create_detections: false,
      features: [{ base: 'connections', name: '' }, { base: 'external_destinations', name: '' }] });
  }
  edit(m: any) { this.preview.set(null); this.editing.set(structuredClone(m)); }

  addFeature(custom: boolean) {
    this.editing()!.features.push(custom
      ? { base: 'custom', name: '', agg: 'count', event_type: 'conn', dst_port: 0, external_only: false, failed_only: false }
      : { base: 'connections', name: '' });
  }

  label(f: any) {
    if (f.name) return f.name;
    if (f.base !== 'custom') return BUILTIN.find(b => b.key === f.base)?.label || f.base;
    const a = this.aggs.find(x => x.v === f.agg)?.l || f.agg;
    return `${a}${f.event_type ? ' in ' + f.event_type : ''}${f.dst_port ? ' to port ' + f.dst_port : ''}${f.external_only ? ' (internet)' : ''}${f.failed_only ? ' (failed)' : ''}`;
  }

  /** feature names as the server words its reasons */
  private named(m: any) {
    return { ...m, features: m.features.map((f: any) => ({ ...f, name: this.label(f) })) };
  }

  runPreview() {
    this.error.set(''); this.preview.set(null); this.busy.set(true);
    this.http.post<any>(`${this.url}/preview`, this.named(this.editing())).subscribe({
      next: r => { this.busy.set(false); if (r.status === 'ok') this.preview.set(r); else this.error.set(r.message); },
      error: e => { this.busy.set(false); this.error.set(e?.error?.message || 'The preview failed'); },
    });
  }

  private saveAll(list: any[]) {
    this.error.set('');
    this.http.put<any>(this.url, { models: list }).subscribe({
      next: r => { if (r.status === 'ok') { this.models.set(r.models); this.editing.set(null); } else this.error.set(r.message); },
      error: e => this.error.set(e?.error?.message || 'Could not save'),
    });
  }

  save() {
    const m = this.named(this.editing());
    this.saveAll([...this.models().filter(x => x.id !== m.id), m]);
  }
  remove(m: any) { if (confirm(`Delete the model "${m.name}"?`)) this.saveAll(this.models().filter(x => x.id !== m.id)); }
  toggle(m: any) { this.saveAll(this.models().map(x => x.id === m.id ? { ...x, enabled: !x.enabled } : x)); }

  when(ts: number) { return ts ? new Date(ts * 1000).toLocaleString() : 'not run yet'; }
}
