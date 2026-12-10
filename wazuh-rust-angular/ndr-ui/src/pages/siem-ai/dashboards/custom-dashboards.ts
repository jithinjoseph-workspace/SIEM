import { Component, OnDestroy, OnInit, computed, inject, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { HttpClient } from '@angular/common/http';
import { CdkDrag, CdkDragDrop, CdkDropList, moveItemInArray } from '@angular/cdk/drag-drop';

/**
 * Custom dashboards: widgets (number, top 10, timeline) over alerts, events or network events,
 * arranged by drag and drop (siem-api dashboards.rs: GET /api/v1/dashboards,
 * PUT|DELETE /api/v1/dashboards/:id, POST /api/v1/dashboards/widget-data).
 */
interface Widget {
  id?: string; title: string; kind: 'count' | 'top' | 'timeline'; source: 'alerts' | 'events' | 'network';
  field: string; hours: number; filter_field: string; filter_value: string; min_level: number; w: number; h: number;
}
interface Dashboard { id: string; name: string; owner: string; shared: boolean; widgets: Widget[]; updated?: string }
interface Data { points: { key: string; value: number }[]; previous: number | null; error?: string }

const FIELDS: Record<string, string[]> = {
  alerts: ['agent_name', 'rule_id', 'rule_level', 'rule_description', 'mitre_tactic', 'mitre_technique', 'src_ip', 'dst_ip', 'user', 'location'],
  events: ['agent_id', 'source', 'location'],
  network: ['src_ip', 'dst_ip', 'dst_port', 'event_type', 'proto', 'source', 'sensor_id'],
};
const SPAN = ['', 'md:col-span-1', 'md:col-span-2', 'md:col-span-3', 'md:col-span-4'];

@Component({
  selector: 'app-custom-dashboards',
  standalone: true,
  imports: [CommonModule, FormsModule, CdkDropList, CdkDrag],
  templateUrl: './custom-dashboards.html',
})
export class CustomDashboards implements OnInit, OnDestroy {
  private http = inject(HttpClient);
  private timer?: ReturnType<typeof setInterval>;

  readonly fields = FIELDS;
  readonly span = SPAN;
  readonly periods = [{ h: 1, l: '1 hour' }, { h: 24, l: '24 hours' }, { h: 168, l: '7 days' }, { h: 720, l: '30 days' }, { h: 2160, l: '90 days' }];

  dashboards = signal<Dashboard[]>([]);
  user = signal('');
  currentId = signal('');
  editing = signal(false);
  error = signal('');
  data = signal<Record<string, Data>>({});
  draft: Widget = this.blank();

  current = computed(() => this.dashboards().find(d => d.id === this.currentId()));
  canEdit = computed(() => !!this.current() && this.current()!.owner === this.user());

  ngOnInit() {
    this.load();
    this.timer = setInterval(() => this.refresh(), 60_000);
  }
  ngOnDestroy() { clearInterval(this.timer); }

  blank(): Widget {
    return { title: '', kind: 'top', source: 'alerts', field: 'rule_description', hours: 24, filter_field: '', filter_value: '', min_level: 0, w: 2, h: 1 };
  }

  load(select?: string) {
    this.http.get<any>('/api/v1/dashboards').subscribe({
      next: r => {
        this.dashboards.set(r.dashboards || []);
        this.user.set(r.user || '');
        const keep = select || this.currentId();
        this.currentId.set(this.dashboards().some(d => d.id === keep) ? keep : (this.dashboards()[0]?.id || ''));
        this.refresh();
      },
      error: e => this.error.set(e?.error?.message || 'Could not load dashboards'),
    });
  }

  refresh() {
    for (const w of this.current()?.widgets || []) this.fetch(w);
  }

  fetch(w: Widget) {
    this.http.post<any>('/api/v1/dashboards/widget-data', w).subscribe({
      next: r => this.data.update(d => ({ ...d, [w.id!]: { points: r.points || [], previous: r.previous } })),
      error: e => this.data.update(d => ({ ...d, [w.id!]: { points: [], previous: null, error: e?.error?.message || 'No data' } })),
    });
  }

  select(id: string) { this.currentId.set(id); this.editing.set(false); this.refresh(); }

  create() {
    const name = prompt('Name of the new dashboard');
    if (!name?.trim()) return;
    this.save({ id: 'new', name, owner: '', shared: false, widgets: [] }, true);
  }

  save(d: Dashboard, isNew = false) {
    this.error.set('');
    this.http.put<any>(`/api/v1/dashboards/${encodeURIComponent(d.id)}`, d).subscribe({
      next: r => { if (isNew) this.editing.set(true); this.load(r.dashboard.id); },
      error: e => this.error.set(e?.error?.message || 'Could not save'),
    });
  }

  update(change: (d: Dashboard) => void) {
    const d = structuredClone(this.current()!);
    change(d);
    this.save(d);
  }

  toggleShare() { this.update(d => d.shared = !d.shared); }
  periodLabel(h: number) { return this.periods.find(p => p.h === h)?.l || `${h} h`; }

  rename() {
    const name = prompt('Dashboard name', this.current()?.name);
    if (name?.trim()) this.update(d => d.name = name);
  }

  remove() {
    if (confirm(`Delete the dashboard "${this.current()?.name}"?`))
      this.http.delete(`/api/v1/dashboards/${encodeURIComponent(this.currentId())}`).subscribe({
        next: () => { this.currentId.set(''); this.load(); },
        error: e => this.error.set(e?.error?.message || 'Could not delete'),
      });
  }

  addWidget() {
    const w = { ...this.draft, title: this.draft.title.trim() || this.autoTitle(this.draft) };
    this.update(d => d.widgets.push(w));
    this.draft = this.blank();
  }

  autoTitle(w: Widget): string {
    const what = { alerts: 'Alerts', events: 'Events', network: 'Network events' }[w.source];
    return w.kind === 'count' ? what : w.kind === 'top' ? `${what} by ${w.field.replace(/_/g, ' ')}` : `${what} over time`;
  }

  sourceChanged() {
    if (!FIELDS[this.draft.source].includes(this.draft.field)) this.draft.field = FIELDS[this.draft.source][0];
    if (this.draft.filter_field && !FIELDS[this.draft.source].includes(this.draft.filter_field)) this.draft.filter_field = '';
  }

  drop(e: CdkDragDrop<Widget[]>) {
    if (e.previousIndex !== e.currentIndex) this.update(d => moveItemInArray(d.widgets, e.previousIndex, e.currentIndex));
  }
  /** keyboard alternative to dragging */
  move(i: number, by: number) {
    const j = i + by;
    if (j >= 0 && j < this.current()!.widgets.length) this.update(d => moveItemInArray(d.widgets, i, j));
  }
  resize(i: number, dw: number, dh: number) {
    this.update(d => {
      const w = d.widgets[i];
      w.w = Math.min(4, Math.max(1, w.w + dw));
      w.h = Math.min(2, Math.max(1, w.h + dh));
    });
  }
  removeWidget(i: number) { this.update(d => d.widgets.splice(i, 1)); }

  max(points: { value: number }[]) { return Math.max(1, ...points.map(p => p.value)); }
  total(w: Widget) { return this.data()[w.id!]?.points[0]?.value ?? 0; }
  change(w: Widget): string {
    const d = this.data()[w.id!];
    if (d?.previous == null) return '';
    const now = d.points[0]?.value ?? 0;
    if (!d.previous) return now ? 'new this period' : 'no change';
    const pct = Math.round((now - d.previous) / d.previous * 100);
    return `${pct > 0 ? '+' : ''}${pct}% vs previous ${this.periodLabel(w.hours)}`;
  }
}
