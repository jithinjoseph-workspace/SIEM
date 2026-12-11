import { Component, OnInit, OnDestroy, inject, input, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { HttpClient } from '@angular/common/http';
import { LucideAngularModule, RefreshCw } from 'lucide-angular';
import { CustomQueryConfig } from '../../../../services/overview-layout/overview-layout.service';

interface QueryData {
  points: { key: string; value: number }[];
  previous: number | null;
  error?: string;
}

@Component({
  selector: 'app-custom-query-widget',
  standalone: true,
  imports: [CommonModule, LucideAngularModule],
  template: `
    <article class="cq-card">
      <div class="cq-head">
        <div>
          <h4>{{ config().title || 'Custom Query' }}</h4>
          <p>{{ config().source | uppercase }} · {{ config().kind }} · {{ periodLabel(config().hours) }}</p>
        </div>
        <button type="button" class="cq-refresh" (click)="fetch()" title="Refresh widget data">
          <lucide-icon [name]="RefreshIcon" class="w-3.5 h-3.5"></lucide-icon>
        </button>
      </div>

      @if (loading()) {
        <div class="cq-state">Loading query...</div>
      } @else if (data()?.error) {
        <div class="cq-state error">{{ data()?.error }}</div>
      } @else if (data(); as res) {
        @if (config().kind === 'count') {
          <div class="cq-count-wrap">
            <div class="cq-count">{{ total(res) | number }}</div>
            @if (deltaText(res); as delta) {
              <div class="cq-delta">{{ delta }}</div>
            }
          </div>
        } @else if (config().kind === 'top') {
          <ul class="cq-top-list">
            @for (p of res.points; track p.key) {
              <li>
                <div class="cq-bar-bg">
                  <div class="cq-bar-fill" [style.width.%]="(p.value / maxVal(res.points)) * 100"></div>
                  <span class="cq-bar-label" [title]="p.key">{{ p.key }}</span>
                </div>
                <span class="cq-bar-val">{{ p.value | number }}</span>
              </li>
            } @empty {
              <li class="cq-empty">No matching records in this period.</li>
            }
          </ul>
        } @else {
          <div class="cq-timeline">
            @for (p of res.points; track p.key) {
              <div class="cq-tl-bar" [style.height.%]="(p.value / maxVal(res.points)) * 100" [title]="p.key + ': ' + p.value"></div>
            } @empty {
              <div class="cq-empty">No timeline points in this period.</div>
            }
          </div>
        }
      }
    </article>
  `,
  styles: [`
    :host { display: block; height: 100%; }
    .cq-card {
      height: 100%;
      min-height: 170px;
      padding: 18px 20px;
      border-radius: 14px;
      background: linear-gradient(155deg, rgba(15, 23, 42, 0.9), rgba(2, 6, 23, 0.96));
      border: 1px solid rgba(56, 189, 248, 0.22);
      display: flex;
      flex-direction: column;
      gap: 12px;
    }
    .cq-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 10px; }
    .cq-head h4 { margin: 0; font-size: 14px; font-weight: 700; color: #f8fafc; }
    .cq-head p { margin: 3px 0 0; font-family: var(--font-mono); font-size: 11px; color: #7a9aaa; }
    .cq-refresh {
      padding: 6px; border-radius: 7px; border: 1px solid rgba(148, 163, 184, 0.2);
      background: rgba(15, 23, 42, 0.7); color: #94a3b8; cursor: pointer;
    }
    .cq-refresh:hover { color: #38bdf8; border-color: rgba(56, 189, 248, 0.4); }
    .cq-state { flex: 1; display: grid; place-items: center; font-size: 12px; color: #94a3b8; font-family: var(--font-mono); }
    .cq-state.error { color: #fda4af; }
    .cq-count-wrap { flex: 1; display: flex; flex-direction: column; justify-content: center; }
    .cq-count { font-size: 36px; font-weight: 800; color: #f8fafc; font-family: var(--font-mono); }
    .cq-delta { font-size: 12px; color: #7a9aaa; margin-top: 4px; font-family: var(--font-mono); }
    .cq-top-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 6px; overflow-y: auto; }
    .cq-top-list li { display: grid; grid-template-columns: 1fr auto; align-items: center; gap: 8px; font-size: 12px; }
    .cq-bar-bg { position: relative; height: 22px; border-radius: 5px; background: rgba(30, 41, 59, 0.7); overflow: hidden; }
    .cq-bar-fill { position: absolute; inset: 0 auto 0 0; background: rgba(6, 182, 212, 0.45); }
    .cq-bar-label { position: relative; display: block; padding: 0 8px; line-height: 22px; color: #e2e8f0; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .cq-bar-val { font-family: var(--font-mono); color: #cbd5e1; font-size: 11px; }
    .cq-timeline { flex: 1; min-height: 90px; display: flex; align-items: flex-end; gap: 2px; }
    .cq-tl-bar { flex: 1; min-height: 2px; border-radius: 2px 2px 0 0; background: rgba(6, 182, 212, 0.75); }
    .cq-tl-bar:hover { background: #22d3ee; }
    .cq-empty { color: #64748b; font-size: 12px; font-family: var(--font-mono); }
  `]
})
export class CustomQueryWidgetComponent implements OnInit, OnDestroy {
  readonly config = input.required<CustomQueryConfig>();
  private http = inject(HttpClient);
  private timer?: ReturnType<typeof setInterval>;

  RefreshIcon = RefreshCw;
  loading = signal(true);
  data = signal<QueryData | null>(null);

  ngOnInit(): void {
    this.fetch();
    this.timer = setInterval(() => this.fetch(), 60_000);
  }

  ngOnDestroy(): void {
    if (this.timer) clearInterval(this.timer);
  }

  fetch(): void {
    this.loading.set(true);
    this.http.post<any>('/api/v1/dashboards/widget-data', this.config()).subscribe({
      next: (r) => {
        this.data.set({ points: r?.points || [], previous: r?.previous ?? null });
        this.loading.set(false);
      },
      error: (e) => {
        this.data.set({ points: [], previous: null, error: e?.error?.message || 'Unable to load query data' });
        this.loading.set(false);
      },
    });
  }

  total(res: QueryData): number {
    return res.points.reduce((sum, p) => sum + (p.value || 0), 0);
  }

  maxVal(pts: { value: number }[]): number {
    return Math.max(1, ...pts.map((p) => p.value || 0));
  }

  deltaText(res: QueryData): string {
    if (res.previous === null || res.previous === undefined) return '';
    const cur = this.total(res);
    if (res.previous === 0) return cur > 0 ? 'Up from 0 in prior period' : 'No change';
    const pct = Math.round(((cur - res.previous) / res.previous) * 100);
    return `${pct >= 0 ? '+' : ''}${pct}% vs previous ${this.periodLabel(this.config().hours)}`;
  }

  periodLabel(hours: number): string {
    if (hours === 1) return '1h';
    if (hours === 24) return '24h';
    if (hours === 168) return '7d';
    if (hours === 720) return '30d';
    if (hours === 2160) return '90d';
    return `${hours}h`;
  }
}
