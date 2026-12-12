import { Component, ElementRef, OnDestroy, computed, effect, inject, input, untracked, viewChild } from '@angular/core';
import { CommonModule } from '@angular/common';
import * as d3 from 'd3';
import { LucideAngularModule, RefreshCw } from 'lucide-angular';
import { CustomChartConfig } from '../../../../services/overview-layout/overview-layout.service';
import { OverviewMetricService } from './overview-metric.service';

@Component({
  selector: 'app-custom-chart-widget',
  standalone: true,
  imports: [CommonModule, LucideAngularModule],
  template: `
    <article class="cc-card">
      <div class="cc-accent-bar"></div>
      <div class="cc-head">
        <div class="cc-title-block">
          <div class="cc-badges">
            @if (primaryMeta(); as pm) {
              <span class="cc-svc-pill" [style.border-color]="pm.color + '66'" [style.background]="pm.color + '1a'" [style.color]="pm.color">
                {{ pm.service | uppercase }}
              </span>
            }
            @if (secondaryMeta(); as sm) {
              @if (sm.service !== primaryMeta()?.service) {
                <span class="cc-svc-pill" [style.border-color]="sm.color + '66'" [style.background]="sm.color + '1a'" [style.color]="sm.color">
                  {{ sm.service | uppercase }}
                </span>
              }
            }
            <span class="cc-type-pill">{{ config().chartType | uppercase }}</span>
            @if (config().showRatioBadge && ratioText()) {
              <span class="cc-ratio-pill">
                <span class="cc-pulse"></span>
                {{ ratioText() }}
              </span>
            }
          </div>
          <h4>{{ config().title || defaultTitle() }}</h4>
          <p>{{ primaryMeta()?.label }} <span class="cc-vs">vs</span> {{ secondaryMeta()?.label }}</p>
        </div>
        <button type="button" class="cc-refresh" (click)="metrics.refresh()" title="Refresh chart data">
          <lucide-icon [name]="RefreshIcon" class="w-3.5 h-3.5"></lucide-icon>
        </button>
      </div>

      <div class="cc-stats-strip">
        <div class="cc-stat" [style.border-left-color]="primaryMeta()?.color || '#22d3ee'">
          <span class="cc-stat-lbl">{{ primaryMeta()?.label }}</span>
          <strong [style.color]="primaryMeta()?.color || '#22d3ee'">{{ primaryValue() | number }}</strong>
        </div>
        <div class="cc-stat" [style.border-left-color]="secondaryMeta()?.color || '#fb7185'">
          <span class="cc-stat-lbl">{{ secondaryMeta()?.label }}</span>
          <strong [style.color]="secondaryMeta()?.color || '#fb7185'">{{ secondaryValue() | number }}</strong>
        </div>
      </div>

      <div #chartHost class="cc-chart-host"></div>

      @if (config().chartType === 'pie') {
        <div class="cc-pie-legend">
          <span class="cc-leg-item">
            <i [style.background]="secondaryMeta()?.color || '#fb7185'"></i>
            {{ secondaryMeta()?.label }} ({{ secondaryValue() | number }})
          </span>
          <span class="cc-leg-item">
            <i [style.background]="primaryMeta()?.color || '#22d3ee'"></i>
            {{ (config().pieMode ?? 'subset') === 'subset' && primaryValue() >= secondaryValue() ? 'Remaining ' + (primaryMeta()?.label || '') : (primaryMeta()?.label || '') }}
          </span>
        </div>
      }
    </article>
  `,
  styles: [`
    :host { display: block; height: 100%; }
    .cc-card {
      position: relative;
      height: 100%;
      min-height: 280px;
      padding: 18px 20px;
      border-radius: 16px;
      overflow: hidden;
      background:
        radial-gradient(circle at 90% 8%, rgba(34, 197, 94, 0.14), transparent 45%),
        radial-gradient(circle at 8% 92%, rgba(56, 189, 248, 0.12), transparent 45%),
        linear-gradient(160deg, rgba(11, 20, 38, 0.96), rgba(3, 7, 18, 0.99));
      border: 1px solid rgba(56, 189, 248, 0.25);
      box-shadow: 0 12px 30px rgba(0, 0, 0, 0.45), inset 0 1px 0 rgba(255, 255, 255, 0.05);
      display: flex;
      flex-direction: column;
      gap: 12px;
      transition: border-color 180ms ease, box-shadow 180ms ease;
    }
    .cc-card:hover {
      border-color: rgba(34, 197, 94, 0.45);
      box-shadow: 0 16px 36px rgba(0, 0, 0, 0.55), 0 0 24px rgba(34, 197, 94, 0.08);
    }
    .cc-accent-bar {
      position: absolute;
      inset: 0 0 auto 0;
      height: 2px;
      background: linear-gradient(90deg, #22c55e, #06b6d4, #a855f7);
      opacity: 0.85;
    }
    .cc-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 10px; }
    .cc-title-block { min-width: 0; }
    .cc-badges { display: flex; align-items: center; gap: 6px; margin-bottom: 6px; flex-wrap: wrap; }
    .cc-svc-pill {
      font-family: var(--font-mono); font-size: 10px; font-weight: 800; letter-spacing: 0.06em;
      padding: 2px 7px; border-radius: 6px; border: 1px solid;
    }
    .cc-type-pill {
      font-family: var(--font-mono); font-size: 10px; font-weight: 700;
      padding: 2px 7px; border-radius: 6px;
      background: rgba(148, 163, 184, 0.12); color: #cbd5e1; border: 1px solid rgba(148, 163, 184, 0.2);
    }
    .cc-ratio-pill {
      display: inline-flex; align-items: center; gap: 5px;
      font-family: var(--font-mono); font-size: 10px; font-weight: 800;
      padding: 2px 8px; border-radius: 999px;
      background: rgba(34, 197, 94, 0.16); color: #4ade80; border: 1px solid rgba(34, 197, 94, 0.4);
    }
    .cc-pulse {
      width: 6px; height: 6px; border-radius: 999px; background: #4ade80;
      box-shadow: 0 0 8px #22c55e;
    }
    .cc-head h4 { margin: 0; font-size: 15px; font-weight: 700; color: #ffffff; letter-spacing: 0.01em; }
    .cc-head p { margin: 3px 0 0; font-family: var(--font-mono); font-size: 11px; color: #94a3b8; }
    .cc-vs { color: #38bdf8; font-weight: 700; margin: 0 3px; }
    .cc-refresh {
      padding: 7px; border-radius: 8px; border: 1px solid rgba(148, 163, 184, 0.22);
      background: rgba(15, 23, 42, 0.8); color: #94a3b8; cursor: pointer; flex-shrink: 0;
      transition: color 150ms ease, border-color 150ms ease, background 150ms ease;
    }
    .cc-refresh:hover { color: #4ade80; border-color: rgba(34, 197, 94, 0.5); background: rgba(34, 197, 94, 0.12); }
    .cc-stats-strip {
      display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px;
    }
    .cc-stat {
      display: flex; flex-direction: column; gap: 2px;
      padding: 8px 12px; border-radius: 9px;
      background: rgba(15, 23, 42, 0.72);
      border: 1px solid rgba(148, 163, 184, 0.14);
      border-left-width: 3px;
    }
    .cc-stat-lbl { font-size: 11px; color: #94a3b8; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .cc-stat strong { font-size: 17px; font-weight: 800; font-family: var(--font-mono); line-height: 1.2; }
    .cc-chart-host { flex: 1; min-height: 165px; width: 100%; position: relative; }
    .cc-pie-legend {
      display: flex; align-items: center; justify-content: center; gap: 14px; flex-wrap: wrap;
      font-size: 11px; color: #cbd5e1; padding-top: 2px;
    }
    .cc-leg-item { display: inline-flex; align-items: center; gap: 6px; }
    .cc-leg-item i { width: 9px; height: 9px; border-radius: 3px; display: inline-block; }
  `]
})
export class CustomChartWidgetComponent implements OnDestroy {
  readonly config = input.required<CustomChartConfig>();
  protected metrics = inject(OverviewMetricService);
  readonly chartHost = viewChild<ElementRef<HTMLElement>>('chartHost');
  RefreshIcon = RefreshCw;

  private resizeObserver?: ResizeObserver;
  private uid = Math.random().toString(36).slice(2, 8);

  readonly primaryMeta = computed(() => this.metrics.getMetricMeta(this.config().primaryMetric));
  readonly secondaryMeta = computed(() => this.metrics.getMetricMeta(this.config().secondaryMetric));
  readonly primaryValue = computed(() => this.metrics.getMetricValue(this.config().primaryMetric));
  readonly secondaryValue = computed(() => this.metrics.getMetricValue(this.config().secondaryMetric));

  readonly defaultTitle = computed(() => {
    const p = this.primaryMeta()?.label || 'Metric A';
    const s = this.secondaryMeta()?.label || 'Metric B';
    return `${s} vs ${p}`;
  });

  readonly ratioText = computed(() => {
    const a = this.primaryValue();
    const b = this.secondaryValue();
    if (a <= 0) return '';
    const pct = (b / a) * 100;
    const formatted = pct >= 10 ? pct.toFixed(1) : pct.toFixed(2);
    return `${formatted}% ratio`;
  });

  constructor() {
    this.metrics.ensureLoaded();

    effect(() => {
      const cfg = this.config();
      const host = this.chartHost();
      this.primaryValue();
      this.secondaryValue();
      this.metrics.getTimeSeries(cfg.primaryMetric, cfg.secondaryMetric);

      if (host?.nativeElement) {
        untracked(() => this.draw());
      }
    });

    effect(() => {
      const host = this.chartHost();
      if (typeof ResizeObserver === 'undefined') return;
      this.resizeObserver?.disconnect();
      if (host?.nativeElement) {
        this.resizeObserver = new ResizeObserver(() => this.draw());
        this.resizeObserver.observe(host.nativeElement);
      }
    });
  }

  draw(): void {
    const hostEl = this.chartHost()?.nativeElement;
    if (!hostEl) return;

    d3.select(hostEl).selectAll('*').remove();
    const width = hostEl.clientWidth || 360;
    const height = hostEl.clientHeight || 180;
    if (width <= 0 || height <= 0) return;

    const cfg = this.config();
    if (cfg.chartType === 'bar') this.drawBar(hostEl, width, height);
    else if (cfg.chartType === 'pie') this.drawPie(hostEl, width, height);
    else this.drawLine(hostEl, width, height);
  }

  private drawBar(el: HTMLElement, width: number, height: number): void {
    const pm = this.primaryMeta();
    const sm = this.secondaryMeta();
    const colA = pm?.color || '#22d3ee';
    const colB = sm?.color || '#fb7185';
    const data = [
      { id: 'a', label: pm?.label || 'Parameter A', value: this.primaryValue(), color: colA },
      { id: 'b', label: sm?.label || 'Parameter B', value: this.secondaryValue(), color: colB },
    ];

    const margin = { top: 22, right: 20, bottom: 32, left: 52 };
    const svg = d3.select(el).append('svg').attr('width', width).attr('height', height);
    const defs = svg.append('defs');

    for (const item of data) {
      const grad = defs.append('linearGradient')
        .attr('id', `barGrad_${this.uid}_${item.id}`)
        .attr('x1', '0%').attr('y1', '0%')
        .attr('x2', '0%').attr('y2', '100%');
      grad.append('stop').attr('offset', '0%').attr('stop-color', item.color).attr('stop-opacity', 0.95);
      grad.append('stop').attr('offset', '100%').attr('stop-color', item.color).attr('stop-opacity', 0.35);
    }

    const maxVal = Math.max(1, d3.max(data, (d) => d.value) || 1);
    const x = d3.scaleBand().domain(data.map((d) => d.label)).range([margin.left, width - margin.right]).padding(0.42);
    const y = d3.scaleLinear().domain([0, maxVal * 1.18]).range([height - margin.bottom, margin.top]);

    // Subtle horizontal gridlines
    svg.append('g')
      .attr('transform', `translate(${margin.left},0)`)
      .call(d3.axisLeft(y).ticks(4).tickSize(-(width - margin.left - margin.right)).tickFormat(() => ''))
      .call((g) => g.select('.domain').remove())
      .call((g) => g.selectAll('line').attr('stroke', 'rgba(148,163,184,0.1)').attr('stroke-dasharray', '3,3'));

    svg.append('g')
      .attr('transform', `translate(0,${height - margin.bottom})`)
      .call(d3.axisBottom(x))
      .call((g) => g.select('.domain').attr('stroke', 'rgba(148,163,184,0.25)'))
      .call((g) => g.selectAll('text').attr('fill', '#e2e8f0').style('font-size', '11px').style('font-weight', '600'));

    svg.append('g')
      .attr('transform', `translate(${margin.left},0)`)
      .call(d3.axisLeft(y).ticks(4).tickFormat((d) => d3.format('.2s')(d as number)))
      .call((g) => g.select('.domain').remove())
      .call((g) => g.selectAll('text').attr('fill', '#94a3b8').style('font-family', 'var(--font-mono)').style('font-size', '10px'));

    svg.selectAll('.cc-bar')
      .data(data)
      .enter()
      .append('rect')
      .attr('x', (d) => x(d.label)!)
      .attr('y', (d) => y(d.value))
      .attr('width', x.bandwidth())
      .attr('height', (d) => Math.max(3, height - margin.bottom - y(d.value)))
      .attr('rx', 8)
      .attr('fill', (d) => `url(#barGrad_${this.uid}_${d.id})`)
      .attr('stroke', (d) => d.color)
      .attr('stroke-width', 1.2);

    svg.selectAll('.cc-bar-val')
      .data(data)
      .enter()
      .append('text')
      .attr('x', (d) => x(d.label)! + x.bandwidth() / 2)
      .attr('y', (d) => y(d.value) - 7)
      .attr('text-anchor', 'middle')
      .attr('fill', '#ffffff')
      .style('font-family', 'var(--font-mono)')
      .style('font-size', '11px')
      .style('font-weight', '800')
      .text((d) => d.value.toLocaleString());
  }

  private drawPie(el: HTMLElement, width: number, height: number): void {
    const cfg = this.config();
    const pm = this.primaryMeta();
    const sm = this.secondaryMeta();
    const a = Math.max(0, this.primaryValue());
    const b = Math.max(0, this.secondaryValue());

    const isSubset = (cfg.pieMode ?? 'subset') === 'subset' && a >= b && a > 0;
    const slices = isSubset
      ? [
          { label: sm?.label || 'Triggered', value: b, color: sm?.color || '#fb7185' },
          { label: `Other ${pm?.label || 'Events'}`, value: Math.max(0, a - b), color: pm?.color || '#22d3ee' },
        ]
      : [
          { label: pm?.label || 'Parameter A', value: a, color: pm?.color || '#22d3ee' },
          { label: sm?.label || 'Parameter B', value: b, color: sm?.color || '#fb7185' },
        ];

    const total = slices.reduce((sum, s) => sum + s.value, 0);
    const radius = Math.max(46, Math.min(width, height) / 2 - 12);
    const svg = d3.select(el).append('svg').attr('width', width).attr('height', height);
    const g = svg.append('g').attr('transform', `translate(${width / 2},${height / 2})`);

    // Subtle outer glow ring
    g.append('circle')
      .attr('r', radius + 3)
      .attr('fill', 'none')
      .attr('stroke', 'rgba(56, 189, 248, 0.16)')
      .attr('stroke-width', 1.5);

    if (total === 0) {
      g.append('circle').attr('r', radius).attr('fill', 'none').attr('stroke', 'rgba(148,163,184,0.2)').attr('stroke-width', 14);
      g.append('text').attr('text-anchor', 'middle').attr('dy', '0.35em').attr('fill', '#64748b').style('font-size', '12px').text('No data yet');
      return;
    }

    const pie = d3.pie<{ label: string; value: number; color: string }>()
      .value((d) => d.value)
      .padAngle(0.03)
      .sort(null);
    const arc = d3.arc<d3.PieArcDatum<{ label: string; value: number; color: string }>>()
      .innerRadius(radius * 0.6)
      .outerRadius(radius)
      .cornerRadius(5);

    g.selectAll('path')
      .data(pie(slices))
      .enter()
      .append('path')
      .attr('d', arc)
      .attr('fill', (d) => d.data.color)
      .attr('opacity', 0.92);

    const centerPct = a > 0 ? `${((b / a) * 100).toFixed(1)}%` : '0%';
    g.append('text')
      .attr('text-anchor', 'middle')
      .attr('dy', '-0.1em')
      .attr('fill', '#ffffff')
      .style('font-family', 'var(--font-mono)')
      .style('font-size', '17px')
      .style('font-weight', '800')
      .text(centerPct);
    g.append('text')
      .attr('text-anchor', 'middle')
      .attr('dy', '1.25em')
      .attr('fill', '#94a3b8')
      .style('font-size', '10px')
      .text(isSubset ? 'Share of total' : 'B / A ratio');
  }

  private drawLine(el: HTMLElement, width: number, height: number): void {
    const cfg = this.config();
    const pm = this.primaryMeta();
    const sm = this.secondaryMeta();
    const colA = pm?.color || '#22d3ee';
    const colB = sm?.color || '#fb7185';
    const series = this.metrics.getTimeSeries(cfg.primaryMetric, cfg.secondaryMetric);
    const count = series.labels.length;
    if (count === 0) return;

    const margin = { top: 18, right: 44, bottom: 28, left: 46 };
    const svg = d3.select(el).append('svg').attr('width', width).attr('height', height);
    const defs = svg.append('defs');

    for (const [id, col] of [['a', colA], ['b', colB]] as const) {
      const grad = defs.append('linearGradient')
        .attr('id', `areaGrad_${this.uid}_${id}`)
        .attr('x1', '0%').attr('y1', '0%')
        .attr('x2', '0%').attr('y2', '100%');
      grad.append('stop').attr('offset', '0%').attr('stop-color', col).attr('stop-opacity', 0.28);
      grad.append('stop').attr('offset', '100%').attr('stop-color', col).attr('stop-opacity', 0.0);
    }

    const x = d3.scaleLinear().domain([0, Math.max(1, count - 1)]).range([margin.left, width - margin.right]);
    const maxA = Math.max(1, d3.max(series.primary) || 1);
    const maxB = Math.max(1, d3.max(series.secondary) || 1);
    const dualAxis = maxA / maxB > 5 || maxB / maxA > 5;

    const yA = d3.scaleLinear().domain([0, (dualAxis ? maxA : Math.max(maxA, maxB)) * 1.15]).range([height - margin.bottom, margin.top]);
    const yB = d3.scaleLinear().domain([0, (dualAxis ? maxB : Math.max(maxA, maxB)) * 1.15]).range([height - margin.bottom, margin.top]);

    svg.append('g')
      .attr('transform', `translate(${margin.left},0)`)
      .call(d3.axisLeft(yA).ticks(4).tickSize(-(width - margin.left - margin.right)).tickFormat(() => ''))
      .call((g) => g.select('.domain').remove())
      .call((g) => g.selectAll('line').attr('stroke', 'rgba(148,163,184,0.1)').attr('stroke-dasharray', '3,3'));

    svg.append('g')
      .attr('transform', `translate(0,${height - margin.bottom})`)
      .call(d3.axisBottom(x).ticks(Math.min(5, count)).tickFormat((i) => series.labels[Math.round(i as number)] || ''))
      .call((g) => g.select('.domain').attr('stroke', 'rgba(148,163,184,0.25)'))
      .call((g) => g.selectAll('text').attr('fill', '#94a3b8').style('font-size', '10px'));

    svg.append('g')
      .attr('transform', `translate(${margin.left},0)`)
      .call(d3.axisLeft(yA).ticks(4).tickFormat((d) => d3.format('.2s')(d as number)))
      .call((g) => g.select('.domain').remove())
      .call((g) => g.selectAll('text').attr('fill', colA).style('font-size', '10px'));

    if (dualAxis) {
      svg.append('g')
        .attr('transform', `translate(${width - margin.right},0)`)
        .call(d3.axisRight(yB).ticks(4).tickFormat((d) => d3.format('.2s')(d as number)))
        .call((g) => g.select('.domain').remove())
        .call((g) => g.selectAll('text').attr('fill', colB).style('font-size', '10px'));
    }

    const areaA = d3.area<number>().x((_, i) => x(i)).y0(height - margin.bottom).y1((d) => yA(d)).curve(d3.curveMonotoneX);
    const areaB = d3.area<number>().x((_, i) => x(i)).y0(height - margin.bottom).y1((d) => yB(d)).curve(d3.curveMonotoneX);
    const lineA = d3.line<number>().x((_, i) => x(i)).y((d) => yA(d)).curve(d3.curveMonotoneX);
    const lineB = d3.line<number>().x((_, i) => x(i)).y((d) => yB(d)).curve(d3.curveMonotoneX);

    svg.append('path').datum(series.primary).attr('fill', `url(#areaGrad_${this.uid}_a)`).attr('d', areaA);
    svg.append('path').datum(series.secondary).attr('fill', `url(#areaGrad_${this.uid}_b)`).attr('d', areaB);

    svg.append('path').datum(series.primary).attr('fill', 'none').attr('stroke', colA).attr('stroke-width', 2.4).attr('d', lineA);
    svg.append('path').datum(series.secondary).attr('fill', 'none').attr('stroke', colB).attr('stroke-width', 2.4).attr('d', lineB);
  }

  ngOnDestroy(): void {
    this.resizeObserver?.disconnect();
  }
}
