import { Injectable, OnDestroy, computed, inject, signal } from '@angular/core';
import { Subscription, catchError, of } from 'rxjs';
import { AuthService } from '../../../../services/auth/auth';
import { Api } from '../../../../services/api/api';
import { ChartDataService, ChartSnapshot, StatsSnapshot } from '../../../../services/chart-data/chart-data';
import { SiemOverviewService } from './siem-widget';
import { EdrOverviewService } from './edr-widget';

export type ChartMetricService = 'siem' | 'ndr' | 'edr';

export interface ChartMetricDef {
  key: string;
  label: string;
  service: ChartMetricService;
  color: string;
}

export interface ChartPreset {
  label: string;
  chartType: 'bar' | 'pie' | 'line';
  primaryMetric: string;
  secondaryMetric: string;
  pieMode: 'subset' | 'compare';
}

export const CHART_METRIC_CATALOG: ChartMetricDef[] = [
  // ── SIEM ─────────────────────────────────────────────────────────────────
  { key: 'siem.total_events', label: 'Total Log Events', service: 'siem', color: '#22d3ee' },
  { key: 'siem.total_alerts', label: 'Triggered Alerts', service: 'siem', color: '#fb7185' },
  { key: 'siem.critical_alerts', label: 'Critical Alerts (L12+)', service: 'siem', color: '#ef4444' },
  { key: 'siem.high_alerts', label: 'High Alerts (L8-11)', service: 'siem', color: '#f97316' },
  { key: 'siem.medium_alerts', label: 'Medium Alerts (L4-7)', service: 'siem', color: '#eab308' },
  { key: 'siem.active_agents', label: 'Active SIEM Agents', service: 'siem', color: '#34d399' },
  { key: 'siem.detection_rules', label: 'Detection Rules Loaded', service: 'siem', color: '#fbbf24' },

  // ── NDR ──────────────────────────────────────────────────────────────────
  { key: 'ndr.total_events', label: 'Total Network Events', service: 'ndr', color: '#22c55e' },
  { key: 'ndr.sentry_events', label: 'ProVigil Sentry Events', service: 'ndr', color: '#38bdf8' },
  { key: 'ndr.scout_events', label: 'ProVigil Scout Events', service: 'ndr', color: '#818cf8' },
  { key: 'ndr.correlation_hits', label: 'Correlation Hits', service: 'ndr', color: '#f43f5e' },
  { key: 'ndr.events_1h', label: 'Network Events (Last 1h)', service: 'ndr', color: '#10b981' },
  { key: 'ndr.hits_1h', label: 'Correlation Hits (Last 1h)', service: 'ndr', color: '#fb923c' },
  { key: 'ndr.critical_alerts', label: 'Critical NDR Alerts', service: 'ndr', color: '#dc2626' },

  // ── EDR ──────────────────────────────────────────────────────────────────
  { key: 'edr.total_endpoints', label: 'Total Endpoints', service: 'edr', color: '#a855f7' },
  { key: 'edr.online_endpoints', label: 'Online Endpoints', service: 'edr', color: '#22c55e' },
  { key: 'edr.total_vulns', label: 'Total Vulnerabilities', service: 'edr', color: '#f43f5e' },
  { key: 'edr.critical_vulns', label: 'Critical CVEs', service: 'edr', color: '#ef4444' },
  { key: 'edr.fim_events', label: 'FIM Events', service: 'edr', color: '#06b6d4' },
  { key: 'edr.active_responses', label: 'Active Response Actions', service: 'edr', color: '#10b981' },
];

const MAX_HISTORY = 20;

@Injectable({ providedIn: 'root' })
export class OverviewMetricService implements OnDestroy {
  private auth = inject(AuthService);
  private api = inject(Api);
  private chartData = inject(ChartDataService);
  private siem = inject(SiemOverviewService);
  private edr = inject(EdrOverviewService);

  private initialized = false;
  private subs: Subscription[] = [];
  private sampleTimer?: ReturnType<typeof setInterval>;

  private readonly ndrStats = signal<StatsSnapshot>({
    events_total: 0,
    hits_total: 0,
    events_1h: 0,
    hits_1h: 0,
    agent_z_events: 0,
    agent_s_events: 0,
  });
  private readonly ndrCritical = signal(0);
  private readonly ndrChart = signal<ChartSnapshot>({
    labels: [],
    data: [],
    critical: [],
    high: [],
    medium: [],
    low: [],
  });
  private readonly history = signal<{ labels: string[]; values: Record<string, number[]> }>({
    labels: [],
    values: {},
  });

  readonly availableMetrics = computed(() => {
    const hasNdr = this.auth.hasFeature('ndr');
    const hasSiem = this.auth.hasFeature('siem');
    const hasEdr = this.auth.hasFeature('edr');
    return CHART_METRIC_CATALOG.filter((m) => {
      if (m.service === 'ndr') return hasNdr;
      if (m.service === 'siem') return hasSiem;
      if (m.service === 'edr') return hasEdr;
      return false;
    });
  });

  readonly presets = computed<ChartPreset[]>(() => {
    const hasNdr = this.auth.hasFeature('ndr');
    const hasSiem = this.auth.hasFeature('siem');
    const hasEdr = this.auth.hasFeature('edr');
    const list: ChartPreset[] = [];
    if (hasSiem) {
      list.push({
        label: 'Triggered Alerts vs Total Log Events',
        chartType: 'pie',
        primaryMetric: 'siem.total_events',
        secondaryMetric: 'siem.total_alerts',
        pieMode: 'subset',
      });
    }
    if (hasNdr) {
      list.push({
        label: 'Correlation Hits vs Network Events',
        chartType: 'bar',
        primaryMetric: 'ndr.total_events',
        secondaryMetric: 'ndr.correlation_hits',
        pieMode: 'subset',
      });
      list.push({
        label: 'ProVigil Sentry vs ProVigil Scout',
        chartType: 'pie',
        primaryMetric: 'ndr.sentry_events',
        secondaryMetric: 'ndr.scout_events',
        pieMode: 'compare',
      });
    }
    if (hasEdr) {
      list.push({
        label: 'Critical CVEs vs Total Vulnerabilities',
        chartType: 'bar',
        primaryMetric: 'edr.total_vulns',
        secondaryMetric: 'edr.critical_vulns',
        pieMode: 'subset',
      });
    }
    if (hasNdr && hasSiem) {
      list.push({
        label: 'SIEM Alerts vs NDR Correlation Hits',
        chartType: 'line',
        primaryMetric: 'siem.total_alerts',
        secondaryMetric: 'ndr.correlation_hits',
        pieMode: 'compare',
      });
    }
    return list;
  });

  ensureLoaded(): void {
    if (this.initialized) return;
    this.initialized = true;

    if (this.auth.hasFeature('ndr')) {
      this.chartData.start();
      this.subs.push(
        this.chartData.stats$.subscribe((s) => {
          this.ndrStats.set(s);
          this.recordSample();
        }),
        this.chartData.chart$.subscribe((c) => this.ndrChart.set(c))
      );
      this.api
        .getNdrSeverity()
        .pipe(catchError(() => of({ critical: 0 })))
        .subscribe((d) => this.ndrCritical.set(d?.critical || 0));
    }

    if (this.auth.hasFeature('siem')) {
      this.siem.ensureLoaded();
    }

    if (this.auth.hasFeature('edr')) {
      this.edr.ensureLoaded();
    }

    this.recordSample();
    this.sampleTimer = setInterval(() => this.recordSample(), 30_000);
  }

  refresh(): void {
    if (this.auth.hasFeature('ndr')) {
      this.chartData.retry();
      this.api
        .getNdrSeverity()
        .pipe(catchError(() => of({ critical: 0 })))
        .subscribe((d) => this.ndrCritical.set(d?.critical || 0));
    }
    if (this.auth.hasFeature('siem')) this.siem.refresh();
    if (this.auth.hasFeature('edr')) this.edr.refresh();
    this.recordSample();
  }

  getMetricMeta(key: string): ChartMetricDef | undefined {
    return CHART_METRIC_CATALOG.find((m) => m.key === key);
  }

  getMetricValue(key: string): number {
    const s = this.siem.stats();
    const n = this.ndrStats();
    switch (key) {
      case 'siem.total_events': return s.total_events || 0;
      case 'siem.total_alerts': return s.total_alerts || 0;
      case 'siem.critical_alerts': return s.critical_alerts || 0;
      case 'siem.high_alerts': return s.high_alerts || 0;
      case 'siem.medium_alerts': return s.medium_alerts || 0;
      case 'siem.active_agents': return s.active_agents || 0;
      case 'siem.detection_rules': return this.siem.rules().length || 0;

      case 'ndr.total_events': return n.events_total || 0;
      case 'ndr.sentry_events': return n.agent_z_events || 0;
      case 'ndr.scout_events': return n.agent_s_events || 0;
      case 'ndr.correlation_hits': return n.hits_total || 0;
      case 'ndr.events_1h': return n.events_1h || 0;
      case 'ndr.hits_1h': return n.hits_1h || 0;
      case 'ndr.critical_alerts': return this.ndrCritical() || 0;

      case 'edr.total_endpoints': return this.edr.agents().length || 0;
      case 'edr.online_endpoints': return this.edr.onlineAgents() || 0;
      case 'edr.total_vulns': return this.edr.vulnTotal() || 0;
      case 'edr.critical_vulns': return this.edr.criticalVulns() || 0;
      case 'edr.fim_events': return this.edr.fimTotal() || 0;
      case 'edr.active_responses': return this.edr.activeResponses().length || 0;
      default: return 0;
    }
  }

  getTimeSeries(primaryKey: string, secondaryKey: string): { labels: string[]; primary: number[]; secondary: number[] } {
    const ndr = this.ndrChart();
    const isNdrPrimary = primaryKey === 'ndr.total_events' || primaryKey === 'ndr.critical_alerts';
    const isNdrSecondary = secondaryKey === 'ndr.total_events' || secondaryKey === 'ndr.critical_alerts';

    if (ndr.labels.length >= 2 && isNdrPrimary && isNdrSecondary) {
      return {
        labels: ndr.labels,
        primary: primaryKey === 'ndr.total_events' ? ndr.data : ndr.critical,
        secondary: secondaryKey === 'ndr.total_events' ? ndr.data : ndr.critical,
      };
    }

    const hist = this.history();
    if (hist.labels.length >= 2) {
      return {
        labels: hist.labels,
        primary: hist.values[primaryKey] || [],
        secondary: hist.values[secondaryKey] || [],
      };
    }

    // Seed a minimal 2-point baseline on first paint so line charts render immediately
    const nowLabel = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    const pVal = this.getMetricValue(primaryKey);
    const sVal = this.getMetricValue(secondaryKey);
    return {
      labels: ['Start', nowLabel],
      primary: [pVal, pVal],
      secondary: [sVal, sVal],
    };
  }

  private recordSample(): void {
    const label = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    this.history.update((prev) => {
      const nextLabels = [...prev.labels, label].slice(-MAX_HISTORY);
      const nextValues: Record<string, number[]> = {};
      for (const m of CHART_METRIC_CATALOG) {
        const arr = prev.values[m.key] ? [...prev.values[m.key]] : [];
        arr.push(this.getMetricValue(m.key));
        nextValues[m.key] = arr.slice(-MAX_HISTORY);
      }
      return { labels: nextLabels, values: nextValues };
    });
  }

  ngOnDestroy(): void {
    if (this.sampleTimer) clearInterval(this.sampleTimer);
    this.subs.forEach((s) => s.unsubscribe());
  }
}
