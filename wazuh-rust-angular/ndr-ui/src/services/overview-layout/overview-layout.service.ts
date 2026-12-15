import { Injectable, computed, inject, signal } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { AuthService } from '../auth/auth';

export type ServiceModule = 'ndr' | 'siem' | 'edr' | 'xdr';

export type OverviewTemplateId =
  | 'ndr-only'
  | 'siem-only'
  | 'edr-only'
  | 'ndr-siem'
  | 'ndr-edr'
  | 'siem-edr'
  | 'ndr-siem-edr';

export type OverviewWidgetKey =
  // NDR
  | 'ndr.status-strip'
  | 'ndr.threat-prediction'
  | 'ndr.kpi-total-events'
  | 'ndr.kpi-correlation-hits'
  | 'ndr.kpi-critical-alerts'
  | 'ndr.kpi-severity-bars'
  | 'ndr.threat-map'
  | 'ndr.network-topology'
  | 'ndr.live-event-stream'
  | 'ndr.top-src-ips'
  | 'ndr.agent-telemetry'
  | 'ndr.severity-donut'
  | 'ndr.top-dst-ips'
  | 'ndr.protocol-pie'
  | 'ndr.network-posture'
  // SIEM
  | 'siem.kpi-log-events'
  | 'siem.kpi-triggered-alerts'
  | 'siem.kpi-active-agents'
  | 'siem.kpi-detection-rules'
  | 'siem.cyber-globe'
  | 'siem.severity-breakdown'
  | 'siem.mitre-matrix'
  | 'siem.recent-alerts'
  // EDR
  | 'edr.endpoint-fleet'
  | 'edr.vulnerability-summary'
  | 'edr.fim-events'
  | 'edr.active-response-status'
  // Custom Ad-Hoc Query & Chart Widgets
  | 'custom.query'
  | 'custom.chart';

export interface CustomQueryConfig {
  title: string;
  kind: 'count' | 'top' | 'timeline';
  source: 'alerts' | 'events' | 'network';
  field: string;
  hours: number;
  filter_field: string;
  filter_value: string;
  min_level: number;
}

export interface CustomChartConfig {
  title: string;
  chartType: 'bar' | 'pie' | 'line';
  primaryMetric: string;
  secondaryMetric: string;
  pieMode?: 'subset' | 'compare';
  showRatioBadge: boolean;
}

export interface WidgetDefinition {
  key: OverviewWidgetKey;
  title: string;
  description: string;
  service: ServiceModule;
  category: 'Status' | 'KPI' | 'Visualization' | 'Table & List' | 'Custom';
  defaultColSpan: number;
  defaultRowSpan: 1 | 2 | 3;
  minColSpan: number;
  maxColSpan: number;
}

export interface OverviewWidgetInstance {
  instanceId: string;
  widgetKey: OverviewWidgetKey;
  colSpan: number;
  rowSpan: 1 | 2 | 3;
  customQueryConfig?: CustomQueryConfig;
  chartConfig?: CustomChartConfig;
}

export interface OverviewSectionConfig {
  id: string;
  title: string;
  service: ServiceModule;
  visible: boolean;
  collapsed: boolean;
  widgets: OverviewWidgetInstance[];
}

export interface OverviewLayoutConfig {
  version: number;
  templateId: OverviewTemplateId | 'custom';
  sections: OverviewSectionConfig[];
  updatedAt?: string;
}

export interface OverviewTemplateMeta {
  id: OverviewTemplateId;
  name: string;
  description: string;
  category: 'single' | 'combined';
  requiredServices: ServiceModule[];
  accent: string;
  previewBlocks: number[];
}

export const OVERVIEW_WIDGET_REGISTRY: Record<OverviewWidgetKey, WidgetDefinition> = {
  // ── NDR ──────────────────────────────────────────────────────────────────
  'ndr.status-strip': {
    key: 'ndr.status-strip',
    title: 'WebSocket Telemetry Strip',
    description: 'Live WebSocket connection status, refresh interval, and hourly event rate.',
    service: 'ndr',
    category: 'Status',
    defaultColSpan: 12,
    defaultRowSpan: 1,
    minColSpan: 6,
    maxColSpan: 12,
  },
  'ndr.threat-prediction': {
    key: 'ndr.threat-prediction',
    title: 'AI Threat Prediction Banner',
    description: 'ARIA predictive forecast banner when emerging attack patterns are detected.',
    service: 'ndr',
    category: 'Status',
    defaultColSpan: 12,
    defaultRowSpan: 1,
    minColSpan: 6,
    maxColSpan: 12,
  },
  'ndr.kpi-total-events': {
    key: 'ndr.kpi-total-events',
    title: 'Total Network Events',
    description: 'Total NDR events ingested across ProVigil Sentry and ProVigil Scout with hourly delta.',
    service: 'ndr',
    category: 'KPI',
    defaultColSpan: 3,
    defaultRowSpan: 1,
    minColSpan: 3,
    maxColSpan: 6,
  },
  'ndr.kpi-correlation-hits': {
    key: 'ndr.kpi-correlation-hits',
    title: 'Correlation Hits',
    description: 'Total correlated network detections with hourly trend.',
    service: 'ndr',
    category: 'KPI',
    defaultColSpan: 3,
    defaultRowSpan: 1,
    minColSpan: 3,
    maxColSpan: 6,
  },
  'ndr.kpi-critical-alerts': {
    key: 'ndr.kpi-critical-alerts',
    title: 'Critical NDR Alerts',
    description: 'Active critical network alerts with High and Medium breakdown.',
    service: 'ndr',
    category: 'KPI',
    defaultColSpan: 3,
    defaultRowSpan: 1,
    minColSpan: 3,
    maxColSpan: 6,
  },
  'ndr.kpi-severity-bars': {
    key: 'ndr.kpi-severity-bars',
    title: 'NDR Severity Bars',
    description: 'Quick severity breakdown across Critical, High, Medium, and Low.',
    service: 'ndr',
    category: 'KPI',
    defaultColSpan: 3,
    defaultRowSpan: 1,
    minColSpan: 3,
    maxColSpan: 6,
  },
  'ndr.threat-map': {
    key: 'ndr.threat-map',
    title: 'Global Threat Map',
    description: 'Interactive threat geo-map preview linking to full Threat Map.',
    service: 'ndr',
    category: 'Visualization',
    defaultColSpan: 6,
    defaultRowSpan: 2,
    minColSpan: 4,
    maxColSpan: 12,
  },
  'ndr.network-topology': {
    key: 'ndr.network-topology',
    title: 'Network Topology',
    description: 'Live network topology preview linking to full Network Map.',
    service: 'ndr',
    category: 'Visualization',
    defaultColSpan: 6,
    defaultRowSpan: 2,
    minColSpan: 4,
    maxColSpan: 12,
  },
  'ndr.live-event-stream': {
    key: 'ndr.live-event-stream',
    title: 'Live Event Stream',
    description: 'D3 multi-series timeline of network event volume over the active window.',
    service: 'ndr',
    category: 'Visualization',
    defaultColSpan: 8,
    defaultRowSpan: 2,
    minColSpan: 4,
    maxColSpan: 12,
  },
  'ndr.top-src-ips': {
    key: 'ndr.top-src-ips',
    title: 'Top Source IPs',
    description: 'Highest observed source IP addresses ranked by event volume.',
    service: 'ndr',
    category: 'Table & List',
    defaultColSpan: 4,
    defaultRowSpan: 1,
    minColSpan: 3,
    maxColSpan: 8,
  },
  'ndr.agent-telemetry': {
    key: 'ndr.agent-telemetry',
    title: 'Agent Telemetry',
    description: 'ProVigil Sentry / ProVigil Scout event split and NDR engine health indicators.',
    service: 'ndr',
    category: 'Status',
    defaultColSpan: 4,
    defaultRowSpan: 2,
    minColSpan: 3,
    maxColSpan: 8,
  },
  'ndr.severity-donut': {
    key: 'ndr.severity-donut',
    title: 'Severity Distribution Donut',
    description: 'D3 donut chart breaking down detections by criticality.',
    service: 'ndr',
    category: 'Visualization',
    defaultColSpan: 4,
    defaultRowSpan: 2,
    minColSpan: 3,
    maxColSpan: 6,
  },
  'ndr.top-dst-ips': {
    key: 'ndr.top-dst-ips',
    title: 'Top Destination IPs',
    description: 'D3 horizontal bar chart of highest observed destination IPs.',
    service: 'ndr',
    category: 'Visualization',
    defaultColSpan: 4,
    defaultRowSpan: 2,
    minColSpan: 3,
    maxColSpan: 6,
  },
  'ndr.protocol-pie': {
    key: 'ndr.protocol-pie',
    title: 'Traffic by Protocol',
    description: 'D3 chart of top application-layer network protocols.',
    service: 'ndr',
    category: 'Visualization',
    defaultColSpan: 6,
    defaultRowSpan: 2,
    minColSpan: 3,
    maxColSpan: 6,
  },
  'ndr.network-posture': {
    key: 'ndr.network-posture',
    title: 'Network Posture KPIs',
    description: 'Detection rate, hourly events, correlation hits, and active alert ratio.',
    service: 'ndr',
    category: 'KPI',
    defaultColSpan: 6,
    defaultRowSpan: 2,
    minColSpan: 3,
    maxColSpan: 6,
  },

  // ── SIEM ─────────────────────────────────────────────────────────────────
  'siem.kpi-log-events': {
    key: 'siem.kpi-log-events',
    title: 'Total Log Events',
    description: 'High-throughput SIEM log ingest counter across endpoints and sources.',
    service: 'siem',
    category: 'KPI',
    defaultColSpan: 3,
    defaultRowSpan: 1,
    minColSpan: 3,
    maxColSpan: 6,
  },
  'siem.kpi-triggered-alerts': {
    key: 'siem.kpi-triggered-alerts',
    title: 'Triggered SIEM Alerts',
    description: 'Total SIEM rule alerts with L12+ critical count badge.',
    service: 'siem',
    category: 'KPI',
    defaultColSpan: 3,
    defaultRowSpan: 1,
    minColSpan: 3,
    maxColSpan: 6,
  },
  'siem.kpi-active-agents': {
    key: 'siem.kpi-active-agents',
    title: 'Active Agent Fleet',
    description: 'Reporting cross-platform endpoint agents out of total enrolled.',
    service: 'siem',
    category: 'KPI',
    defaultColSpan: 3,
    defaultRowSpan: 1,
    minColSpan: 3,
    maxColSpan: 6,
  },
  'siem.kpi-detection-rules': {
    key: 'siem.kpi-detection-rules',
    title: 'Detection Rules Loaded',
    description: 'Active ProVigil & Sigma correlation rules count.',
    service: 'siem',
    category: 'KPI',
    defaultColSpan: 3,
    defaultRowSpan: 1,
    minColSpan: 3,
    maxColSpan: 6,
  },
  'siem.cyber-globe': {
    key: 'siem.cyber-globe',
    title: '3D Cyber Threat Globe',
    description: 'Interactive 3D global threat matrix and endpoint inspection globe.',
    service: 'siem',
    category: 'Visualization',
    defaultColSpan: 12,
    defaultRowSpan: 3,
    minColSpan: 6,
    maxColSpan: 12,
  },
  'siem.severity-breakdown': {
    key: 'siem.severity-breakdown',
    title: 'Threat Severity Breakdown (L1-L15)',
    description: 'ProVigil L1–L15 alert distribution bars across Critical, High, Medium, and Low.',
    service: 'siem',
    category: 'Visualization',
    defaultColSpan: 6,
    defaultRowSpan: 2,
    minColSpan: 4,
    maxColSpan: 12,
  },
  'siem.mitre-matrix': {
    key: 'siem.mitre-matrix',
    title: 'MITRE ATT&CK Quick Glance',
    description: 'Observed tactics and techniques across Credential Access, Persistence, Execution, Impact.',
    service: 'siem',
    category: 'Visualization',
    defaultColSpan: 6,
    defaultRowSpan: 2,
    minColSpan: 4,
    maxColSpan: 12,
  },
  'siem.recent-alerts': {
    key: 'siem.recent-alerts',
    title: 'Recent High-Priority Threats',
    description: 'Live table of newest high-level SIEM alerts with quick link to full stream.',
    service: 'siem',
    category: 'Table & List',
    defaultColSpan: 12,
    defaultRowSpan: 2,
    minColSpan: 6,
    maxColSpan: 12,
  },

  // ── EDR ──────────────────────────────────────────────────────────────────
  'edr.endpoint-fleet': {
    key: 'edr.endpoint-fleet',
    title: 'EDR Endpoint Fleet',
    description: 'Online, offline, and disconnected endpoint agents across OS platforms.',
    service: 'edr',
    category: 'KPI',
    defaultColSpan: 3,
    defaultRowSpan: 1,
    minColSpan: 3,
    maxColSpan: 6,
  },
  'edr.vulnerability-summary': {
    key: 'edr.vulnerability-summary',
    title: 'Endpoint Vulnerabilities',
    description: 'Critical & High CVE detections across monitored endpoints.',
    service: 'edr',
    category: 'KPI',
    defaultColSpan: 3,
    defaultRowSpan: 1,
    minColSpan: 3,
    maxColSpan: 6,
  },
  'edr.fim-events': {
    key: 'edr.fim-events',
    title: 'File Integrity Monitoring',
    description: 'Recent file creation, modification, and deletion events on endpoints.',
    service: 'edr',
    category: 'KPI',
    defaultColSpan: 3,
    defaultRowSpan: 1,
    minColSpan: 3,
    maxColSpan: 6,
  },
  'edr.active-response-status': {
    key: 'edr.active-response-status',
    title: 'Active Response & Containment',
    description: 'Recent automated or manual IP blocks and endpoint containment actions.',
    service: 'edr',
    category: 'KPI',
    defaultColSpan: 3,
    defaultRowSpan: 1,
    minColSpan: 3,
    maxColSpan: 6,
  },

  // ── CUSTOM ───────────────────────────────────────────────────────────────
  'custom.query': {
    key: 'custom.query',
    title: 'Custom Query Widget',
    description: 'Ad-hoc Count, Top 10, or Timeline widget over Alerts, Events, or Network logs.',
    service: 'xdr',
    category: 'Custom',
    defaultColSpan: 4,
    defaultRowSpan: 2,
    minColSpan: 3,
    maxColSpan: 12,
  },
  'custom.chart': {
    key: 'custom.chart',
    title: 'Custom Comparison Chart',
    description: 'Dual-parameter Bar, Pie, or Line chart comparing NDR, SIEM, or EDR metrics.',
    service: 'xdr',
    category: 'Custom',
    defaultColSpan: 6,
    defaultRowSpan: 2,
    minColSpan: 4,
    maxColSpan: 12,
  },
};

export const OVERVIEW_TEMPLATES: OverviewTemplateMeta[] = [
  // Single-Service Templates
  {
    id: 'ndr-only',
    name: 'NDR Only',
    description: 'Full network detection & response telemetry, maps, live stream, and protocol analytics.',
    category: 'single',
    requiredServices: ['ndr'],
    accent: '#22c55e',
    previewBlocks: [3, 3, 3, 3, 6, 6, 8, 4],
  },
  {
    id: 'siem-only',
    name: 'SIEM Only',
    description: 'Log ingest KPIs, 3D Cyber Threat Globe, L1–L15 severity, MITRE ATT&CK, and live threat table.',
    category: 'single',
    requiredServices: ['siem'],
    accent: '#06b6d4',
    previewBlocks: [3, 3, 3, 3, 12, 6, 6],
  },
  {
    id: 'edr-only',
    name: 'EDR Only',
    description: 'Endpoint fleet health, CVE vulnerabilities, File Integrity Monitoring, and active response.',
    category: 'single',
    requiredServices: ['edr'],
    accent: '#a855f7',
    previewBlocks: [3, 3, 3, 3, 12],
  },
  // Combined-Service Templates
  {
    id: 'ndr-siem',
    name: 'NDR + SIEM',
    description: 'Unified Network (NDR) and Endpoint/Log (SIEM) SOC overview.',
    category: 'combined',
    requiredServices: ['ndr', 'siem'],
    accent: '#10b981',
    previewBlocks: [3, 3, 3, 3, 6, 6, 12],
  },
  {
    id: 'ndr-edr',
    name: 'NDR + EDR',
    description: 'Network telemetry paired with endpoint fleet, vulnerabilities, FIM, and containment.',
    category: 'combined',
    requiredServices: ['ndr', 'edr'],
    accent: '#38bdf8',
    previewBlocks: [3, 3, 3, 3, 6, 6, 3, 3, 3, 3],
  },
  {
    id: 'siem-edr',
    name: 'SIEM + EDR',
    description: 'Log correlation & MITRE mapping combined with endpoint vulnerability & FIM posture.',
    category: 'combined',
    requiredServices: ['siem', 'edr'],
    accent: '#818cf8',
    previewBlocks: [3, 3, 3, 3, 6, 6, 3, 3, 3, 3],
  },
  {
    id: 'ndr-siem-edr',
    name: 'NDR + SIEM + EDR (Full XDR)',
    description: 'Complete cross-domain SOC command center across Network, Logs, and Endpoints.',
    category: 'combined',
    requiredServices: ['ndr', 'siem', 'edr'],
    accent: '#f59e0b',
    previewBlocks: [3, 3, 3, 3, 6, 6, 3, 3, 3, 3],
  },
];

const STORAGE_PREFIX = 'provigil_overview_layout_v1';

let uidSeq = 0;
function nextInstanceId(prefix = 'w'): string {
  uidSeq += 1;
  return `${prefix}_${Date.now().toString(36)}_${uidSeq}`;
}

function makeWidget(key: OverviewWidgetKey, colSpan?: number, rowSpan?: 1 | 2 | 3): OverviewWidgetInstance {
  const def = OVERVIEW_WIDGET_REGISTRY[key];
  return {
    instanceId: nextInstanceId(key.replace('.', '_')),
    widgetKey: key,
    colSpan: colSpan ?? def.defaultColSpan,
    rowSpan: rowSpan ?? def.defaultRowSpan,
  };
}

function buildNdrSection(): OverviewSectionConfig {
  return {
    id: 'ndr-core',
    title: 'NDR · Network',
    service: 'ndr',
    visible: true,
    collapsed: false,
    widgets: [
      makeWidget('ndr.status-strip', 12, 1),
      makeWidget('ndr.threat-prediction', 12, 1),
      makeWidget('ndr.kpi-total-events', 3, 1),
      makeWidget('ndr.kpi-correlation-hits', 3, 1),
      makeWidget('ndr.kpi-critical-alerts', 3, 1),
      makeWidget('ndr.kpi-severity-bars', 3, 1),
      makeWidget('ndr.threat-map', 6, 2),
      makeWidget('ndr.network-topology', 6, 2),
      makeWidget('ndr.live-event-stream', 8, 2),
      makeWidget('ndr.top-src-ips', 4, 2),
      makeWidget('ndr.agent-telemetry', 4, 2),
      makeWidget('ndr.severity-donut', 4, 2),
      makeWidget('ndr.top-dst-ips', 4, 2),
      makeWidget('ndr.protocol-pie', 6, 2),
      makeWidget('ndr.network-posture', 6, 2),
    ],
  };
}

function buildSiemSection(): OverviewSectionConfig {
  return {
    id: 'siem-core',
    title: 'SIEM · Endpoints & Logs',
    service: 'siem',
    visible: true,
    collapsed: false,
    widgets: [
      makeWidget('siem.kpi-log-events', 3, 1),
      makeWidget('siem.kpi-triggered-alerts', 3, 1),
      makeWidget('siem.kpi-active-agents', 3, 1),
      makeWidget('siem.kpi-detection-rules', 3, 1),
      makeWidget('siem.cyber-globe', 12, 3),
      makeWidget('siem.severity-breakdown', 6, 2),
      makeWidget('siem.mitre-matrix', 6, 2),
      makeWidget('siem.recent-alerts', 12, 2),
    ],
  };
}

function buildEdrSection(): OverviewSectionConfig {
  return {
    id: 'edr-core',
    title: 'EDR · Endpoint Protection',
    service: 'edr',
    visible: true,
    collapsed: false,
    widgets: [
      makeWidget('edr.endpoint-fleet', 3, 1),
      makeWidget('edr.vulnerability-summary', 3, 1),
      makeWidget('edr.fim-events', 3, 1),
      makeWidget('edr.active-response-status', 3, 1),
    ],
  };
}

export function createTemplateLayout(templateId: OverviewTemplateId): OverviewLayoutConfig {
  const sections: OverviewSectionConfig[] = [];
  if (templateId === 'ndr-only' || templateId === 'ndr-siem' || templateId === 'ndr-edr' || templateId === 'ndr-siem-edr') {
    sections.push(buildNdrSection());
  }
  if (templateId === 'siem-only' || templateId === 'ndr-siem' || templateId === 'siem-edr' || templateId === 'ndr-siem-edr') {
    sections.push(buildSiemSection());
  }
  if (templateId === 'edr-only' || templateId === 'ndr-edr' || templateId === 'siem-edr' || templateId === 'ndr-siem-edr') {
    sections.push(buildEdrSection());
  }
  return {
    version: 1,
    templateId,
    sections,
    updatedAt: new Date().toISOString(),
  };
}

@Injectable({ providedIn: 'root' })
export class OverviewLayoutService {
  private auth = inject(AuthService);
  private http = inject(HttpClient, { optional: true });

  private readonly _layout = signal<OverviewLayoutConfig>(this.loadInitialLayout());
  private readonly _draft = signal<OverviewLayoutConfig | null>(null);
  private readonly _isEditMode = signal<boolean>(false);

  constructor() {
    this.syncFromServer();
  }

  readonly layout = this._layout.asReadonly();
  readonly draft = this._draft.asReadonly();
  readonly isEditMode = this._isEditMode.asReadonly();

  /** Active layout rendered on the Overview: draft while editing, saved layout otherwise. */
  readonly activeLayout = computed(() =>
    this._isEditMode() && this._draft() ? this._draft()! : this._layout()
  );

  readonly hasUnsavedChanges = computed(() => {
    if (!this._isEditMode() || !this._draft()) return false;
    return JSON.stringify(this._draft()) !== JSON.stringify(this._layout());
  });

  readonly availableWidgets = computed(() => {
    const hasNdr = this.auth.hasFeature('ndr');
    const hasSiem = this.auth.hasFeature('siem');
    const hasEdr = this.auth.hasFeature('edr');
    return Object.values(OVERVIEW_WIDGET_REGISTRY).filter((w) => {
      if (w.service === 'ndr') return hasNdr;
      if (w.service === 'siem') return hasSiem;
      if (w.service === 'edr') return hasEdr;
      return true;
    });
  });

  isTemplateLicensed(template: OverviewTemplateMeta): boolean {
    return template.requiredServices.every((s) => {
      if (s === 'ndr') return this.auth.hasFeature('ndr');
      if (s === 'siem') return this.auth.hasFeature('siem');
      if (s === 'edr') return this.auth.hasFeature('edr');
      return true;
    });
  }

  getRecommendedTemplateId(): OverviewTemplateId {
    const ndr = this.auth.hasFeature('ndr') && this.auth.hasPermission('dashboard');
    const siem = this.auth.hasFeature('siem') && this.auth.hasPermission('siem-dashboard');
    const edr = this.auth.hasFeature('edr');
    if (ndr && siem && edr) return 'ndr-siem-edr';
    if (ndr && siem) return 'ndr-siem';
    if (ndr && edr) return 'ndr-edr';
    if (siem && edr) return 'siem-edr';
    if (ndr) return 'ndr-only';
    if (siem) return 'siem-only';
    if (edr) return 'edr-only';
    return 'ndr-only';
  }

  private getStorageKey(): string {
    const user = this.auth.getUser() || {};
    const tenantId = user.tenant_id || user.tenant || 'default';
    const username = user.username || user.id || 'analyst';
    return `${STORAGE_PREFIX}_${tenantId}_${username}`;
  }

  private loadInitialLayout(): OverviewLayoutConfig {
    try {
      const raw = localStorage.getItem(this.getStorageKey());
      if (raw) {
        const parsed = JSON.parse(raw) as OverviewLayoutConfig;
        if (parsed?.version === 1 && Array.isArray(parsed.sections)) {
          return this.filterLicensedSections(parsed);
        }
      }
    } catch {
      // Fallback to recommended default
    }
    return createTemplateLayout(this.getRecommendedTemplateId());
  }

  private filterLicensedSections(config: OverviewLayoutConfig): OverviewLayoutConfig {
    const hasNdr = this.auth.hasFeature('ndr');
    const hasSiem = this.auth.hasFeature('siem');
    const hasEdr = this.auth.hasFeature('edr');
    const sections = config.sections
      .filter((sec) => {
        if (sec.service === 'ndr') return hasNdr;
        if (sec.service === 'siem') return hasSiem;
        if (sec.service === 'edr') return hasEdr;
        return true;
      })
      .map((sec) => {
        if (sec.id !== 'ndr-core') return sec;
        const legacyTargets: Record<string, number> = {
          'ndr.agent-telemetry': 4,
          'ndr.severity-donut': 3,
          'ndr.top-dst-ips': 3,
          'ndr.protocol-pie': 3,
          'ndr.network-posture': 3,
        };
        const isLegacyRow = Object.entries(legacyTargets).every(([k, span]) => {
          const w = sec.widgets.find((item) => item.widgetKey === k);
          return w && w.colSpan === span;
        });
        if (!isLegacyRow) return sec;
        const balanced: Record<string, { colSpan: number; rowSpan: 1 | 2 | 3 }> = {
          'ndr.top-src-ips': { colSpan: 4, rowSpan: 2 },
          'ndr.agent-telemetry': { colSpan: 4, rowSpan: 2 },
          'ndr.severity-donut': { colSpan: 4, rowSpan: 2 },
          'ndr.top-dst-ips': { colSpan: 4, rowSpan: 2 },
          'ndr.protocol-pie': { colSpan: 6, rowSpan: 2 },
          'ndr.network-posture': { colSpan: 6, rowSpan: 2 },
        };
        return {
          ...sec,
          widgets: sec.widgets.map((w) =>
            balanced[w.widgetKey] ? { ...w, ...balanced[w.widgetKey] } : w
          ),
        };
      });
    return { ...config, sections };
  }

  reloadForCurrentUser(): void {
    this._isEditMode.set(false);
    this._draft.set(null);
    this._layout.set(this.loadInitialLayout());
    this.syncFromServer();
  }

  private layoutApiUrl(): string {
    return this.auth.hasFeature('siem') || this.auth.hasFeature('edr')
      ? '/api/v1/overview-layout'
      : '/api/ndr/overview-layout';
  }

  syncFromServer(): void {
    if (!this.http) return;
    this.http.get<{ status?: string; layout?: OverviewLayoutConfig | null }>(this.layoutApiUrl()).subscribe({
      next: (res) => {
        const remote = res?.layout;
        if (!remote || remote.version !== 1 || !Array.isArray(remote.sections)) return;
        const filtered = this.filterLicensedSections(remote);
        if (!this._isEditMode()) {
          this._layout.set(filtered);
        }
        try {
          localStorage.setItem(this.getStorageKey(), JSON.stringify(filtered));
        } catch {
          // Ignore storage quota errors
        }
      },
      error: () => {
        // Offline or unauthenticated — keep localStorage / default layout
      },
    });
  }

  enterEditMode(): void {
    if (!this._isEditMode()) {
      this._draft.set(structuredClone(this._layout()));
      this._isEditMode.set(true);
    }
  }

  discardDraft(): void {
    this._draft.set(null);
    this._isEditMode.set(false);
  }

  saveDraft(): void {
    const draft = this._draft();
    if (!draft) return;
    const committed: OverviewLayoutConfig = {
      ...structuredClone(draft),
      updatedAt: new Date().toISOString(),
    };
    this._layout.set(committed);
    this._draft.set(null);
    this._isEditMode.set(false);
    this.persist(committed);
  }

  applyTemplate(templateId: OverviewTemplateId, saveImmediately = false): void {
    const templateLayout = this.filterLicensedSections(createTemplateLayout(templateId));
    if (saveImmediately) {
      this._layout.set(templateLayout);
      this._draft.set(null);
      this._isEditMode.set(false);
      this.persist(templateLayout);
    } else {
      this._draft.set(templateLayout);
      this._isEditMode.set(true);
    }
  }

  resetToRecommendedDefault(): void {
    const rec = createTemplateLayout(this.getRecommendedTemplateId());
    if (this._isEditMode()) {
      this._draft.set(rec);
    } else {
      this._layout.set(rec);
      try {
        localStorage.setItem(this.getStorageKey(), JSON.stringify(rec));
      } catch {
        // Ignore storage quota errors
      }
      this.http?.delete(this.layoutApiUrl()).subscribe({ error: () => {} });
    }
  }

  // ── Draft Mutation Helpers ────────────────────────────────────────────────

  private mutateDraft(mutator: (draft: OverviewLayoutConfig) => void): void {
    const base = this._draft() ?? structuredClone(this._layout());
    const next = structuredClone(base);
    mutator(next);
    this._draft.set(next);
    if (!this._isEditMode()) {
      this._isEditMode.set(true);
    }
  }

  moveSection(sectionId: string, delta: -1 | 1): void {
    this.mutateDraft((d) => {
      const idx = d.sections.findIndex((s) => s.id === sectionId);
      const target = idx + delta;
      if (idx < 0 || target < 0 || target >= d.sections.length) return;
      const [sec] = d.sections.splice(idx, 1);
      d.sections.splice(target, 0, sec);
    });
  }

  renameSection(sectionId: string, title: string): void {
    const trimmed = title.trim();
    if (!trimmed) return;
    this.mutateDraft((d) => {
      const sec = d.sections.find((s) => s.id === sectionId);
      if (sec) sec.title = trimmed;
    });
  }

  toggleSectionVisibility(sectionId: string, visible?: boolean): void {
    this.mutateDraft((d) => {
      const sec = d.sections.find((s) => s.id === sectionId);
      if (sec) sec.visible = visible !== undefined ? visible : !sec.visible;
    });
  }

  removeSection(sectionId: string): void {
    this.mutateDraft((d) => {
      const sec = d.sections.find((s) => s.id === sectionId);
      if (sec) sec.visible = false;
    });
  }

  addSection(title: string, service: ServiceModule = 'xdr'): string {
    const id = nextInstanceId('sec');
    this.mutateDraft((d) => {
      d.sections.push({
        id,
        title: title.trim() || 'Custom Section',
        service,
        visible: true,
        collapsed: false,
        widgets: [],
      });
    });
    return id;
  }

  reorderWidgets(sectionId: string, fromIndex: number, toIndex: number): void {
    this.mutateDraft((d) => {
      const sec = d.sections.find((s) => s.id === sectionId);
      if (!sec || fromIndex === toIndex) return;
      if (fromIndex < 0 || fromIndex >= sec.widgets.length || toIndex < 0 || toIndex >= sec.widgets.length) return;
      const [item] = sec.widgets.splice(fromIndex, 1);
      sec.widgets.splice(toIndex, 0, item);
    });
  }

  moveWidgetBetweenSections(fromSectionId: string, toSectionId: string, fromIndex: number, toIndex: number): void {
    this.mutateDraft((d) => {
      const fromSec = d.sections.find((s) => s.id === fromSectionId);
      const toSec = d.sections.find((s) => s.id === toSectionId);
      if (!fromSec || !toSec) return;
      if (fromIndex < 0 || fromIndex >= fromSec.widgets.length) return;
      const [item] = fromSec.widgets.splice(fromIndex, 1);
      const insertAt = Math.max(0, Math.min(toIndex, toSec.widgets.length));
      toSec.widgets.splice(insertAt, 0, item);
    });
  }

  resizeWidget(sectionId: string, instanceId: string, colSpan: number, rowSpan?: 1 | 2 | 3): void {
    this.mutateDraft((d) => {
      const sec = d.sections.find((s) => s.id === sectionId);
      const w = sec?.widgets.find((item) => item.instanceId === instanceId);
      if (!w) return;
      const def = OVERVIEW_WIDGET_REGISTRY[w.widgetKey];
      const minC = def?.minColSpan ?? 3;
      const maxC = def?.maxColSpan ?? 12;
      w.colSpan = Math.max(minC, Math.min(maxC, Math.round(colSpan)));
      if (rowSpan !== undefined) {
        w.rowSpan = Math.max(1, Math.min(3, rowSpan)) as 1 | 2 | 3;
      }
    });
  }

  removeWidget(sectionId: string, instanceId: string): void {
    this.mutateDraft((d) => {
      const sec = d.sections.find((s) => s.id === sectionId);
      if (!sec) return;
      sec.widgets = sec.widgets.filter((w) => w.instanceId !== instanceId);
    });
  }

  addWidget(
    sectionId: string,
    widgetKey: OverviewWidgetKey,
    customQueryConfig?: CustomQueryConfig,
    chartConfig?: CustomChartConfig
  ): void {
    this.mutateDraft((d) => {
      let sec = d.sections.find((s) => s.id === sectionId);
      if (!sec) {
        sec = d.sections.find((s) => s.visible) ?? d.sections[0];
      }
      if (!sec) return;
      sec.visible = true;
      const instance = makeWidget(widgetKey);
      if (customQueryConfig) {
        instance.customQueryConfig = { ...customQueryConfig };
      }
      if (chartConfig) {
        instance.chartConfig = { ...chartConfig };
      }
      sec.widgets.push(instance);
    });
  }

  private persist(config: OverviewLayoutConfig): void {
    try {
      localStorage.setItem(this.getStorageKey(), JSON.stringify(config));
    } catch {
      // Ignore storage quota errors gracefully
    }
    this.http?.put(this.layoutApiUrl(), { layout: config }).subscribe({ error: () => {} });
  }
}
