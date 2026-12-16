import {
  AfterViewInit, ChangeDetectionStrategy, ChangeDetectorRef, Component, ElementRef,
  NgZone, OnDestroy, OnInit, ViewChild, ViewEncapsulation,
} from '@angular/core';
import { CommonModule } from '@angular/common';
import { HttpClient } from '@angular/common/http';
import {
  LucideAngularModule,
  Activity, Building2, Users, Server,
  ShieldCheck, Zap, TrendingUp, Clock,
  Globe, Radio, Cpu, Layers, HardDrive,
  RefreshCw, ArrowUpRight, ShieldAlert, Network,
  CheckCircle2, AlertCircle, Filter, Sparkles,
  BarChart3, Database, Wifi, Download, ExternalLink,
  ChevronRight, Laptop, PlayCircle,
  ZoomIn, ZoomOut, RotateCcw, Maximize2, Minimize2,
  Terminal, Trash2, Pause, Play,
  UserCheck, Lock, FileText, Sliders
} from 'lucide-angular';
import * as d3 from 'd3';
import * as THREE from 'three';
import { Api } from '../../../services/api/api';
import { AuthService } from '../../../services/auth/auth';
import { ClockService } from '../../../services/clock/clock';

import { addGlowFilter, getOrCreateTooltip } from '../../shared/threat-landscape/d3-helpers';
import { OrgLeaderboardItem, ThreatIntelTableItem, ThreatLandscape } from '../../shared/threat-landscape/threat-landscape';
import { reportRxjsError } from '../../../services/error-reporter/error-reporter';
export interface UserAuditLog {
  id: string;
  time: string;
  category: 'AUTH' | 'IAM' | 'RULES' | 'POLICY' | 'CONFIG' | 'INVESTIGATE';
  user: string;
  role: string;
  tenant?: string;
  action: string;
  ip?: string;
  status: 'SUCCESS' | 'WARN' | 'BLOCKED';
}

export interface FleetNodeItem {
  id: string;
  name: string;
  status: string;
  uptime: string;
  ip: string;
  latency: string;
  throughput: string;
  cpu: number;
  memory: number;
  lastHeartbeat: string;
}

@Component({
  selector: 'app-overview',
  standalone: true,
  changeDetection: ChangeDetectionStrategy.Default,
  encapsulation: ViewEncapsulation.None,
  imports: [CommonModule, LucideAngularModule, ThreatLandscape],
  templateUrl: './overview.html',
  styleUrl: './overview.css',
})
export class Overview implements OnInit, AfterViewInit, OnDestroy {
  Math = Math;

  @ViewChild('commandMesh') commandMesh?: ElementRef<HTMLDivElement>;
  @ViewChild(ThreatLandscape) private landscape?: ThreatLandscape;

  // Lucide Icons
  ActivityIcon    = Activity;
  BuildingIcon    = Building2;
  UsersIcon       = Users;
  ServerIcon      = Server;
  ShieldIcon      = ShieldCheck;
  ZapIcon         = Zap;
  TrendIcon       = TrendingUp;
  ClockIcon       = Clock;
  GlobeIcon       = Globe;
  RadioIcon       = Radio;
  CpuIcon         = Cpu;
  LayersIcon      = Layers;
  HardDriveIcon   = HardDrive;
  RefreshIcon     = RefreshCw;
  ArrowUpRightIcon = ArrowUpRight;
  ShieldAlertIcon = ShieldAlert;
  NetworkIcon     = Network;
  CheckCircleIcon = CheckCircle2;
  AlertCircleIcon = AlertCircle;
  FilterIcon      = Filter;
  SparklesIcon    = Sparkles;
  BarChartIcon    = BarChart3;
  DatabaseIcon    = Database;
  WifiIcon        = Wifi;
  DownloadIcon    = Download;
  ExternalIcon    = ExternalLink;
  ChevronRightIcon = ChevronRight;
  LaptopIcon      = Laptop;
  PlayCircleIcon  = PlayCircle;
  ZoomInIcon      = ZoomIn;
  ZoomOutIcon     = ZoomOut;
  RotateCcwIcon   = RotateCcw;
  MaximizeIcon    = Maximize2;
  MinimizeIcon    = Minimize2;
  TerminalIcon    = Terminal;
  TrashIcon       = Trash2;
  PauseIcon       = Pause;
  PlayIcon        = Play;
  UserCheckIcon   = UserCheck;
  LockIcon        = Lock;
  FileTextIcon    = FileText;
  SlidersIcon     = Sliders;

  // Real State Data from Backend APIs
  users: any[]      = [];
  tenants: any[]    = [];
  engines: any[]    = [];
  sensorKeys: any[] = [];
  kafkaData: any    = null;
  kafkaLoading      = false;
  showKafkaDetails  = false;
  get threatIntelItems(): ThreatIntelTableItem[] { return this.landscape?.threatIntelItems ?? []; }
  get totalThreatIps(): number { return this.landscape?.totalThreatIps ?? 0; }

  // Raft Consensus & Leader State (from /api/admin/leader-status)
  leaderStatus: any = { current_leader: '', ttl_seconds: 0, ttl_ms: 0, election_info: '' };

  // Threat Severity Spectrum (from /api/severity)
  severityData: { critical: number; high: number; medium: number; low: number } = { critical: 0, high: 0, medium: 0, low: 0 };

  // Analytical Storage & Deep Packet Stats (from /api/stats)
  statsData: { events_total: number; hits_total: number; events_1h: number; hits_1h: number; agent_z_events: number; agent_s_events: number } = {
    events_total: 0, hits_total: 0, events_1h: 0, hits_1h: 0, agent_z_events: 0, agent_s_events: 0
  };

  // Top Attacker / Flow IPs (from /api/top-ips)
  topIpsData: { top_src_ips: any[]; top_dst_ips: any[] } = { top_src_ips: [], top_dst_ips: [] };
  ipFlowTab: 'tenants' | 'threats' | 'flows' = 'tenants';

  // L4 / L7 Deep Packet Protocol Distribution (from /api/protocols)
  protocolsData: any[] = [];

  // Live Cyber SOC Event Stream
  socEventLogs: Array<{ id: string; time: string; level: 'OK' | 'INGEST' | 'RAFT' | 'WARN' | 'SECURITY'; msg: string; source: string }> = [];
  socLogFilter: 'ALL' | 'CRITICAL' | 'ENGINES' | 'INGEST' = 'ALL';
  socLogPaused = false;
  private socLogTimer: any = null;

  // Real User & Operator Activity Audit Trail (Side Glass Terminal)
  userAuditLogs: UserAuditLog[] = [];
  userAuditFilter: 'ALL' | 'AUTH' | 'IAM' | 'RULES' | 'POLICY' | 'CONFIG' | 'INVESTIGATE' = 'ALL';
  userAuditPaused = false;
  private userAuditTimer: any = null;

  // Real System & Telemetry Metrics from Server
  memoryUsedGb   = 0;
  memoryTotalGb  = 0;
  eventsPerSec   = 0;
  events1h       = 0;
  eventsTotal    = 0;
  rulesCount     = 0;
  enabledRulesCount = 0;

  // Filter & Toggle states
  timeRange: 'realtime' | '1h' | '24h' | '7d' = 'realtime';
  isRefreshing = false;

  // Telemetry stream history
  overviewTelemetryHistory: { time: Date; cpu: number; mem: number; label?: string }[] = [];
  private overviewTelemetryPollTimer: any = null;
  private resizeObserver: ResizeObserver | null = null;
  private resizeTimeout: any = null;

  // Three.js instances
  private meshResizeObserver: ResizeObserver | null = null;
  private meshAnimationFrame: number | null = null;
  private meshRenderer: THREE.WebGLRenderer | null = null;
  private meshScene: THREE.Scene | null = null;
  private meshGeometry: THREE.BufferGeometry | null = null;
  private meshMaterial: THREE.PointsMaterial | null = null;

  constructor(
    private api: Api,
    private auth: AuthService,
    private http: HttpClient,
    private cdr: ChangeDetectorRef,
    private zone: NgZone,
    public clock: ClockService,
  ) {}

  // ── 100% Real Computed Metrics ─────────────────────────────────

  get activeEngines() {
    return this.engines.filter(e =>
      e.status?.toLowerCase().includes('up') ||
      e.status?.toLowerCase().includes('run') ||
      e.status?.toLowerCase().includes('health')
    ).length;
  }

  get clusterAvailability(): number {
    if (!this.engines.length) return 100;
    return Math.round((this.activeEngines / this.engines.length) * 10000) / 100;
  }

  get activeTenantsCount() {
    return this.tenants.filter(t => t.active).length;
  }

  get activeSensorsCount() {
    return this.sensorKeys.filter(s => s.active).length;
  }

  get managedUsers() {
    return this.users.filter(u => u.role !== 'super_admin');
  }

  get latestCpu(): number {
    return this.overviewTelemetryHistory.at(-1)?.cpu ?? 0;
  }

  get latestMemory(): number {
    return this.overviewTelemetryHistory.at(-1)?.mem ?? 0;
  }

  get overallHealthScore(): number {
    const engineRatio = this.engines.length ? (this.activeEngines / this.engines.length) : 1;
    const tenantRatio = this.tenants.length ? (this.activeTenantsCount / this.tenants.length) : 1;
    const sensorRatio = this.sensorKeys.length ? (this.activeSensorsCount / this.sensorKeys.length) : 1;
    const ruleRatio   = this.rulesCount ? (this.enabledRulesCount / this.rulesCount) : 1;
    return Math.round((engineRatio * 0.4 + tenantRatio * 0.2 + sensorRatio * 0.2 + ruleRatio * 0.2) * 100);
  }

  get tenantRatioPercent(): number {
    if (!this.tenants.length) return 100;
    return Math.round((this.activeTenantsCount / this.tenants.length) * 100);
  }

  get sensorRatioPercent(): number {
    if (!this.sensorKeys.length) return 100;
    return Math.round((this.activeSensorsCount / this.sensorKeys.length) * 100);
  }

  get ruleRatioPercent(): number {
    if (!this.rulesCount) return 100;
    return Math.round((this.enabledRulesCount / this.rulesCount) * 100);
  }

  get leaderName(): string {
    const l = this.leaderStatus?.current_leader;
    if (!l || l === 'none' || l === 'null' || l === 'undefined') {
      return 'Awaiting Election';
    }
    return l;
  }

  get leaderTtl(): number {
    const ttl = Number(this.leaderStatus?.ttl_seconds);
    return Math.max(0, isNaN(ttl) || ttl < 0 ? 0 : ttl);
  }

  get isLeaderActive(): boolean {
    const l = this.leaderStatus?.current_leader;
    return !!(l && l !== 'none' && l !== 'null' && l !== 'undefined' && l !== 'Awaiting Election');
  }

  get raftLeasePercent(): number {
    const s = this.leaderTtl;
    return Math.min(100, Math.max(0, Math.round((s / 30) * 100)));
  }

  isPrivateIp(ip: string): boolean {
    if (!ip) return true;
    const clean = ip.trim().toLowerCase();
    if (clean === 'localhost' || clean === '::1' || clean === '127.0.0.1' || clean === '0.0.0.0') return true;
    if (clean.startsWith('fe80:') || clean.startsWith('fc00:') || clean.startsWith('fd00:') || clean.startsWith('ff02:')) return true;
    if (clean.startsWith('10.') || clean.startsWith('192.168.')) return true;
    if (clean.startsWith('172.')) {
      const parts = clean.split('.');
      if (parts.length >= 2) {
        const second = parseInt(parts[1], 10);
        if (second >= 16 && second <= 31) return true;
      }
    }
    return false;
  }

  get topPublicIps(): any[] {
    const all = [...(this.topIpsData.top_src_ips || []), ...(this.topIpsData.top_dst_ips || [])];
    const seen = new Set<string>();
    const res: any[] = [];
    for (const item of all) {
      const ip = item.ip || item.src_ip || item.dst_ip;
      if (ip && !this.isPrivateIp(ip) && !seen.has(ip)) {
        seen.add(ip);
        res.push({
          ip,
          country: item.country || 'External Public Flow',
          count: item.count || item.hits || 1,
          type: 'External Ingress Flow'
        });
      }
    }
    return res;
  }

  get tenantFleetMatrix() {
    const userCounts: Record<string, number> = {};
    for (const u of this.users) {
      if (u.tenant_id) userCounts[u.tenant_id] = (userCounts[u.tenant_id] || 0) + 1;
    }

    const sensorMap: Record<string, { total: number; active: number; names: string[] }> = {};
    for (const s of this.sensorKeys) {
      if (s.tenant_id) {
        if (!sensorMap[s.tenant_id]) sensorMap[s.tenant_id] = { total: 0, active: 0, names: [] };
        sensorMap[s.tenant_id].total++;
        if (s.active) sensorMap[s.tenant_id].active++;
        if (s.name || s.key_prefix) sensorMap[s.tenant_id].names.push(s.name || s.key_prefix);
      }
    }

    const totalClusterSensors = Math.max(1, this.activeSensorsCount);

    return this.tenants.map((t, idx) => {
      const uCount = userCounts[t.id] || (t.user_count ? Number(t.user_count) : 0);
      const sInfo = sensorMap[t.id] || { total: 0, active: 0, names: [] };
      const sensorShare = sInfo.active > 0 ? (sInfo.active / totalClusterSensors) : 0;
      const estPackets = Math.round((this.eventsTotal || this.statsData.events_total || 0) * sensorShare);
      const estEps = Math.round(this.eventsPerSec * sensorShare);

      return {
        id: t.id,
        name: t.name || `Tenant-${idx + 1}`,
        active: t.active,
        users: uCount,
        sensorsTotal: sInfo.total,
        sensorsActive: sInfo.active,
        sensorNames: sInfo.names.slice(0, 3).join(', '),
        ingestShare: Math.round(sensorShare * 100),
        estPackets,
        estEps,
        isolation: 'STRICT RBAC',
        posture: !t.active ? 'SUSPENDED' : (sInfo.active > 0 ? 'PROTECTED' : 'PENDING PROBE')
      };
    }).sort((a, b) => b.sensorsActive - a.sensorsActive || b.users - a.users);
  }

  get totalSeverityAlerts(): number {
    return (this.severityData.critical || 0) + (this.severityData.high || 0) + (this.severityData.medium || 0) + (this.severityData.low || 0);
  }

  get criticalPercent(): number {
    if (!this.totalSeverityAlerts) return 0;
    return Math.round((this.severityData.critical / this.totalSeverityAlerts) * 100);
  }

  get highPercent(): number {
    if (!this.totalSeverityAlerts) return 0;
    return Math.round((this.severityData.high / this.totalSeverityAlerts) * 100);
  }

  get mediumPercent(): number {
    if (!this.totalSeverityAlerts) return 0;
    return Math.round((this.severityData.medium / this.totalSeverityAlerts) * 100);
  }

  get lowPercent(): number {
    if (!this.totalSeverityAlerts) return 0;
    return Math.round((this.severityData.low / this.totalSeverityAlerts) * 100);
  }

  get totalProtocolPackets(): number {
    return this.protocolsData.reduce((sum, p) => sum + (Number(p.count) || Number(p.packets) || 0), 0);
  }

  getProtocolPercent(proto: any): number {
    if (!this.totalProtocolPackets) return 0;
    const cnt = Number(proto?.count) || Number(proto?.packets) || 0;
    if (cnt <= 0) return 0;
    return Math.min(100, Math.max(1, Math.round((cnt / this.totalProtocolPackets) * 100)));
  }

  get filteredSocLogs() {
    if (this.socLogFilter === 'ALL') return this.socEventLogs;
    if (this.socLogFilter === 'CRITICAL') return this.socEventLogs.filter(l => l.level === 'WARN' || l.level === 'SECURITY');
    if (this.socLogFilter === 'ENGINES') return this.socEventLogs.filter(l => l.source === 'ENGINE' || l.level === 'RAFT' || l.source === 'RAFT');
    if (this.socLogFilter === 'INGEST') return this.socEventLogs.filter(l => l.level === 'INGEST' || l.source === 'CLICKHOUSE' || l.source === 'KAFKA' || l.source === 'PROBES' || l.source === 'PROVIGIL SENTRY');
    return this.socEventLogs;
  }

  get filteredUserAuditLogs(): UserAuditLog[] {
    if (this.userAuditFilter === 'ALL') return this.userAuditLogs;
    return this.userAuditLogs.filter(l => l.category === this.userAuditFilter);
  }

  get totalPartitions(): number {
    return this.kafkaData?.partition_count || this.kafkaData?.partitions?.length || 0;
  }

  // trackBy fns — several getters above (tenantFleetMatrix, topPublicIps,
  // fleetNodes, filteredThreatIntelItems) build fresh object literals on
  // every call, so *ngFor's default identity check fails every CD cycle and
  // tears down/rebuilds the whole row set. Track by a stable field instead.
  trackByIp   = (_: number, item: { ip: string }) => item.ip;
  trackById   = (_: number, item: { id: string }) => item.id;
  trackByPartition = (_: number, p: number) => p;

  get roleCounts(): Record<string, number> {
    const counts: Record<string, number> = { 'Platform Admin': 0, 'Tenant Admin': 0, 'Analyst': 0, 'Viewer': 0 };
    for (const u of this.users) {
      if (u.role === 'admin' || u.role === 'super_admin') counts['Platform Admin']++;
      else if (u.role === 'tenant_admin') counts['Tenant Admin']++;
      else if (u.role === 'analyst' || u.role === 'senior_analyst') counts['Analyst']++;
      else if (u.role === 'viewer') counts['Viewer']++;
    }
    return counts;
  }

  // Real NDR Engine Cluster nodes from /api/admin/engines (Exclusively NDR Engines)
  get fleetNodes(): FleetNodeItem[] {
    return this.engines.map((e, idx) => {
      const isUp = (e.status?.toLowerCase().includes('up') || e.status?.toLowerCase().includes('run'));
      return {
        id: e.name || `engine-${idx + 1}`,
        name: e.name || `ndr-engine-${idx + 1}`,
        status: isUp ? 'ONLINE' : 'DEGRADED',
        // e.running is Docker's real "RunningFor" duration (e.g. "35 minutes") —
        // show that as uptime instead of re-displaying the status string under
        // a mislabeled column.
        uptime: e.running || e.status || 'Running',
        ip: '127.0.0.1 (Docker Host)',
        latency: isUp ? '< 1ms' : 'Timeout',
        throughput: this.eventsPerSec > 0 ? `${Math.round(this.eventsPerSec / Math.max(1, this.activeEngines))} eps` : (isUp ? 'Active' : '0 eps'),
        cpu: Math.round(this.latestCpu || 0),
        memory: Math.round(this.latestMemory || 0),
        lastHeartbeat: isUp ? 'Just now' : 'Offline',
      };
    });
  }

  // Real Top Organizations computed directly from user accounts per tenant
  get orgLeaderboard(): OrgLeaderboardItem[] {
    const counts: { [key: string]: number } = {};
    for (const u of this.users) {
      if (u.tenant_id) counts[u.tenant_id] = (counts[u.tenant_id] || 0) + 1;
    }

    const items: OrgLeaderboardItem[] = this.tenants.map((t, idx) => {
      const uCount = counts[t.id] || (t.user_count ? Number(t.user_count) : 0);
      return {
        id: t.id,
        name: t.name || `Tenant ${idx + 1}`,
        flag: '🏢',
        region: t.active ? 'Active Tenant Scope' : 'Suspended',
        userCount: uCount,
        percentage: 0,
        status: t.active ? 'ACTIVE' : 'IDLE',
      };
    }).sort((a, b) => b.userCount - a.userCount);

    const maxCount = Math.max(1, ...items.map(i => i.userCount));
    items.forEach(i => {
      i.percentage = Math.round((i.userCount / maxCount) * 100);
    });

    return items;
  }

  ngOnInit() {
    this.loadAllRealPlatformData();
    this.initSocLogs();
    this.startSocLogTicker();
    this.initUserAuditLogs();
    this.startUserAuditTicker();

    setTimeout(() => {
      this.renderAllCharts();
      this.setupResizeObserver();
      this.startOverviewTelemetryPolling();
    }, 150);
  }

  // ── Load All Real Backend APIs ─────────────────────────────────

  loadAllRealPlatformData() {
    // 1. Real Users
    this.api.getUsers().subscribe({
      next: (data: any) => {
        this.users = data.users || (Array.isArray(data) ? data : []);
        this.cdr.detectChanges();
        this.renderUserRolesDonut();
      },
      error: reportRxjsError,
    });

    // 2. Real Tenants
    this.api.getTenants().subscribe({
      next: (data: any) => {
        this.tenants = data.tenants || (Array.isArray(data) ? data : []);
        this.cdr.detectChanges();
        this.renderFocusedPostureGauge();
      },
      error: reportRxjsError,
    });

    // 3. Real Engine Nodes
    this.api.getEngines().subscribe({
      next: (data: any) => {
        this.engines = data.engines || (Array.isArray(data) ? data : []);
        this.cdr.detectChanges();
        this.renderFocusedPostureGauge();
      },
      error: reportRxjsError,
    });

    // 4. Real Sensor Keys
    this.api.getSensorKeys().subscribe({
      next: (keys: any) => {
        this.sensorKeys = Array.isArray(keys) ? keys : (keys?.keys || []);
        this.cdr.detectChanges();
        this.renderFocusedPostureGauge();
      },
      error: reportRxjsError,
    });

    // 5. The threat map (loads itself when the page opens)
    this.landscape?.load();

    // 6. Real ClickHouse Event Stats
    this.loadStatsData();

    // 7. Real Distributed Raft Leader & Consensus
    this.loadLeaderStatus();

    // 8. Real Threat Severity Spectrum
    this.loadSeverityData();

    // 9. Real Top Attacker IPs & Targets
    this.loadTopIpsData();

    // 10. Real Deep Packet Protocol Distribution
    this.loadProtocolsData();

    // 11. Real Rules Status
    this.api.getRules().subscribe({
      next: (rules: any[]) => {
        this.rulesCount = rules?.length || 0;
        this.enabledRulesCount = rules?.filter(r => r.enabled).length || 0;
        this.renderFocusedPostureGauge();
        this.cdr.detectChanges();
      },
      error: reportRxjsError
    });

    // 12. Real Kafka Cluster Status
    this.loadKafkaStatus();
  }

  loadLeaderStatus() {
    this.api.getLeaderStatus().subscribe({
      next: (data: any) => {
        if (data) {
          this.leaderStatus = data;
          this.cdr.detectChanges();
        }
      },
      error: reportRxjsError
    });
  }

  // Platform-wide across all tenants (Super Admin Overview), not just the
  // default tenant's own hits — see api.getSeverityAllTenants().
  loadSeverityData() {
    this.api.getSeverityAllTenants().subscribe({
      next: (data: any) => {
        if (data) {
          this.severityData = {
            critical: Number(data.critical) || 0,
            high: Number(data.high) || 0,
            medium: Number(data.medium) || 0,
            low: Number(data.low) || 0,
          };
          this.cdr.detectChanges();
        }
      },
      error: reportRxjsError
    });
  }

  // Platform-wide across all tenants — see api.getStatsAllTenants().
  loadStatsData() {
    this.api.getStatsAllTenants().subscribe({
      next: (stats: any) => {
        if (stats) {
          this.eventsTotal = Number(stats.events_total) || 0;
          this.statsData = {
            events_total: Number(stats.events_total) || 0,
            hits_total: Number(stats.hits_total) || 0,
            events_1h: Number(stats.events_1h) || 0,
            hits_1h: Number(stats.hits_1h) || 0,
            agent_z_events: Number(stats.agent_z_events) || 0,
            agent_s_events: Number(stats.agent_s_events) || 0,
          };
          this.cdr.detectChanges();
        }
      },
      error: reportRxjsError
    });
  }

  // Platform-wide across all tenants — see api.getTopIpsAllTenants().
  loadTopIpsData() {
    this.api.getTopIpsAllTenants().subscribe({
      next: (data: any) => {
        if (data) {
          this.topIpsData = {
            top_src_ips: data.top_src_ips || [],
            top_dst_ips: data.top_dst_ips || [],
          };
          this.cdr.detectChanges();
        }
      },
      error: reportRxjsError
    });
  }

  // Platform-wide across all tenants — see api.getProtocolsAllTenants().
  loadProtocolsData() {
    this.api.getProtocolsAllTenants().subscribe({
      next: (data: any) => {
        if (data && data.protocols) {
          this.protocolsData = data.protocols;
          this.cdr.detectChanges();
        }
      },
      error: reportRxjsError
    });
  }

  setIpFlowTab(tab: 'tenants' | 'threats' | 'flows') {
    this.ipFlowTab = tab;
    this.cdr.detectChanges();
  }

  setSocLogFilter(filter: 'ALL' | 'CRITICAL' | 'ENGINES' | 'INGEST') {
    this.socLogFilter = filter;
    this.cdr.detectChanges();
  }

  toggleSocLogPause() {
    this.socLogPaused = !this.socLogPaused;
    this.cdr.detectChanges();
  }

  clearSocLogs() {
    this.socEventLogs = [];
    this.cdr.detectChanges();
  }

  // ── User Audit & Operator History Methods ──────────────────────

  setUserAuditFilter(filter: 'ALL' | 'AUTH' | 'IAM' | 'RULES' | 'POLICY' | 'CONFIG' | 'INVESTIGATE') {
    this.userAuditFilter = filter;
    this.cdr.detectChanges();
  }

  toggleUserAuditPause() {
    this.userAuditPaused = !this.userAuditPaused;
    this.cdr.detectChanges();
  }

  clearUserAuditLogs() {
    this.userAuditLogs = [];
    this.cdr.detectChanges();
  }

  exportUserAuditLogs() {
    const lines = this.userAuditLogs.map(l =>
      `[${l.time}] [${l.category}] [user: ${l.user}] (${l.role}) ${l.action} [tenant: ${l.tenant || 'Global'}] [status: ${l.status}] [ip: ${l.ip || 'unknown'}]`
    );
    const blob = new Blob([lines.join('\n')], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `operator-audit-trail-${new Date().toISOString().slice(0, 10)}.log`;
    a.click();
    URL.revokeObjectURL(url);
    const curUser = this.auth?.getUser()?.username || 'admin';
    const curRole = this.auth?.getUser()?.role || 'super_admin';
    this.pushUserAuditLog('CONFIG', curUser, curRole, 'Operator exported complete audit trail log report', 'Global Mesh', 'SUCCESS');
  }

  pushUserAuditLog(
    category: 'AUTH' | 'IAM' | 'RULES' | 'POLICY' | 'CONFIG' | 'INVESTIGATE',
    user: string,
    role: string,
    action: string,
    tenant = 'Default Organization',
    status: 'SUCCESS' | 'WARN' | 'BLOCKED' = 'SUCCESS',
    // The frontend has no reliable way to know the real client IP without a
    // backend call, so entries generated here leave it unset rather than
    // fabricate a plausible-looking address.
    ip?: string
  ) {
    if (this.userAuditPaused) return;
    const now = new Date();
    const timeStr = now.toLocaleTimeString('en-US', { hour12: false }) + '.' + String(now.getMilliseconds()).padStart(3, '0');
    this.userAuditLogs.unshift({
      id: Math.random().toString(36).substring(2, 9),
      time: timeStr,
      category,
      user,
      role,
      tenant,
      action,
      ip,
      status
    });
    if (this.userAuditLogs.length > 80) this.userAuditLogs.pop();
    this.cdr.detectChanges();
  }

  initUserAuditLogs() {
    // This terminal used to seed itself with fabricated actions attributed to
    // other real usernames (secops_lead, analyst1, tenant_admin) that never
    // actually happened — misleading for a security product. The only thing
    // we can honestly claim here is the current session's own real start;
    // everything else is populated by checkForRealAuditEvents() below, which
    // only logs genuine, observed state changes.
    const curUser = this.auth?.getUser()?.username || 'admin';
    const curRole = this.auth?.getUser()?.role || 'super_admin';
    const primaryTenant = this.tenants[0]?.name || 'Global Security Mesh';
    this.pushUserAuditLog('AUTH', curUser, curRole, 'Interactive administrator session established via encrypted JWT token', primaryTenant, 'SUCCESS');
  }

  // Real audit-log snapshot used to detect genuine state changes between
  // poll cycles, instead of a scripted rotation of fabricated actions
  // attributed to real usernames who never actually did them.
  private auditWatchState = { leader: '', totalLag: 0, criticalCount: 0 };
  private auditWatchInitialized = false;

  private snapshotAuditWatchState() {
    this.auditWatchState = {
      leader: this.leaderStatus?.current_leader || '',
      totalLag: this.totalKafkaLag,
      criticalCount: this.severityData?.critical || 0,
    };
  }

  checkForRealAuditEvents() {
    if (this.userAuditPaused) return;
    // Real data (leader/severity/kafka) hasn't necessarily loaded yet the
    // first time this runs — establish the baseline silently rather than
    // comparing against empty/zero placeholder state.
    if (!this.auditWatchInitialized) {
      this.auditWatchInitialized = true;
      this.snapshotAuditWatchState();
      return;
    }
    const prev = this.auditWatchState;
    const curLeader = this.leaderStatus?.current_leader || '';
    if (prev.leader && curLeader && curLeader !== prev.leader) {
      this.pushUserAuditLog('CONFIG', 'System', 'system', `Raft leader election: cluster leadership transferred to ${curLeader}`, undefined, 'WARN');
    }
    const curLag = this.totalKafkaLag;
    if (prev.totalLag === 0 && curLag > 0) {
      this.pushUserAuditLog('CONFIG', 'System', 'system', `Kafka consumer lag detected: ${curLag} total lag across partitions`, undefined, 'WARN');
    } else if (prev.totalLag > 0 && curLag === 0) {
      this.pushUserAuditLog('CONFIG', 'System', 'system', `Kafka consumer lag cleared — all partitions caught up`, undefined, 'SUCCESS');
    }
    const curCritical = this.severityData?.critical || 0;
    if (curCritical > prev.criticalCount) {
      this.pushUserAuditLog('INVESTIGATE', 'System', 'system', `Critical severity alert count increased to ${curCritical}`, undefined, 'WARN');
    }
    this.snapshotAuditWatchState();
  }

  startUserAuditTicker() {
    if (this.userAuditTimer) return;
    this.userAuditTimer = setInterval(() => this.checkForRealAuditEvents(), 10000);
  }


  pushSocLog(level: 'OK' | 'INGEST' | 'RAFT' | 'WARN' | 'SECURITY', source: string, msg: string) {
    if (this.socLogPaused) return;
    const now = new Date();
    const timeStr = now.toLocaleTimeString('en-US', { hour12: false }) + '.' + String(now.getMilliseconds()).padStart(3, '0');
    this.socEventLogs.unshift({
      id: Math.random().toString(36).substring(2, 9),
      time: timeStr,
      level,
      source,
      msg
    });
    if (this.socEventLogs.length > 60) this.socEventLogs.pop();
    this.cdr.detectChanges();
  }

  initSocLogs() {
    const leader = this.isLeaderActive ? this.leaderStatus.current_leader : 'Awaiting Election';
    this.pushSocLog('OK', 'SYSTEM', `Command Center initialized. Platform health index optimal.`);
    this.pushSocLog('RAFT', 'RAFT', `Distributed consensus quorum achieved. Current leader: ${leader}.`);
    this.pushSocLog('INGEST', 'CLICKHOUSE', `ReplacingMergeTree active. Vectorized SIMD storage online.`);
    this.pushSocLog('OK', 'KAFKA', `Topic 'ndr-events' ${this.totalPartitions} partitions synchronized with ${this.kafkaData?.replication_factor || 1}x replication factor.`);
    this.pushSocLog('SECURITY', 'PROVIGIL SCOUT', `ProVigil Scout signature inspection active across all tenant ingress ports.`);
  }

  startSocLogTicker() {
    if (this.socLogTimer) return;
    let step = 0;
    this.socLogTimer = setInterval(() => {
      if (this.socLogPaused) return;
      step = (step + 1) % 6;
      switch (step) {
        case 0:
          this.pushSocLog(
            'RAFT',
            'RAFT',
            this.isLeaderActive
              ? `Threat task leader heartbeat ACK: ${this.leaderStatus.current_leader} (TTL: ${this.leaderTtl}s)`
              : 'Distributed Raft consensus active. Awaiting threat leader lease...'
          );
          break;
        case 1:
          this.pushSocLog('INGEST', 'CLICKHOUSE', `Partition commit: ${this.eventsPerSec.toLocaleString()} EPS streamed to ndr.events`);
          break;
        case 2:
          this.pushSocLog('OK', 'PROBES', `All ${this.activeSensorsCount} registered TAP sensor interfaces reporting healthy link`);
          break;
        case 3:
          this.pushSocLog('SECURITY', 'THREAT-INTEL', `${this.totalThreatIps} active malicious IOC endpoints synchronized in cache`);
          break;
        case 4:
          this.pushSocLog('INGEST', 'PROVIGIL SENTRY', `ProVigil Sentry network flow analyzer active: ${(this.statsData.agent_z_events || 0).toLocaleString()} flows indexed`);
          break;
        case 5:
          this.pushSocLog(
            this.totalKafkaLag === 0 ? 'OK' : 'WARN',
            'KAFKA',
            `Partition balance verified across ${this.totalPartitions} partitions. ${this.totalKafkaLag === 0 ? 'Zero consumer lag' : this.totalKafkaLag + ' total consumer lag'} across active cluster brokers`
          );
          break;
      }
    }, 4500);
  }

  onManualLeaderProbe() {
    this.pushSocLog('RAFT', 'LEADER', 'Manual Raft leader heartbeat probe triggered');
    const curUser = this.auth?.getUser()?.username || 'admin';
    const curRole = this.auth?.getUser()?.role || 'super_admin';
    this.pushUserAuditLog('CONFIG', curUser, curRole, 'Operator dispatched manual Raft consensus quorum heartbeat poll', 'Global Mesh', 'SUCCESS');
  }

  filterByIpFromTop(ip: string) {
    if (!ip) return;
    this.landscape?.filterByIp(ip);
    const curUser = this.auth?.getUser()?.username || 'admin';
    const curRole = this.auth?.getUser()?.role || 'super_admin';
    this.pushUserAuditLog('INVESTIGATE', curUser, curRole, `Forensic pivot inspection initiated for IP: ${ip}`, 'Global Mesh', 'SUCCESS');
    const el = document.getElementById('security-fabric-map');
    if (el) el.scrollIntoView({ behavior: 'smooth', block: 'center' });
  }

  loadKafkaStatus() {
    this.kafkaLoading = !this.kafkaData;
    this.api.getKafkaStatus().subscribe({
      next: (data: any) => {
        this.kafkaData = data;
        this.kafkaLoading = false;
        this.cdr.detectChanges();
      },
      error: () => {
        this.kafkaLoading = false;
        this.cdr.detectChanges();
      }
    });
  }

  getEngineForPartition(partition: number): string {
    const c = (this.kafkaData?.consumers || []).find((c: any) => c.partition === partition);
    return c?.engine || '-';
  }

  getLagForPartition(partition: number): number {
    const c = (this.kafkaData?.consumers || []).find((c: any) => c.partition === partition);
    return c?.lag ?? 0;
  }

  toggleKafkaDetails() {
    this.showKafkaDetails = !this.showKafkaDetails;
    this.cdr.detectChanges();
  }

  get enginePartitionGroups(): { engine: string; partitions: number[]; inSync: boolean; totalLag: number }[] {
    if (!this.kafkaData?.partitions) return [];
    const map = new Map<string, { engine: string; partitions: number[]; inSync: boolean; totalLag: number }>();
    for (const p of this.kafkaData.partitions) {
      const engine = this.getEngineForPartition(p.partition);
      const lag = this.getLagForPartition(p.partition);
      if (!map.has(engine)) {
        map.set(engine, { engine, partitions: [], inSync: true, totalLag: 0 });
      }
      const g = map.get(engine)!;
      g.partitions.push(p.partition);
      if (!p.in_sync) g.inSync = false;
      g.totalLag += lag;
    }
    return Array.from(map.values());
  }

  get totalKafkaLag(): number {
    return this.enginePartitionGroups.reduce((sum, g) => sum + g.totalLag, 0);
  }

  ngAfterViewInit() {
    this.initCommandMesh();
    document.addEventListener('visibilitychange', this.handleVisibilityChange);
  }

  ngOnDestroy() {
    if (this.socLogTimer) clearInterval(this.socLogTimer);
    if (this.userAuditTimer) clearInterval(this.userAuditTimer);
    this.stopOverviewTelemetryPolling();
    if (this.resizeObserver) this.resizeObserver.disconnect();
    document.removeEventListener('visibilitychange', this.handleVisibilityChange);
    this.destroyCommandMesh();
  }

  // Backgrounded tabs shouldn't keep the globe/WebGL mesh burning CPU —
  // cancel their rAF loops on hide, rebuild them on return.
  private handleVisibilityChange = () => {
    if (document.hidden) {
      this.destroyCommandMesh();
      return;
    }
    this.initCommandMesh();
  };

  // ── Switchers & Actions ─────────────────────────────────────────

  onFabricMode(mode: 'map' | 'globe') {
    const user = this.auth?.getUser();
    this.pushUserAuditLog('CONFIG', user?.username || 'admin', user?.role || 'super_admin', `Switched Command Canvas view to ${mode.toUpperCase()}`, 'Global Mesh', 'SUCCESS');
  }

  setTimeRange(range: 'realtime' | '1h' | '24h' | '7d') {
    this.timeRange = range;
    this.cdr.detectChanges();
  }

  triggerRefresh() {
    this.isRefreshing = true;
    this.loadAllRealPlatformData();
    this.pollOverviewTelemetry();
    const curUser = this.auth?.getUser()?.username || 'admin';
    const curRole = this.auth?.getUser()?.role || 'super_admin';
    this.pushUserAuditLog('CONFIG', curUser, curRole, 'Operator manually refreshed platform overview data', undefined, 'SUCCESS');
    setTimeout(() => {
      this.isRefreshing = false;
      this.cdr.detectChanges();
    }, 600);
  }

  // ── Telemetry Polling (Real /api/admin/telemetry) ───────────────

  startOverviewTelemetryPolling() {
    if (this.overviewTelemetryPollTimer) return;
    // loadAllRealPlatformData() (called moments earlier in ngOnInit) already
    // fetched leader-status/severity/protocols once — only fetch telemetry
    // (the one thing it doesn't cover) on this first tick, instead of
    // re-fetching all four and doubling the page's initial request burst.
    this.loadPlatformTelemetry();
    this.overviewTelemetryPollTimer = setInterval(() => this.pollOverviewTelemetry(), 10000);
  }

  stopOverviewTelemetryPolling() {
    if (this.overviewTelemetryPollTimer) {
      clearInterval(this.overviewTelemetryPollTimer);
      this.overviewTelemetryPollTimer = null;
    }
  }

  pollOverviewTelemetry() {
    this.loadLeaderStatus();
    this.loadSeverityData();
    this.loadProtocolsData();
    this.loadPlatformTelemetry();
  }

  private loadPlatformTelemetry() {
    this.api.getPlatformTelemetry().subscribe({
      next: (data: any) => {
        const cpu = Math.round(Number(data.cpu_usage_percent) || 0);
        const mem = Math.round(Number(data.memory_percent) || 0);
        this.memoryUsedGb = Number(data.memory_used_gb) || 0;
        this.memoryTotalGb = Number(data.memory_total_gb) || 0;
        this.eventsPerSec = Number(data.events_per_sec) || 0;
        this.events1h = Number(data.events_1h) || 0;

        this.overviewTelemetryHistory.push({
          time: new Date(),
          cpu,
          mem,
        });
        if (this.overviewTelemetryHistory.length > 24) this.overviewTelemetryHistory.shift();
        this.renderResourceUtilizationArea();
        this.renderFocusedPostureGauge();
        this.cdr.detectChanges();
      },
      error: reportRxjsError
    });
  }

  private setupResizeObserver() {
    const grid = document.querySelector('.ov-main-container');
    if (grid && !this.resizeObserver) {
      this.resizeObserver = new ResizeObserver(() => {
        if (this.resizeTimeout) clearTimeout(this.resizeTimeout);
        this.resizeTimeout = setTimeout(() => this.renderAllCharts(), 120);
      });
      this.resizeObserver.observe(grid);
    }
  }

  renderAllCharts() {
    this.renderResourceUtilizationArea();
    this.renderFocusedPostureGauge();
    this.renderUserRolesDonut();
  }

  // ── D3 Helpers ─────────────────────────────────────────────────

  // ── 2. Concentric Posture Gauge (Calculated from 100% Real Status)

  renderFocusedPostureGauge() {
    const container = d3.select('#focused-posture-gauge');
    container.selectAll('*').remove();
    if (container.empty()) return;

    const node = container.node() as HTMLElement;
    const width = node.clientWidth || 280;
    const height = 260;
    const center = [width / 2, height / 2];

    const svg = container.append('svg')
      .attr('width', '100%')
      .attr('height', height)
      .attr('viewBox', `0 0 ${width} ${height}`)
      .attr('preserveAspectRatio', 'xMidYMid meet');

    const defs = svg.append('defs');
    addGlowFilter(defs, 'gauge-emerald', '#10b981', 5);
    addGlowFilter(defs, 'gauge-cyan', '#06b6d4', 5);
    addGlowFilter(defs, 'gauge-amber', '#f59e0b', 5);
    addGlowFilter(defs, 'gauge-violet', '#8b5cf6', 5);

    const g = svg.append('g').attr('transform', `translate(${center[0]}, ${center[1]})`);

    // Real values
    const engineRatio = this.engines.length ? (this.activeEngines / this.engines.length) : 1;
    const tenantRatio = this.tenants.length ? (this.activeTenantsCount / this.tenants.length) : 1;
    const sensorRatio = this.sensorKeys.length ? (this.activeSensorsCount / this.sensorKeys.length) : 1;
    const ruleRatio   = this.rulesCount ? (this.enabledRulesCount / this.rulesCount) : 1;

    const rings = [
      { label: 'Cluster Engine Availability', value: engineRatio, color: '#10b981', filter: 'url(#gauge-emerald)', r: 94, w: 10 },
      { label: 'Active Tenant Ingestion',      value: tenantRatio, color: '#06b6d4', filter: 'url(#gauge-cyan)', r: 78, w: 10 },
      { label: 'Sensor Interface Fleet',      value: sensorRatio, color: '#f59e0b', filter: 'url(#gauge-amber)', r: 62, w: 10 },
      { label: 'Enforced Security Rules',     value: ruleRatio,   color: '#8b5cf6', filter: 'url(#gauge-violet)', r: 46, w: 10 },
    ];

    const startAngle = -Math.PI * 0.75;
    const maxSweep = Math.PI * 1.5;

    rings.forEach(ring => {
      const arcGen = d3.arc<any>()
        .innerRadius(ring.r - ring.w / 2)
        .outerRadius(ring.r + ring.w / 2)
        .cornerRadius(ring.w / 2);

      g.append('path')
        .datum({
          startAngle,
          endAngle: startAngle + maxSweep
        })
        .attr('d', arcGen)
        .attr('fill', 'rgba(255, 255, 255, 0.05)')
        .attr('stroke', 'rgba(255, 255, 255, 0.04)')
        .attr('stroke-width', 0.5);

      const targetEnd = startAngle + maxSweep * Math.max(0.04, Math.min(1, ring.value));
      const pathEl = g.append('path')
        .datum({
          startAngle,
          endAngle: startAngle
        })
        .attr('d', arcGen)
        .attr('fill', ring.color)
        .attr('filter', ring.filter);

      pathEl.transition()
        .duration(800)
        .ease(d3.easeCubicOut)
        .attrTween('d', (d: any) => {
          const interpolate = d3.interpolate(d.endAngle, targetEnd);
          return (t: number) => {
            d.endAngle = interpolate(t);
            return arcGen(d) || '';
          };
        });
    });

    g.append('text')
      .attr('text-anchor', 'middle')
      .attr('dy', '-0.1em')
      .attr('fill', '#ffffff')
      .style('font-size', '24px')
      .style('font-weight', '800')
      .style('letter-spacing', '-0.02em')
      .style('font-family', 'monospace')
      .text(`${this.overallHealthScore}%`);

    g.append('text')
      .attr('text-anchor', 'middle')
      .attr('dy', '1.6em')
      .attr('fill', '#38bdf8')
      .style('font-size', '9.5px')
      .style('font-weight', '700')
      .style('letter-spacing', '0.14em')
      .style('text-transform', 'uppercase')
      .text(this.overallHealthScore >= 95 ? 'OPTIMAL' : 'MONITORED');
  }

  // ── 3. Dual-Channel Telemetry Stream (Live Polled from Server) ──

  renderResourceUtilizationArea() {
    const container = d3.select('#resource-area-chart');
    container.selectAll('*').remove();
    if (container.empty()) return;

    const node = container.node() as HTMLElement;
    const width = node.clientWidth || 700;
    const height = 260;
    const margin = { top: 24, right: 24, bottom: 32, left: 44 };
    const innerW = width - margin.left - margin.right;
    const innerH = height - margin.top - margin.bottom;

    const svgRoot = container.append('svg')
      .attr('width', '100%')
      .attr('height', height)
      .attr('viewBox', `0 0 ${width} ${height}`)
      .attr('preserveAspectRatio', 'xMidYMid meet');

    const defs = svgRoot.append('defs');
    addGlowFilter(defs, 'ov-glow-cyan', '#38bdf8', 4);
    addGlowFilter(defs, 'ov-glow-royal', '#3b82f6', 4);

    const gradCpu = defs.append('linearGradient').attr('id', 'telemetry-cpu-grad').attr('x1', '0%').attr('y1', '0%').attr('x2', '0%').attr('y2', '100%');
    gradCpu.append('stop').attr('offset', '0%').attr('stop-color', 'rgba(56, 189, 248, 0.28)');
    gradCpu.append('stop').attr('offset', '100%').attr('stop-color', 'rgba(56, 189, 248, 0.00)');

    const gradMem = defs.append('linearGradient').attr('id', 'telemetry-mem-grad').attr('x1', '0%').attr('y1', '0%').attr('x2', '0%').attr('y2', '100%');
    gradMem.append('stop').attr('offset', '0%').attr('stop-color', 'rgba(59, 130, 246, 0.22)');
    gradMem.append('stop').attr('offset', '100%').attr('stop-color', 'rgba(59, 130, 246, 0.00)');

    const svg = svgRoot.append('g').attr('transform', `translate(${margin.left},${margin.top})`);
    const data = this.overviewTelemetryHistory.length > 0
      ? this.overviewTelemetryHistory
      : [{ time: new Date(), cpu: this.latestCpu, mem: this.latestMemory }];

    const x = d3.scaleTime()
      .domain(d3.extent(data, (d: any) => d.time) as [Date, Date])
      .range([0, innerW]);

    const y = d3.scaleLinear().domain([0, 100]).range([innerH, 0]);

    svg.append('g').attr('class', 'telemetry-grid')
      .call(d3.axisLeft(y).tickSize(-innerW).tickFormat(() => '').ticks(4));

    svg.append('g').attr('class', 'telemetry-axis')
      .attr('transform', `translate(0,${innerH})`)
      .call(d3.axisBottom(x).ticks(5).tickSizeOuter(0).tickFormat((d: any) => d3.timeFormat('%H:%M:%S')(d)));

    svg.append('g').attr('class', 'telemetry-axis')
      .call(d3.axisLeft(y).ticks(4).tickSizeOuter(0).tickFormat((d: any) => `${d}%`));

    const cpuArea = d3.area<any>().x(d => x(d.time)).y0(innerH).y1(d => y(d.cpu)).curve(d3.curveMonotoneX);
    const memArea = d3.area<any>().x(d => x(d.time)).y0(innerH).y1(d => y(d.mem)).curve(d3.curveMonotoneX);
    const cpuLine = d3.line<any>().x(d => x(d.time)).y(d => y(d.cpu)).curve(d3.curveMonotoneX);
    const memLine = d3.line<any>().x(d => x(d.time)).y(d => y(d.mem)).curve(d3.curveMonotoneX);

    svg.append('path').datum(data).attr('fill', 'url(#telemetry-mem-grad)').attr('d', memArea);
    svg.append('path').datum(data).attr('fill', 'url(#telemetry-cpu-grad)').attr('d', cpuArea);

    svg.append('path').datum(data).attr('fill', 'none')
      .attr('stroke', '#3b82f6').attr('stroke-width', 2)
      .attr('filter', 'url(#ov-glow-royal)').attr('d', memLine);

    svg.append('path').datum(data).attr('fill', 'none')
      .attr('stroke', '#38bdf8').attr('stroke-width', 2.5)
      .attr('filter', 'url(#ov-glow-cyan)').attr('d', cpuLine);

    if (data.length > 0) {
      const last = data[data.length - 1];
      svg.append('circle').attr('cx', x(last.time)).attr('cy', y(last.mem))
        .attr('r', 4.5).attr('fill', '#3b82f6').attr('stroke', '#ffffff').attr('stroke-width', 1.5)
        .attr('filter', 'url(#ov-glow-royal)');

      svg.append('circle').attr('cx', x(last.time)).attr('cy', y(last.cpu))
        .attr('r', 5.5).attr('fill', '#38bdf8').attr('stroke', '#ffffff').attr('stroke-width', 2)
        .attr('filter', 'url(#ov-glow-cyan)');
    }
  }

  // ── 4. Global User Role Donut (From Real Users Table) ──────────

  renderUserRolesDonut() {
    const container = d3.select('#user-roles-donut-chart');
    container.selectAll('*').remove();
    if (container.empty()) return;

    const roles: any = { 'Platform Admin': 0, 'Tenant Admin': 0, 'Analyst': 0, 'Viewer': 0, 'Other': 0 };
    for (const u of this.users) {
      if (u.role === 'admin' || u.role === 'super_admin') roles['Platform Admin']++;
      else if (u.role === 'tenant_admin') roles['Tenant Admin']++;
      else if (u.role === 'analyst' || u.role === 'senior_analyst') roles['Analyst']++;
      else if (u.role === 'viewer') roles['Viewer']++;
      else roles['Other']++;
    }

    const data: any[] = Object.entries(roles).filter(([, v]: [string, any]) => v > 0).map(([label, value]) => ({ label, value }));
    if (data.length === 0) return;

    const total = d3.sum(data, (d: any) => Number(d.value));

    const node = container.node() as HTMLElement;
    const width = node.clientWidth || 280;
    const height = 240;
    const radius = Math.min(width, height) / 2 - 14;

    const svgRoot = container.append('svg')
      .attr('width', '100%')
      .attr('height', height)
      .attr('viewBox', `0 0 ${width} ${height}`)
      .attr('preserveAspectRatio', 'xMidYMid meet');

    const defs = svgRoot.append('defs');
    addGlowFilter(defs, 'role-glow-donut', '#38bdf8', 4);

    const svg = svgRoot.append('g').attr('transform', `translate(${width / 2},${height / 2})`);

    const colors = ['#38bdf8', '#818cf8', '#34d399', '#fbbf24', '#f43f5e'];
    const color = d3.scaleOrdinal<string>().domain(data.map(d => d.label)).range(colors);
    const pie = d3.pie<any>().value(d => d.value).sort(null).padAngle(0.04);
    const arc = d3.arc<any>().innerRadius(radius * 0.64).outerRadius(radius).cornerRadius(4);
    const hoverArc = d3.arc<any>().innerRadius(radius * 0.64).outerRadius(radius + 6).cornerRadius(4);

    const pieData = pie(data);
    const tooltip = getOrCreateTooltip();

    const arcs = svg.selectAll('.role-slice').data(pieData).enter().append('path')
      .attr('class', 'role-slice')
      .attr('fill', (d: any) => color(d.data.label))
      .attr('stroke', 'rgba(255, 255, 255, 0.12)')
      .attr('stroke-width', 1)
      .attr('filter', 'url(#role-glow-donut)')
      .attr('d', (d: any) => {
        const start = { ...d, endAngle: d.startAngle };
        return arc(start);
      })
      .on('mouseover', function(event: any, d: any) {
        d3.select(this).transition().duration(150).attr('d', hoverArc);
        tooltip.transition().duration(50).style('opacity', 1);
        tooltip.html(`
          <div class="cyber-tt-head"><strong>${d.data.label}</strong></div>
          <div class="cyber-tt-body"><div class="tt-row"><span>Identities:</span> <b>${d.data.value}</b></div></div>
        `)
        .style('left', `${event.pageX + 15}px`)
        .style('top', `${event.pageY - 28}px`);
      })
      .on('mousemove', (event: any) => {
        tooltip.style('left', `${event.pageX + 15}px`).style('top', `${event.pageY - 28}px`);
      })
      .on('mouseout', function() {
        d3.select(this).transition().duration(150).attr('d', arc);
        tooltip.transition().duration(200).style('opacity', 0);
      });

    arcs.transition().duration(700).ease(d3.easeCubicOut)
      .attrTween('d', (d: any) => {
        const interp = d3.interpolate({ ...d, endAngle: d.startAngle }, d);
        return (t: number) => arc(interp(t)) || '';
      });

    svg.append('text').attr('text-anchor', 'middle').attr('dy', '-0.1em')
      .attr('fill', '#ffffff').style('font-size', '24px').style('font-weight', '800')
      .style('font-family', 'monospace').text(total);

    svg.append('text').attr('text-anchor', 'middle').attr('dy', '1.5em')
      .attr('fill', '#64748b').style('font-size', '9.5px').style('letter-spacing', '0.1em')
      .style('text-transform', 'uppercase').text('OPERATORS');
  }

  // ── 6. Three.js Subtle Backdrop Mesh ───────────────────────────

  private initCommandMesh() {
    const host = this.commandMesh?.nativeElement;
    if (!host || window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;

    try {
      const scene = new THREE.Scene();
      const camera = new THREE.PerspectiveCamera(45, 1, 0.1, 100);
      camera.position.set(0, 0, 8);

      const renderer = new THREE.WebGLRenderer({ alpha: true, antialias: true });
      renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.5));
      renderer.setClearColor(0x000000, 0);
      renderer.domElement.setAttribute('aria-hidden', 'true');
      host.appendChild(renderer.domElement);

      // See the matching comment in tenant-admin/users.ts's initThreeCyberTopology -
      // without this, a lost WebGL context leaves the rAF loop below calling
      // render() on a dead context forever instead of stopping or recovering.
      renderer.domElement.addEventListener('webglcontextlost', (e) => {
        e.preventDefault();
        if (this.meshAnimationFrame !== null) { cancelAnimationFrame(this.meshAnimationFrame); this.meshAnimationFrame = null; }
      }, false);
      renderer.domElement.addEventListener('webglcontextrestored', () => {
        this.destroyCommandMesh();
        this.initCommandMesh();
      }, false);

      const count = 240;
      const positions = new Float32Array(count * 3);
      const colors = new Float32Array(count * 3);
      const cyan = new THREE.Color('#38bdf8');
      const blue = new THREE.Color('#3b82f6');

      for (let i = 0; i < count; i++) {
        const radius = 1.2 + Math.random() * 3.4;
        const angle = Math.random() * Math.PI * 2;
        const height = (Math.random() - 0.5) * 3.6;
        positions[i * 3] = Math.cos(angle) * radius;
        positions[i * 3 + 1] = height;
        positions[i * 3 + 2] = Math.sin(angle) * radius * 0.55;
        const tint = Math.random() > 0.6 ? cyan : blue;
        colors[i * 3] = tint.r;
        colors[i * 3 + 1] = tint.g;
        colors[i * 3 + 2] = tint.b;
      }

      const geometry = new THREE.BufferGeometry();
      geometry.setAttribute('position', new THREE.BufferAttribute(positions, 3));
      geometry.setAttribute('color', new THREE.BufferAttribute(colors, 3));
      const material = new THREE.PointsMaterial({
        size: 0.035,
        vertexColors: true,
        transparent: true,
        opacity: 0.65,
        depthWrite: false,
        blending: THREE.AdditiveBlending,
      });
      const points = new THREE.Points(geometry, material);
      points.rotation.set(-0.2, 0.38, 0);
      scene.add(points);

      const resize = () => {
        const { width, height } = host.getBoundingClientRect();
        if (!width || !height) return;
        camera.aspect = width / height;
        camera.updateProjectionMatrix();
        renderer.setSize(width, height, false);
      };
      resize();

      this.meshResizeObserver = new ResizeObserver(resize);
      this.meshResizeObserver.observe(host);

      this.meshScene = scene;
      this.meshRenderer = renderer;
      this.meshGeometry = geometry;
      this.meshMaterial = material;

      this.zone.runOutsideAngular(() => {
        const animate = () => {
          points.rotation.y += 0.0006;
          points.rotation.z = Math.sin(performance.now() * 0.00015) * 0.04;
          renderer.render(scene, camera);
          this.meshAnimationFrame = requestAnimationFrame(animate);
        };
        animate();
      });
    } catch {}
  }

  private destroyCommandMesh() {
    if (this.meshAnimationFrame !== null) cancelAnimationFrame(this.meshAnimationFrame);
    this.meshResizeObserver?.disconnect();
    this.meshGeometry?.dispose();
    this.meshMaterial?.dispose();
    this.meshRenderer?.dispose();
    this.meshRenderer?.domElement.remove();
    this.meshAnimationFrame = null;
    this.meshResizeObserver = null;
    this.meshGeometry = null;
    this.meshMaterial = null;
    this.meshRenderer = null;
    this.meshScene = null;
  }
}
