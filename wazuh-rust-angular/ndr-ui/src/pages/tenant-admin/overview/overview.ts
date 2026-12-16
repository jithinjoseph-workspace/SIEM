import {
  Component, Input, OnInit, OnDestroy, AfterViewInit, ChangeDetectionStrategy,
  signal, computed, effect, ViewEncapsulation, ElementRef, ViewChild
} from '@angular/core';
import { CommonModule } from '@angular/common';
import { Router } from '@angular/router';
import { catchError, forkJoin, of } from 'rxjs';
import {
  LucideAngularModule,
  UserPlus, ShieldCheck, Lock, Activity, Shield, Radio, Cpu,
  Zap, RotateCcw, Sparkles, UserCircle
} from 'lucide-angular';
import { Api, SensorKey, SensorAssignment } from '../../../services/api/api';
import { AuthService } from '../../../services/auth/auth';
import { TenantStatusService } from '../../../services/tenant-status/tenant-status';
import { BaseChartDirective } from 'ng2-charts';
import * as THREE from 'three';
import { ThreatLandscape } from '../../shared/threat-landscape/threat-landscape';
import { reportRxjsError } from '../../../services/error-reporter/error-reporter';
import { buildPermissionCategories } from '../tenant-permissions';
import { splitLevel } from '../../../services/auth/permissions';

const INGEST_MODULES = ['ndr', 'siem', 'edr'] as const;
type IngestModule = typeof INGEST_MODULES[number];

/** Events of one hour as a rate. */
function epsText(events1h: number): string {
  const eps = events1h / 3600;
  if (eps > 0 && eps < 0.1) return '<0.1 EPS';
  return `${eps >= 10 ? Math.round(eps) : eps.toFixed(1)} EPS`;
}

interface OverviewTenantUser {
  id: string;
  username: string;
  role: string;
  tenant_id: string;
  created_at?: string;
  active?: boolean;
  permissions?: string[] | string;
}

@Component({
  selector: 'app-tenant-overview',
  standalone: true,
  changeDetection: ChangeDetectionStrategy.OnPush,
  encapsulation: ViewEncapsulation.None,
  imports: [CommonModule, LucideAngularModule, BaseChartDirective, ThreatLandscape],
  templateUrl: './overview.html',
  styleUrl: './overview.css',
})
export class TenantOverview implements OnInit, OnDestroy, AfterViewInit {
  @Input() tenantId = '';
  @Input() tenantName = 'Organization';
  @Input() set tenantFeatures(v: string[]) { if (v?.length) this._tenantFeatures.set(v); }
  private readonly _tenantFeatures = signal<string[]>([]);

  UserPlusIcon   = UserPlus;
  ShieldIcon     = ShieldCheck;
  LockIcon       = Lock;
  ActivityIcon   = Activity;
  RadioIcon      = Radio;
  CpuIcon        = Cpu;
  ZapIcon        = Zap;
  RotateCcwIcon  = RotateCcw;
  SparklesIcon   = Sparkles;
  UserCircleIcon = UserCircle;
  ShieldIconAlt  = Shield;

  // ── Three.js Viewport Reference ───────────────────────────────────────────
  @ViewChild('threeCanvasContainer', { static: false }) threeCanvasRef?: ElementRef<HTMLDivElement>;
  private threeRenderer?: THREE.WebGLRenderer;
  private threeScene?: THREE.Scene;
  private threeCamera?: THREE.PerspectiveCamera;
  private threeAnimId?: number;
  private threeResizeObs?: ResizeObserver;
  private threeMeshGroup?: THREE.Group;
  private coreMesh?: THREE.Mesh;
  private ring1?: THREE.Mesh;
  private ring2?: THREE.Mesh;
  private points?: THREE.Points;
  private sensorPoints?: THREE.Points;
  private assignmentLines?: THREE.LineSegments;
  private coreLines?: THREE.LineSegments;
  private energyPoints?: THREE.Points;
  private spokeEnds: { x: number; y: number; z: number; phase: number }[] = [];
  private pulseRing?: THREE.Mesh;
  private pulseScale = 0;
  private pulseOpacity = 0;
  private isPointerDown = false;
  private prevPointerX = 0;
  private prevPointerY = 0;
  private threeCleanupFns: (() => void)[] = [];

  private raycaster = new THREE.Raycaster();
  private mouseNdc = new THREE.Vector2();
  private meshUsersSnapshot: OverviewTenantUser[] = [];
  private meshSensorsSnapshot: SensorKey[] = [];
  private meshUserPositions?: Float32Array;
  private meshSensorPositions?: Float32Array;

  readonly hoveredNode = signal<{ type: 'user' | 'sensor'; name: string; sub: string; ip: string } | null>(null);
  readonly hoverTooltipPos = signal<{ x: number; y: number }>({ x: 0, y: 0 });
  readonly sensorIps = signal<Record<string, string>>({});
  readonly userSessionIps = signal<Record<string, string>>({});

  // ── High-Tech Cockpit & 3D Signals ─────────────────────────────────────────
  readonly threeVisualMode = signal<'full' | 'wireframe' | 'particles' | 'core'>('full');
  readonly threeSpeed      = signal<number>(1);
  readonly authTimeframe   = signal<'6h' | '12h' | '24h' | '7d'>('24h');
  readonly feedFilter      = signal<'all' | 'auth' | 'sensor' | 'policy'>('all');
  readonly liveAuditEvents = signal<any[]>([]);

  readonly filteredAuditEvents = computed(() => {
    const f = this.feedFilter();
    if (f === 'all') return this.liveAuditEvents();
    return this.liveAuditEvents().filter(e => e.type === f);
  });

  // ── Core Signals ──────────────────────────────────────────────────────────
  readonly sensorKeys            = signal<SensorKey[]>([]);
  readonly sensorAssignments     = signal<SensorAssignment[]>([]);
  readonly authTimelineChartData = signal<any>({ labels: [], datasets: [] });
  readonly clearanceBarChartData = signal<any>({ labels: [], datasets: [] });
  readonly users                 = signal<OverviewTenantUser[]>([]);
  readonly loading               = signal(false);

  // Real ingestion telemetry
  readonly ingestEventsTotal = signal(0);
  readonly ingestHits1h      = signal(0);
  readonly sensorEventCounts = signal<Record<string, number>>({});

  // Real threat telemetry
  readonly criticalThreats = signal(0);
  readonly highThreats     = signal(0);
  readonly mediumThreats   = signal(0);
  readonly lowThreats      = signal(0);

  readonly hasThreatIntel = computed(() => this._tenantFeatures().includes('threat_intel'));

  /** The event sources this client's licence has. */
  readonly ingestModules = computed(() => INGEST_MODULES.filter(m => this._tenantFeatures().includes(m)));
  /** Events per minute of the last hour, by module; null: its server did not answer. */
  readonly ingestPerMinute = signal<Partial<Record<IngestModule, number[] | null>>>({});
  readonly ingestLoaded = signal(false);

  private moduleEvents1h(m: IngestModule): number | null {
    const points = this.ingestPerMinute()[m];
    return points ? points.reduce((a, b) => a + b, 0) : null;
  }

  readonly ingestRates = computed(() => this.ingestModules().map(m => {
    const n = this.moduleEvents1h(m);
    return { name: m.toUpperCase(), eps: n === null ? 'No data' : epsText(n) };
  }));

  readonly ingestEvents1h = computed(() => this.ingestModules().reduce((s, m) => s + (this.moduleEvents1h(m) ?? 0), 0));
  readonly currentThroughputEps = computed(() => epsText(this.ingestEvents1h()));

  /** The assigned modules together, per minute. */
  readonly sparklinePoints = computed<number[]>(() => {
    const series = this.ingestModules().map(m => this.ingestPerMinute()[m]).filter((p): p is number[] => !!p?.length);
    return series.length ? series[0].map((_, i) => series.reduce((s, p) => s + (p[i] ?? 0), 0)) : [];
  });

  readonly streamStatus = computed(() => {
    if (!this.ingestLoaded()) return 'CHECKING';
    if (this.ingestModules().some(m => !this.ingestPerMinute()[m])) return 'PARTLY UNAVAILABLE';
    // the last 5 minutes
    return this.sparklinePoints().slice(-5).some(n => n > 0) ? 'INGESTING' : 'NO EVENTS NOW';
  });

  readonly sparklineSvgPath = computed(() => {
    const pts = this.sparklinePoints();
    if (!pts || pts.length < 2) return '';
    const max = Math.max(...pts, 1);
    const min = Math.min(...pts, 0);
    const range = max - min || 1;
    const padX = 8;
    const chartWidth = 320 - (padX * 2);
    const height = 55;
    const padTop = 8;
    const padBottom = 8;
    const usableHeight = height - padTop - padBottom;

    const coords = pts.map((val, idx) => {
      const x = padX + (idx / (pts.length - 1)) * chartWidth;
      const y = height - padBottom - ((val - min) / range) * usableHeight;
      return { x: Math.round(x * 10) / 10, y: Math.round(y * 10) / 10 };
    });

    let path = `M ${coords[0].x} ${coords[0].y}`;
    for (let i = 1; i < coords.length; i++) {
      const prev = coords[i - 1];
      const curr = coords[i];
      const cp1x = (prev.x + (curr.x - prev.x) / 2).toFixed(1);
      const cp1y = prev.y.toFixed(1);
      const cp2x = (prev.x + (curr.x - prev.x) / 2).toFixed(1);
      const cp2y = curr.y.toFixed(1);
      path += ` C ${cp1x} ${cp1y}, ${cp2x} ${cp2y}, ${curr.x} ${curr.y}`;
    }
    return path;
  });

  readonly sparklineAreaPath = computed(() => {
    const linePath = this.sparklineSvgPath();
    if (!linePath) return '';
    const padX = 8;
    const chartWidth = 320 - (padX * 2);
    return `${linePath} L ${padX + chartWidth} 55 L ${padX} 55 Z`;
  });

  readonly sparklineLastPoint = computed(() => {
    const pts = this.sparklinePoints();
    if (!pts || pts.length === 0) return { x: 312, y: 30, val: 0 };
    const max = Math.max(...pts, 1);
    const min = Math.min(...pts, 0);
    const range = max - min || 1;
    const padX = 8;
    const chartWidth = 320 - (padX * 2);
    const height = 55;
    const padTop = 8;
    const padBottom = 8;
    const usableHeight = height - padTop - padBottom;
    const lastVal = pts[pts.length - 1];
    const y = height - padBottom - ((lastVal - min) / range) * usableHeight;
    return { x: padX + chartWidth, y: Math.round(y * 10) / 10, val: lastVal };
  });

  // ── Computed ──────────────────────────────────────────────────────────────
  readonly activeUsers        = computed(() => this.users().filter(u => u.active !== false).length);
  readonly analystUsers       = computed(() => this.users().filter(u => u.role === 'analyst' || u.role === 'senior_analyst').length);
  readonly seniorAnalystUsers = computed(() => this.users().filter(u => u.role === 'senior_analyst').length);
  readonly viewerUsers        = computed(() => this.users().filter(u => u.role === 'viewer').length);
  readonly accountHealthPct   = computed(() => {
    const total = this.users().length;
    return total > 0 ? Math.round((this.activeUsers() / total) * 100) : 100;
  });
  readonly suspendedUsers     = computed(() => this.users().length - this.activeUsers());
  readonly onlineSensorCount  = computed(() => this.sensorKeys().filter(s => s.active).length);
  readonly totalSensorCount   = computed(() => this.sensorKeys().length);

  readonly sensorCoveragePct = computed(() => {
    const total = this.totalSensorCount();
    if (total === 0) return 100;
    return Math.round((this.onlineSensorCount() / total) * 100);
  });

  readonly totalThreatAlerts = computed(() =>
    this.criticalThreats() + this.highThreats() + this.mediumThreats() + this.lowThreats()
  );

  readonly zeroTrustStatus = computed<'OPTIMAL' | 'ELEVATED' | 'DEGRADED'>(() => {
    if (this.criticalThreats() > 0 || this.accountHealthPct() < 60) return 'DEGRADED';
    if (this.highThreats() > 0 || this.sensorCoveragePct() < 80) return 'ELEVATED';
    return 'OPTIMAL';
  });

  readonly postureScore = computed(() => {
    let score = 100;
    score -= (this.criticalThreats() * 20);
    score -= (this.highThreats() * 8);
    if (this.sensorCoveragePct() < 100) {
      score -= Math.round((100 - this.sensorCoveragePct()) * 0.3);
    }
    if (this.suspendedUsers() > 0) {
      score -= (this.suspendedUsers() * 5);
    }
    return Math.max(10, Math.min(100, score));
  });

  readonly threatClearancePct = computed(() => {
    if (this.criticalThreats() > 0) return Math.max(20, 100 - this.criticalThreats() * 25);
    if (this.highThreats() > 0) return Math.max(50, 100 - this.highThreats() * 10);
    return 100;
  });

  readonly seatBarSlots = computed(() => Array.from({ length: Math.max(this.users().length, 1) }, (_, i) => i));

  readonly topActiveSensors = computed(() => {
    const counts = this.sensorEventCounts();
    return [...this.sensorKeys()]
      .sort((a, b) => {
        if (a.active !== b.active) return a.active ? -1 : 1;
        return (counts[b.key_prefix] || 0) - (counts[a.key_prefix] || 0);
      })
      .slice(0, 4);
  });

  readonly permissionCategories = computed(() =>
    buildPermissionCategories(this._tenantFeatures())
  );

  readonly lineChartOptions: any = {
    responsive: true,
    maintainAspectRatio: false,
    interaction: { mode: 'index', intersect: false },
    plugins: {
      legend: { display: false },
      tooltip: {
        backgroundColor: '#07070b', titleColor: '#ffffff', bodyColor: '#cbd5e1',
        borderColor: 'rgba(152,10,187,0.45)', borderWidth: 1, padding: 12, cornerRadius: 8
      }
    },
    scales: {
      x: {
        grid: { color: 'rgba(255, 255, 255, 0.04)', drawBorder: false },
        ticks: { color: '#64748b', font: { family: 'JetBrains Mono', size: 10 } }
      },
      y: {
        grid: { color: 'rgba(255, 255, 255, 0.04)', drawBorder: false },
        ticks: { color: '#64748b', font: { family: 'JetBrains Mono', size: 10 }, precision: 0 }
      }
    },
    elements: {
      line: { tension: 0.38, borderWidth: 3 },
      point: { radius: 3, hoverRadius: 6 }
    }
  };

  readonly barChartOptions: any = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: { display: false },
      tooltip: {
        backgroundColor: '#07070b', titleColor: '#ffffff', bodyColor: '#cbd5e1',
        borderColor: 'rgba(152,10,187,0.45)', borderWidth: 1, padding: 12, cornerRadius: 8
      }
    },
    scales: {
      x: {
        grid: { display: false },
        ticks: { color: '#64748b', font: { family: 'Inter', size: 10.5 } }
      },
      y: {
        grid: { color: 'rgba(255, 255, 255, 0.04)', drawBorder: false },
        ticks: { color: '#64748b', font: { family: 'JetBrains Mono', size: 10 }, precision: 0 }
      }
    }
  };

  private telemetryTickerTimer: any = null;
  private viewReady = false;
  private usersLoaded = false;
  private sensorsLoaded = false;
  private assignmentsLoaded = false;

  trackByIndex(i: number) { return i; }

  constructor(
    private api: Api,
    private auth: AuthService,
    private tenantStatus: TenantStatusService,
    private router: Router,
  ) {
    effect(() => {
      const keys = this.tenantStatus.sensorKeys();
      if (!this.tenantStatus.sensorKeysLoaded()) return;
      const tid = this.tenantId;
      this.sensorKeys.set(keys.filter((k: any) => k.tenant_id === tid && k.active !== false));
      this.sensorsLoaded = true;
      this.maybeInitTopology();
    });
  }

  ngOnInit() {
    if (!this.tenantId) {
      const user = this.auth.getUser();
      this.tenantId = user?.tenant_id || 'default';
      if (!this.tenantName || this.tenantName === 'Organization') {
        this.tenantName = (this.tenantId.split(/[-_]/).filter(Boolean)
          .map((p: string) => p.charAt(0).toUpperCase() + p.slice(1)).join(' ')) || 'Organization';
      }
    }
    if (!this._tenantFeatures().length) {
      this._tenantFeatures.set(this.auth.getTenantFeatures());
    }
    this.loadUsers();
    this.loadSensorData();
    this.loadIngestStats();
    this.startIngestRefresh();
  }

  ngAfterViewInit() {
    setTimeout(() => {
      this.viewReady = true;
      this.maybeInitTopology();
    }, 80);
  }

  ngOnDestroy() {
    if (this.telemetryTickerTimer) clearInterval(this.telemetryTickerTimer);
    this.disposeThreeCyberTopology();
  }

  openAddUser() {
    this.router.navigate(['/tenant-admin/users'], { queryParams: { action: 'create' } });
  }

  openManageSensors() {
    this.router.navigate(['/tenant-admin/users'], { queryParams: { tab: 'sensors' } });
  }

  onCardMouseMove(event: MouseEvent): void {
    const card = event.currentTarget as HTMLElement;
    if (!card) return;
    const rect = card.getBoundingClientRect();
    const x = event.clientX - rect.left;
    const y = event.clientY - rect.top;
    const centerX = rect.width / 2;
    const centerY = rect.height / 2;
    const rotateX = ((y - centerY) / centerY) * -7.5;
    const rotateY = ((x - centerX) / centerX) * 7.5;
    card.style.setProperty('--rot-x', `${rotateX.toFixed(2)}deg`);
    card.style.setProperty('--rot-y', `${rotateY.toFixed(2)}deg`);
    card.style.setProperty('--shine-x', `${((x / rect.width) * 100).toFixed(1)}%`);
    card.style.setProperty('--shine-y', `${((y / rect.height) * 100).toFixed(1)}%`);
    card.style.setProperty('--shine-opacity', '1');
    card.style.setProperty('--hover-scale', '1.015');
    card.style.setProperty('--hover-lift', '10px');
  }

  onCardMouseLeave(event: MouseEvent): void {
    const card = event.currentTarget as HTMLElement;
    if (!card) return;
    card.style.setProperty('--rot-x', '0deg');
    card.style.setProperty('--rot-y', '0deg');
    card.style.setProperty('--shine-opacity', '0');
    card.style.setProperty('--hover-scale', '1');
    card.style.setProperty('--hover-lift', '0px');
  }

  sensorEventRate(sensor: SensorKey): number {
    return this.sensorEventCounts()[sensor.key_prefix] || 0;
  }

  resetThreeCamera() {
    if (this.threeMeshGroup) {
      this.threeMeshGroup.rotation.set(0.25, 0, 0);
    }
  }

  setThreeMode(mode: 'full' | 'wireframe' | 'particles' | 'core') {
    this.threeVisualMode.set(mode);
    if (!this.points || !this.sensorPoints || !this.coreMesh || !this.ring1 || !this.ring2) return;
    const setIconsVisible = (v: boolean) => {
      this.points!.visible = v;
      this.sensorPoints!.visible = v;
    };
    const setLinesVisible = (v: boolean) => {
      if (this.assignmentLines) this.assignmentLines.visible = v;
      if (this.coreLines) this.coreLines.visible = v;
      if (this.energyPoints) this.energyPoints.visible = v;
    };
    if (mode === 'full') {
      setIconsVisible(true);
      setLinesVisible(true);
      this.coreMesh.visible = true;
      this.ring1.visible = true;
      this.ring2.visible = true;
    } else if (mode === 'wireframe') {
      setIconsVisible(false);
      setLinesVisible(true);
      this.coreMesh.visible = true;
      this.ring1.visible = true;
      this.ring2.visible = true;
    } else if (mode === 'particles') {
      setIconsVisible(true);
      setLinesVisible(true);
      this.coreMesh.visible = true;
      this.ring1.visible = false;
      this.ring2.visible = false;
    } else if (mode === 'core') {
      setIconsVisible(false);
      setLinesVisible(false);
      this.coreMesh.visible = true;
      this.ring1.visible = true;
      this.ring2.visible = true;
    }
  }

  triggerPulseWave() {
    this.pulseScale = 0.5;
    this.pulseOpacity = 0.95;
  }

  setFeedFilter(filter: 'all' | 'auth' | 'sensor' | 'policy') {
    this.feedFilter.set(filter);
  }

  setAuthTimeframe(tf: '6h' | '12h' | '24h' | '7d') {
    this.authTimeframe.set(tf);
    this.updateCharts();
  }

  loadIngestStats() {
    // each module from its own server, and only the ones this client has
    const has = (m: IngestModule) => this.ingestModules().includes(m);
    const logs = has('siem') || has('edr');
    const orNull = catchError((e: unknown) => { reportRxjsError(e); return of(null); });
    forkJoin({
      ingest: logs ? this.api.getIngest().pipe(orNull) : of(null),
      stats: logs ? this.api.getStats().pipe(orNull) : of(null),
      ndr: has('ndr') ? this.api.getNdrStats().pipe(orNull) : of(null),
      ndrPoints: has('ndr') ? this.api.getNdrStatsTimeline().pipe(orNull) : of(null),
    }).subscribe(({ ingest, stats, ndr, ndrPoints }: any) => {
      this.ingestPerMinute.set({ siem: ingest?.siem ?? null, edr: ingest?.edr ?? null, ndr: ndrPoints?.length ? ndrPoints : null });
      this.ingestHits1h.set((Number(ingest?.alerts_1h) || 0) + (Number(ndr?.hits_1h) || 0));
      this.ingestEventsTotal.set((Number(stats?.total_events) || 0) + (Number(ndr?.events_total) || 0));
      this.ingestLoaded.set(true);
    });
    forkJoin([
      this.api.getSeverity().pipe(orNull),
      // the last 7 days, as the SIEM's
      has('ndr') ? this.api.getNdrHitsTimeline('7d').pipe(orNull) : of(null),
    ]).subscribe(([siem, ndr]: any[]) => {
      if (!siem && !ndr) return;
      const sum = (level: string) => [siem, ...(ndr?.buckets ?? [])].reduce((n, s) => n + (Number(s?.[level]) || 0), 0);
      this.criticalThreats.set(sum('critical'));
      this.highThreats.set(sum('high'));
      this.mediumThreats.set(sum('medium'));
      this.lowThreats.set(sum('low'));
    });
    this.api.getSensorEventCounts().subscribe({
      next: (counts) => this.sensorEventCounts.set(counts || {}),
      error: reportRxjsError,
    });
    this.api.getSensorRecentIps().subscribe({
      next: (ips) => this.sensorIps.set(ips || {}),
      error: reportRxjsError,
    });
  }

  startIngestRefresh() {
    if (this.telemetryTickerTimer) clearInterval(this.telemetryTickerTimer);
    this.telemetryTickerTimer = setInterval(() => {
      this.loadIngestStats();
    }, 30000);
  }

  loadUsers() {
    this.loading.set(true);
    this.api.getUsers().subscribe({
      next: (data: any) => {
        const tid = this.tenantId;
        this.users.set(
          (data.users || [])
            .filter((u: OverviewTenantUser) => u.tenant_id === tid)
            .filter((u: OverviewTenantUser) => this.isManageableTenantUser(u))
            .map((u: OverviewTenantUser) => ({
              ...u,
              active: u.active !== false,
              permissions: Array.isArray(u.permissions)
                ? u.permissions
                : typeof u.permissions === 'string'
                  ? u.permissions.split(',').map(p => p.trim()).filter(Boolean)
                  : [],
              created_at: this.toUtcIsoString(u.created_at),
            }))
        );
        this.updateCharts();
        this.seedLiveAuditFeed();
        this.loading.set(false);
        this.usersLoaded = true;
        this.maybeInitTopology();
      },
      error: () => {
        this.loading.set(false);
        this.usersLoaded = true;
        this.maybeInitTopology();
      },
    });
  }

  loadSensorData() {
    this.tenantStatus.startPolling();
    this.api.getSensorAssignments().subscribe({
      next: (res) => {
        this.sensorAssignments.set(res.assignments || []);
        this.assignmentsLoaded = true;
        this.maybeInitTopology();
      },
      error: () => {
        this.assignmentsLoaded = true;
        this.maybeInitTopology();
      }
    });
  }

  private isManageableTenantUser(user: OverviewTenantUser) {
    if (['admin', 'super_admin', 'tenant_admin'].includes(user.role)) return false;
    const me = this.auth.getUser();
    return user.id !== me?.id && user.username !== me?.username;
  }

  private getRoleLabel(role: string) {
    if (role === 'senior_analyst') return 'Senior Analyst';
    if (role === 'viewer') return 'Viewer';
    return 'Analyst';
  }

  private toUtcIsoString(value?: string): string | undefined {
    if (!value) return value;
    const normalized = value.includes('T') ? value : value.replace(' ', 'T');
    return /Z$|[+-]\d{2}:\d{2}$/.test(normalized) ? normalized : `${normalized}Z`;
  }

  private bucketByCreatedAt(list: OverviewTenantUser[], numBuckets: number, stepMs: number): number[] {
    const now = Date.now();
    const start = now - numBuckets * stepMs;
    const counts = new Array(numBuckets).fill(0);
    for (const u of list) {
      if (!u.created_at) continue;
      const t = new Date(u.created_at).getTime();
      if (Number.isNaN(t) || t < start || t > now) continue;
      const idx = Math.min(numBuckets - 1, Math.max(0, Math.floor((t - start) / stepMs)));
      counts[idx]++;
    }
    return counts;
  }

  private updateCharts() {
    const list = this.users();
    const tf = this.authTimeframe();
    const bucketPlan: Record<string, { count: number; stepMs: number; unit: 'h' | 'd' }> = {
      '6h':  { count: 6,  stepMs: 3_600_000,      unit: 'h' },
      '12h': { count: 6,  stepMs: 2 * 3_600_000,  unit: 'h' },
      '24h': { count: 12, stepMs: 2 * 3_600_000,  unit: 'h' },
      '7d':  { count: 7,  stepMs: 24 * 3_600_000, unit: 'd' },
    };
    const plan = bucketPlan[tf] || bucketPlan['24h'];
    const counts = this.bucketByCreatedAt(list, plan.count, plan.stepMs);
    const unitMs = plan.unit === 'd' ? 86_400_000 : 3_600_000;
    const labels = Array.from({ length: plan.count }, (_, i) => {
      const stepsAgo = (plan.count - 1 - i) * (plan.stepMs / unitMs);
      return stepsAgo === 0 ? (plan.unit === 'd' ? 'Today' : 'Now') : `-${stepsAgo}${plan.unit}`;
    });

    this.authTimelineChartData.set({
      labels,
      datasets: [
        {
          label: 'Accounts Created',
          data: counts,
          borderColor: '#e879f9',
          backgroundColor: 'transparent',
          fill: false,
          pointBackgroundColor: '#e879f9',
          pointBorderColor: '#0a0a0f',
          pointBorderWidth: 2
        }
      ]
    });

    const categories = this.permissionCategories();
    const hasAnyOf = (u: OverviewTenantUser, keys: Set<string>) => {
      const perms = Array.isArray(u.permissions) ? u.permissions : [];
      return perms.some(p => keys.has(splitLevel(p)[0]));
    };
    this.clearanceBarChartData.set({
      labels: categories.map(c => c.title),
      datasets: [
        {
          label: 'Analyst Tier',
          data: categories.map(c => {
            const keys = new Set(c.options.map(o => o.key));
            return list.filter(u => u.role === 'analyst' && hasAnyOf(u, keys)).length;
          }),
          backgroundColor: '#e879f9',
          borderRadius: 6
        },
        {
          label: 'Senior Analyst Tier',
          data: categories.map(c => {
            const keys = new Set(c.options.map(o => o.key));
            return list.filter(u => u.role === 'senior_analyst' && hasAnyOf(u, keys)).length;
          }),
          backgroundColor: '#7c3aed',
          borderRadius: 6
        }
      ]
    });
  }

  private formatRelativeTime(ts: number): string {
    const diffMs = Date.now() - ts;
    if (diffMs < 60000) return 'Just now';
    const mins = Math.floor(diffMs / 60000);
    if (mins < 60) return `${mins}m ago`;
    const hours = Math.floor(mins / 60);
    if (hours < 24) return `${hours}h ago`;
    const days = Math.floor(hours / 24);
    return `${days}d ago`;
  }

  private seedLiveAuditFeed() {
    const events: any[] = [];
    for (const u of this.users()) {
      if (!u.created_at) continue;
      const ts = new Date(u.created_at).getTime();
      if (Number.isNaN(ts)) continue;
      events.push({
        id: `created-${u.id}`,
        type: 'auth',
        title: 'Account Created',
        subtitle: `${u.username} · ${this.getRoleLabel(u.role)}`,
        badge: 'CREATED',
        badgeClass: 'badge-valid',
        time: this.formatRelativeTime(ts),
        ts,
      });
    }
    this.api.getActiveSessions().subscribe({
      next: (data: any) => {
        const sessions: any[] = data?.sessions || [];
        const ipMap: Record<string, string> = {};
        for (const s of sessions) {
          if (s.username && s.ip) ipMap[s.username] = s.ip;
          const ts = (Number(s.login_time) || 0) * 1000;
          events.push({
            id: `session-${s.jti}`,
            type: 'auth',
            title: 'Session Active',
            subtitle: `${s.username}${s.ip ? ' · ' + s.ip : ''}${s.device ? ' · ' + s.device : ''}`,
            badge: 'ACTIVE',
            badgeClass: 'badge-sync',
            time: ts ? this.formatRelativeTime(ts) : 'Just now',
            ts: ts || Date.now(),
          });
        }
        this.userSessionIps.set(ipMap);
        events.sort((a, b) => b.ts - a.ts);
        this.liveAuditEvents.set(events.slice(0, 10));
      },
      error: () => {
        events.sort((a, b) => b.ts - a.ts);
        this.liveAuditEvents.set(events.slice(0, 10));
      },
    });
  }

  private maybeInitTopology() {
    if (this.viewReady && this.usersLoaded && this.sensorsLoaded && this.assignmentsLoaded) {
      this.initThreeCyberTopology();
    }
  }

  private makeGlowTexture(): THREE.CanvasTexture {
    const size = 128;
    const c = size / 2;
    const canvas = document.createElement('canvas');
    canvas.width = size;
    canvas.height = size;
    const ctx = canvas.getContext('2d')!;
    const grad = ctx.createRadialGradient(c, c, 0, c, c, c);
    grad.addColorStop(0, 'rgba(255,255,255,0.9)');
    grad.addColorStop(0.35, 'rgba(255,255,255,0.35)');
    grad.addColorStop(1, 'rgba(255,255,255,0)');
    ctx.fillStyle = grad;
    ctx.fillRect(0, 0, size, size);
    const tex = new THREE.CanvasTexture(canvas);
    tex.needsUpdate = true;
    return tex;
  }

  private makeDotTexture(shape: 'person' | 'chip'): THREE.CanvasTexture {
    const size = 64;
    const c = size / 2;
    const canvas = document.createElement('canvas');
    canvas.width = size;
    canvas.height = size;
    const ctx = canvas.getContext('2d')!;

    const glow = ctx.createRadialGradient(c, c, size * 0.14, c, c, size * 0.5);
    glow.addColorStop(0, 'rgba(255,255,255,0.55)');
    glow.addColorStop(1, 'rgba(255,255,255,0)');
    ctx.fillStyle = glow;
    ctx.fillRect(0, 0, size, size);

    ctx.fillStyle = '#ffffff';
    ctx.strokeStyle = '#ffffff';

    if (shape === 'person') {
      ctx.beginPath();
      ctx.arc(c, size * 0.35, size * 0.14, 0, Math.PI * 2);
      ctx.fill();
      ctx.beginPath();
      ctx.arc(c, size * 0.86, size * 0.28, Math.PI, 0, false);
      ctx.fill();
    } else {
      const bodyR = size * 0.19;
      const bx = c - bodyR, by = c - bodyR, bw = bodyR * 2, bh = bodyR * 2;
      ctx.lineWidth = size * 0.045;
      ctx.beginPath();
      (ctx as any).roundRect ? (ctx as any).roundRect(bx, by, bw, bh, size * 0.04) : ctx.rect(bx, by, bw, bh);
      ctx.stroke();
      ctx.beginPath();
      ctx.arc(c, c, size * 0.06, 0, Math.PI * 2);
      ctx.fill();
      const pinLen = size * 0.11;
      ctx.lineWidth = size * 0.04;
      [[0, -1], [0, 1], [-1, 0], [1, 0]].forEach(([dx, dy]) => {
        ctx.beginPath();
        ctx.moveTo(c + dx * bodyR, c + dy * bodyR);
        ctx.lineTo(c + dx * (bodyR + pinLen), c + dy * (bodyR + pinLen));
        ctx.stroke();
      });
    }

    const tex = new THREE.CanvasTexture(canvas);
    tex.needsUpdate = true;
    return tex;
  }

  private disposeThreeCyberTopology() {
    if (this.threeAnimId) cancelAnimationFrame(this.threeAnimId);
    if (this.threeResizeObs) this.threeResizeObs.disconnect();
    for (const fn of this.threeCleanupFns) fn();
    this.threeCleanupFns = [];
    if (this.threeRenderer) {
      this.threeRenderer.dispose();
      this.threeRenderer.forceContextLoss();
    }
    this.threeAnimId = undefined;
    this.threeResizeObs = undefined;
    this.threeRenderer = undefined;
    this.threeScene = undefined;
    this.threeCamera = undefined;
    this.threeMeshGroup = undefined;
    this.coreMesh = undefined;
    this.ring1 = undefined;
    this.ring2 = undefined;
    this.points = undefined;
    this.sensorPoints = undefined;
    this.pulseRing = undefined;
    this.assignmentLines = undefined;
    this.coreLines = undefined;
    this.energyPoints = undefined;
    this.meshUserPositions = undefined;
    this.meshSensorPositions = undefined;
  }

  private rebuildAssignmentLines() {
    if (!this.threeMeshGroup || !this.meshUserPositions || !this.meshSensorPositions) return;

    if (this.assignmentLines) {
      this.threeMeshGroup.remove(this.assignmentLines);
      this.assignmentLines.geometry.dispose();
      (this.assignmentLines.material as THREE.Material).dispose();
      this.assignmentLines = undefined;
    }

    const positions: number[] = [];
    const colors: number[] = [];
    const cLink = new THREE.Color(0xd946ef);
    const userPos = this.meshUserPositions;
    const sensorPos = this.meshSensorPositions;
    for (const a of this.sensorAssignments()) {
      const uIdx = this.meshUsersSnapshot.findIndex(u => u.id === a.user_id);
      const sIdx = this.meshSensorsSnapshot.findIndex(s => s.key_prefix === a.sensor_id);
      if (uIdx === -1 || sIdx === -1) continue;
      positions.push(
        userPos[uIdx * 3], userPos[uIdx * 3 + 1], userPos[uIdx * 3 + 2],
        sensorPos[sIdx * 3], sensorPos[sIdx * 3 + 1], sensorPos[sIdx * 3 + 2],
      );
      colors.push(cLink.r, cLink.g, cLink.b, cLink.r, cLink.g, cLink.b);
    }
    if (positions.length === 0) return;

    const lineGeo = new THREE.BufferGeometry();
    lineGeo.setAttribute('position', new THREE.Float32BufferAttribute(positions, 3));
    lineGeo.setAttribute('color', new THREE.Float32BufferAttribute(colors, 3));
    const lineMat = new THREE.LineBasicMaterial({
      vertexColors: true,
      transparent: true,
      opacity: 0.55,
      depthTest: false,
      blending: THREE.AdditiveBlending,
    });
    const assignmentLines = new THREE.LineSegments(lineGeo, lineMat);
    assignmentLines.renderOrder = 998;
    assignmentLines.visible = this.threeVisualMode() !== 'core';
    this.threeMeshGroup.add(assignmentLines);
    this.assignmentLines = assignmentLines;
  }

  private initThreeCyberTopology() {
    const host = this.threeCanvasRef?.nativeElement;
    if (!host) return;
    if (this.threeRenderer) {
      this.resizeThree();
      return;
    }

    try {
      const scene = new THREE.Scene();
      this.threeScene = scene;

      const rect = host.getBoundingClientRect();
      const w = Math.max(rect.width, 320);
      const h = Math.max(rect.height, 240);

      const camera = new THREE.PerspectiveCamera(45, w / h, 0.1, 100);
      camera.position.set(0, 0, 8.5);
      this.threeCamera = camera;

      const renderer = new THREE.WebGLRenderer({ alpha: true, antialias: true, powerPreference: 'high-performance' });
      renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.5));
      renderer.setSize(w, h, false);
      renderer.setClearColor(0x000000, 0);
      renderer.domElement.style.width = '100%';
      renderer.domElement.style.height = '100%';
      renderer.domElement.style.display = 'block';
      host.appendChild(renderer.domElement);
      this.threeRenderer = renderer;

      renderer.domElement.addEventListener('webglcontextlost', (e) => {
        e.preventDefault();
        if (this.threeAnimId) { cancelAnimationFrame(this.threeAnimId); this.threeAnimId = undefined; }
      }, false);
      renderer.domElement.addEventListener('webglcontextrestored', () => {
        this.disposeThreeCyberTopology();
        this.initThreeCyberTopology();
      }, false);

      const starCount = 240;
      const starPositions = new Float32Array(starCount * 3);
      for (let i = 0; i < starCount; i++) {
        const r = 6 + Math.random() * 6;
        const theta = Math.random() * Math.PI * 2;
        const phi = Math.acos((Math.random() * 2) - 1);
        starPositions[i * 3] = r * Math.sin(phi) * Math.cos(theta);
        starPositions[i * 3 + 1] = r * Math.sin(phi) * Math.sin(theta);
        starPositions[i * 3 + 2] = r * Math.cos(phi);
      }
      const starGeo = new THREE.BufferGeometry();
      starGeo.setAttribute('position', new THREE.BufferAttribute(starPositions, 3));
      const starMat = new THREE.PointsMaterial({
        color: 0xffffff,
        size: 0.045,
        transparent: true,
        opacity: 0.55,
        sizeAttenuation: true,
      });
      scene.add(new THREE.Points(starGeo, starMat));

      const group = new THREE.Group();
      this.threeMeshGroup = group;
      group.rotation.set(0.25, 0, 0);
      scene.add(group);

      const coreGeo = new THREE.SphereGeometry(0.85, 16, 16);
      const coreMat = new THREE.MeshBasicMaterial({
        color: 0x10b981,
        wireframe: true,
        transparent: true,
        opacity: 0.55
      });
      const coreMesh = new THREE.Mesh(coreGeo, coreMat);
      group.add(coreMesh);
      this.coreMesh = coreMesh;

      const coreGlowMat = new THREE.SpriteMaterial({
        map: this.makeGlowTexture(),
        color: 0x10b981,
        transparent: true,
        opacity: 0.5,
        depthWrite: false,
        blending: THREE.AdditiveBlending,
      });
      const coreGlow = new THREE.Sprite(coreGlowMat);
      coreGlow.scale.set(3.2, 3.2, 1);
      coreGlow.renderOrder = -1;
      group.add(coreGlow);

      const ring1Geo = new THREE.TorusGeometry(3.1, 0.025, 16, 80);
      const ring1Mat = new THREE.MeshBasicMaterial({ color: 0xa855f7, transparent: true, opacity: 0.5 });
      const ring1 = new THREE.Mesh(ring1Geo, ring1Mat);
      ring1.rotation.x = Math.PI / 2.3;
      group.add(ring1);
      this.ring1 = ring1;

      const ring2Geo = new THREE.TorusGeometry(3.4, 0.02, 16, 80);
      const ring2Mat = new THREE.MeshBasicMaterial({ color: 0xe879f9, transparent: true, opacity: 0.4 });
      const ring2 = new THREE.Mesh(ring2Geo, ring2Mat);
      ring2.rotation.y = Math.PI / 3;
      ring2.rotation.x = Math.PI / 5;
      group.add(ring2);
      this.ring2 = ring2;

      const pRingGeo = new THREE.RingGeometry(0.8, 0.95, 36);
      const pRingMat = new THREE.MeshBasicMaterial({ color: 0xe879f9, transparent: true, opacity: 0, side: THREE.DoubleSide });
      const pRing = new THREE.Mesh(pRingGeo, pRingMat);
      group.add(pRing);
      this.pulseRing = pRing;

      const cAnalyst = new THREE.Color(0xe879f9);
      const cSenior  = new THREE.Color(0x980abb);
      const cViewer  = new THREE.Color(0x6366f1);
      const cOnline  = new THREE.Color(0x10b981);
      const cOffline = new THREE.Color(0xf59e0b);

      const realUsers = this.users();
      const realSensors = this.sensorKeys();

      const randomPoint = (): [number, number, number] => {
        const radius = 1.4 + Math.random() * 2.0;
        const theta = Math.random() * Math.PI * 2;
        const phi = Math.acos((Math.random() * 2) - 1);
        return [
          radius * Math.sin(phi) * Math.cos(theta),
          radius * Math.sin(phi) * Math.sin(theta),
          radius * Math.cos(phi),
        ];
      };

      const buildPoints = (
        count: number,
        colorFor: (i: number) => THREE.Color,
        texture: THREE.CanvasTexture,
      ): { points: THREE.Points; positions: Float32Array } => {
        const positions = new Float32Array(Math.max(count, 1) * 3);
        const colors = new Float32Array(Math.max(count, 1) * 3);
        for (let i = 0; i < count; i++) {
          const [x, y, z] = randomPoint();
          positions[i * 3] = x;
          positions[i * 3 + 1] = y;
          positions[i * 3 + 2] = z;
          const col = colorFor(i);
          colors[i * 3] = col.r;
          colors[i * 3 + 1] = col.g;
          colors[i * 3 + 2] = col.b;
        }
        const geo = new THREE.BufferGeometry();
        geo.setAttribute('position', new THREE.BufferAttribute(positions, 3));
        geo.setAttribute('color', new THREE.BufferAttribute(colors, 3));
        if (count === 0) geo.setDrawRange(0, 0);
        const mat = new THREE.PointsMaterial({
          size: 0.75,
          map: texture,
          vertexColors: true,
          transparent: true,
          alphaTest: 0.3,
          opacity: 1,
          sizeAttenuation: true,
          depthTest: false,
          blending: THREE.NormalBlending,
        });
        return { points: new THREE.Points(geo, mat), positions };
      };

      const userBuild = buildPoints(
        realUsers.length,
        (i) => {
          const role = realUsers[i].role;
          return role === 'senior_analyst' ? cSenior : role === 'viewer' ? cViewer : cAnalyst;
        },
        this.makeDotTexture('person'),
      );
      const userPoints = userBuild.points;
      userPoints.renderOrder = 999;
      group.add(userPoints);
      this.points = userPoints;

      const sensorBuild = buildPoints(
        realSensors.length,
        (i) => (realSensors[i].active ? cOnline : cOffline),
        this.makeDotTexture('chip'),
      );
      const sensorPoints = sensorBuild.points;
      sensorPoints.renderOrder = 999;
      group.add(sensorPoints);
      this.sensorPoints = sensorPoints;

      this.meshUserPositions = userBuild.positions;
      this.meshSensorPositions = sensorBuild.positions;
      this.rebuildAssignmentLines();

      const cCoreGlow = new THREE.Color(0x10b981);
      const coreLinePositions: number[] = [];
      const coreLineColors: number[] = [];
      const spokeEndColors: THREE.Color[] = [];
      this.spokeEnds = [];
      const addCoreSpoke = (x: number, y: number, z: number, endColor: THREE.Color) => {
        coreLinePositions.push(0, 0, 0, x, y, z);
        coreLineColors.push(cCoreGlow.r, cCoreGlow.g, cCoreGlow.b, endColor.r, endColor.g, endColor.b);
        this.spokeEnds.push({ x, y, z, phase: Math.random() });
        spokeEndColors.push(endColor);
      };
      for (let i = 0; i < realUsers.length; i++) {
        const role = realUsers[i].role;
        const endColor = role === 'senior_analyst' ? cSenior : role === 'viewer' ? cViewer : cAnalyst;
        addCoreSpoke(userBuild.positions[i * 3], userBuild.positions[i * 3 + 1], userBuild.positions[i * 3 + 2], endColor);
      }
      for (let i = 0; i < realSensors.length; i++) {
        const endColor = realSensors[i].active ? cOnline : cOffline;
        addCoreSpoke(sensorBuild.positions[i * 3], sensorBuild.positions[i * 3 + 1], sensorBuild.positions[i * 3 + 2], endColor);
      }
      if (coreLinePositions.length > 0) {
        const coreLineGeo = new THREE.BufferGeometry();
        coreLineGeo.setAttribute('position', new THREE.Float32BufferAttribute(coreLinePositions, 3));
        coreLineGeo.setAttribute('color', new THREE.Float32BufferAttribute(coreLineColors, 3));
        const coreLineMat = new THREE.LineBasicMaterial({
          vertexColors: true,
          transparent: true,
          opacity: 0.6,
          depthTest: false,
          blending: THREE.AdditiveBlending,
        });
        const coreLines = new THREE.LineSegments(coreLineGeo, coreLineMat);
        coreLines.renderOrder = 997;
        group.add(coreLines);
        this.coreLines = coreLines;
      }

      if (this.spokeEnds.length > 0) {
        const energyGeo = new THREE.BufferGeometry();
        const energyPositions = new Float32Array(this.spokeEnds.length * 3);
        const energyColors = new Float32Array(this.spokeEnds.length * 3);
        spokeEndColors.forEach((col, i) => {
          energyColors[i * 3] = col.r;
          energyColors[i * 3 + 1] = col.g;
          energyColors[i * 3 + 2] = col.b;
        });
        energyGeo.setAttribute('position', new THREE.BufferAttribute(energyPositions, 3));
        energyGeo.setAttribute('color', new THREE.BufferAttribute(energyColors, 3));
        const energyMat = new THREE.PointsMaterial({
          size: 0.16,
          map: this.makeGlowTexture(),
          vertexColors: true,
          transparent: true,
          opacity: 1,
          depthTest: false,
          sizeAttenuation: true,
          blending: THREE.AdditiveBlending,
        });
        const energyPoints = new THREE.Points(energyGeo, energyMat);
        energyPoints.renderOrder = 996;
        group.add(energyPoints);
        this.energyPoints = energyPoints;
      }

      this.meshUsersSnapshot = realUsers;
      this.meshSensorsSnapshot = realSensors;
      this.raycaster.params.Points = { threshold: 0.2 };

      const onPointerDown = (e: MouseEvent | TouchEvent) => {
        this.isPointerDown = true;
        const clientX = 'touches' in e ? e.touches[0].clientX : e.clientX;
        const clientY = 'touches' in e ? e.touches[0].clientY : e.clientY;
        this.prevPointerX = clientX;
        this.prevPointerY = clientY;
      };
      const onPointerMove = (e: MouseEvent | TouchEvent) => {
        if (!this.isPointerDown || !this.threeMeshGroup) return;
        const clientX = 'touches' in e ? e.touches[0].clientX : e.clientX;
        const clientY = 'touches' in e ? e.touches[0].clientY : e.clientY;
        const dx = clientX - this.prevPointerX;
        const dy = clientY - this.prevPointerY;
        this.threeMeshGroup.rotation.y += dx * 0.008;
        this.threeMeshGroup.rotation.x += dy * 0.008;
        this.prevPointerX = clientX;
        this.prevPointerY = clientY;
      };
      const onPointerUp = () => { this.isPointerDown = false; };
      const onWheel = (e: WheelEvent) => {
        e.preventDefault();
        camera.position.z = Math.min(14, Math.max(3.5, camera.position.z + e.deltaY * 0.01));
      };
      const onHoverMove = (e: MouseEvent) => {
        if (this.isPointerDown || !this.points || !this.sensorPoints) {
          this.hoveredNode.set(null);
          return;
        }
        const r = host.getBoundingClientRect();
        this.mouseNdc.x = ((e.clientX - r.left) / r.width) * 2 - 1;
        this.mouseNdc.y = -((e.clientY - r.top) / r.height) * 2 + 1;
        this.raycaster.setFromCamera(this.mouseNdc, camera);
        const hits = this.raycaster.intersectObjects([this.points, this.sensorPoints], false);
        const hit = hits[0];
        if (!hit || hit.index === undefined) {
          this.hoveredNode.set(null);
          return;
        }
        if (hit.object === this.points) {
          const u = this.meshUsersSnapshot[hit.index];
          if (u) {
            this.hoveredNode.set({
              type: 'user',
              name: u.username,
              sub: this.getRoleLabel(u.role),
              ip: this.userSessionIps()[u.username] || 'No active session',
            });
          }
        } else {
          const s = this.meshSensorsSnapshot[hit.index];
          if (s) {
            this.hoveredNode.set({
              type: 'sensor',
              name: s.name || s.key_prefix,
              sub: s.active ? 'Online' : 'Offline',
              ip: this.sensorIps()[s.key_prefix] || 'No traffic seen yet',
            });
          }
        }
        this.hoverTooltipPos.set({ x: e.clientX, y: e.clientY });
      };
      const onMouseLeave = () => this.hoveredNode.set(null);
      const onClick = () => this.triggerPulseWave();

      host.addEventListener('mousemove', onHoverMove);
      host.addEventListener('mouseleave', onMouseLeave);
      host.addEventListener('mousedown', onPointerDown as any);
      window.addEventListener('mousemove', onPointerMove as any);
      window.addEventListener('mouseup', onPointerUp);
      host.addEventListener('touchstart', onPointerDown as any, { passive: true });
      window.addEventListener('touchmove', onPointerMove as any, { passive: true });
      window.addEventListener('touchend', onPointerUp);
      host.addEventListener('wheel', onWheel, { passive: false });
      host.addEventListener('click', onClick);

      this.threeCleanupFns.push(
        () => host.removeEventListener('mousemove', onHoverMove),
        () => host.removeEventListener('mouseleave', onMouseLeave),
        () => host.removeEventListener('mousedown', onPointerDown as any),
        () => window.removeEventListener('mousemove', onPointerMove as any),
        () => window.removeEventListener('mouseup', onPointerUp),
        () => host.removeEventListener('touchstart', onPointerDown as any),
        () => window.removeEventListener('touchmove', onPointerMove as any),
        () => window.removeEventListener('touchend', onPointerUp),
        () => host.removeEventListener('wheel', onWheel),
        () => host.removeEventListener('click', onClick),
      );

      const resize = () => { this.resizeThree(); };
      this.threeResizeObs = new ResizeObserver(resize);
      this.threeResizeObs.observe(host);

      let clock = 0;
      const animate = () => {
        this.threeAnimId = requestAnimationFrame(animate);
        const spd = this.threeSpeed();
        clock += 0.015 * spd;
        if (!this.isPointerDown && this.threeMeshGroup) {
          this.threeMeshGroup.rotation.y += 0.005 * spd;
          this.threeMeshGroup.rotation.x += 0.0015 * spd;
        }
        ring1.rotation.z += 0.004 * spd;
        ring2.rotation.z -= 0.006 * spd;
        const scale = 1 + Math.sin(clock * 2) * 0.04;
        coreMesh.scale.set(scale, scale, scale);
        if (this.coreLines) {
          (this.coreLines.material as THREE.LineBasicMaterial).opacity = 0.5 + Math.sin(clock * 2) * 0.15;
        }
        if (this.energyPoints && this.spokeEnds.length) {
          const posAttr = this.energyPoints.geometry.attributes['position'] as THREE.BufferAttribute;
          for (let i = 0; i < this.spokeEnds.length; i++) {
            const s = this.spokeEnds[i];
            const t = (clock * 0.12 + s.phase) % 1;
            posAttr.setXYZ(i, s.x * t, s.y * t, s.z * t);
          }
          posAttr.needsUpdate = true;
        }

        if (this.pulseOpacity > 0 && this.pulseRing) {
          this.pulseScale += 0.08 * spd;
          this.pulseOpacity -= 0.015 * spd;
          this.pulseRing.scale.set(this.pulseScale, this.pulseScale, this.pulseScale);
          (this.pulseRing.material as THREE.MeshBasicMaterial).opacity = Math.max(0, this.pulseOpacity);
        }

        renderer.render(scene, camera);
      };
      animate();
    } catch (e) {
      console.warn('Three.js Cyber Topology initialization warning:', e);
    }
  }

  private resizeThree() {
    const host = this.threeCanvasRef?.nativeElement;
    if (!host || !this.threeCamera || !this.threeRenderer) return;
    const rect = host.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    this.threeCamera.aspect = rect.width / rect.height;
    this.threeCamera.updateProjectionMatrix();
    this.threeRenderer.setSize(rect.width, rect.height, false);
  }
}
