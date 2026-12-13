import {
  Component, Input, OnInit, OnDestroy, Optional, ChangeDetectionStrategy,
  signal, computed, effect, ViewEncapsulation
} from '@angular/core';
import { CommonModule, DatePipe } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { ActivatedRoute } from '@angular/router';
import {
  LucideAngularModule,
  Users as UsersLucide, UserPlus, ShieldCheck, Lock, Edit, Trash2, X, Save,
  Activity, ChartColumn, Shield, Search, ArrowUpDown, MoreVertical,
  LayoutDashboard, Bell, FileText, Radio, Network, Globe, Gem, Settings,
  UserCircle, ChevronRight, Server, FolderSearch, Bot, Cpu, Plus,
  AlertCircle, XCircle, ChevronDown, Check, RotateCcw,
  Database, ShieldAlert, ScrollText, Zap, Layers, Sparkles, TrendingUp,
  Bug, FileCheck, Terminal, Inbox, Eye, EyeOff, Copy
} from 'lucide-angular';
import { Api, SensorKey, SensorAssignment } from '../../../services/api/api';
import { AuthService } from '../../../services/auth/auth';
import { TenantStatusService } from '../../../services/tenant-status/tenant-status';
import { Subscription } from 'rxjs';
import { BaseChartDirective } from 'ng2-charts';
import {
  buildPermissionCategories,
  PermissionCategory,
  PermissionOption,
  TENANT_PERMISSION_OPTIONS,
} from '../tenant-permissions';

export type { PermissionCategory };
interface TenantUser {
  id: string;
  username: string;
  role: string;
  tenant_id: string;
  created_at?: string;
  active?: boolean;
  permissions?: string[] | string;
}

@Component({
  selector: 'app-users',
  standalone: true,
  changeDetection: ChangeDetectionStrategy.OnPush,
  encapsulation: ViewEncapsulation.None,
  imports: [CommonModule, FormsModule, LucideAngularModule, BaseChartDirective, DatePipe],
  templateUrl: './users.html',
  styleUrl: './users.css',
})
export class UsersSection implements OnInit, OnDestroy {
  @Input() tenantId = '';
  @Input() tenantName = 'Organization';
  @Input() set tenantFeatures(v: string[]) { if (v?.length) this._tenantFeatures.set(v); }
  private readonly _tenantFeatures = signal<string[]>([]);

  UsersIcon        = UsersLucide;
  UserPlusIcon     = UserPlus;
  ShieldIcon       = ShieldCheck;
  LockIcon         = Lock;
  EditIcon         = Edit;
  TrashIcon        = Trash2;
  XIcon            = X;
  SaveIcon         = Save;
  ActivityIcon     = Activity;
  ChartIcon        = ChartColumn;
  ShieldIconAlt    = Shield;
  SearchIcon       = Search;
  SortIcon         = ArrowUpDown;
  MoreIcon         = MoreVertical;
  LayoutDashboardIcon = LayoutDashboard;
  BellIcon         = Bell;
  FileTextIcon     = FileText;
  RadioIcon        = Radio;
  NetworkIcon      = Network;
  GlobeIcon        = Globe;
  GemIcon          = Gem;
  SettingsIcon     = Settings;
  UserCircleIcon   = UserCircle;
  ChevronRightIcon = ChevronRight;
  ServerIcon       = Server;
  FolderSearchIcon = FolderSearch;
  BotIcon          = Bot;
  CpuIcon          = Cpu;
  PlusIcon         = Plus;
  AlertCircleIcon  = AlertCircle;
  XCircleIcon      = XCircle;
  ChevronDownIcon  = ChevronDown;
  CheckIcon        = Check;
  ZapIcon          = Zap;
  RotateCcwIcon    = RotateCcw;
  LayersIcon       = Layers;
  SparklesIcon     = Sparkles;
  TrendingUpIcon   = TrendingUp;
  EyeIcon          = Eye;
  EyeOffIcon       = EyeOff;
  CopyIcon         = Copy;

  // ── Identity & Access Studio Modal State ─────────────────────────────────
  readonly showPassword      = signal(false);
  readonly permSearch        = signal('');
  readonly permServiceFilter = signal<'all' | 'shared' | 'ndr' | 'siem' | 'edr'>('all');
  readonly cloneSourceUserId = signal('');
  private readonly permRevision = signal(0);

  // ── Core Signals ──────────────────────────────────────────────────────────
  readonly sensorKeys             = signal<SensorKey[]>([]);
  readonly sensorAssignments      = signal<SensorAssignment[]>([]);
  readonly sensorAssignLoading    = signal(false);
  readonly sensorAssignSaving     = signal(false);
  readonly pendingSensorSel       = signal<Record<string, string[]>>({});
  readonly sensorDropdownOpen     = signal<Record<string, boolean>>({});
  readonly activeSectionTab       = signal<'users' | 'sensors'>('users');
  readonly selectedUserIds        = signal(new Set<string>());
  readonly roleChartData          = signal<any>({ labels: [], datasets: [] });
  readonly statusChartData        = signal<any>({ labels: [], datasets: [] });
  readonly searchTerm             = signal('');
  readonly sortField              = signal<keyof TenantUser | 'status'>('username');
  readonly sortAscending          = signal(true);
  readonly users               = signal<TenantUser[]>([]);
  readonly loading             = signal(false);
  readonly saving              = signal(false);
  readonly showForm            = signal(false);
  readonly editingUser         = signal<TenantUser | null>(null);
  readonly message             = signal('');
  readonly messageType         = signal<'success' | 'error'>('success');
  readonly usernameStatus      = signal<'idle' | 'checking' | 'available' | 'taken' | 'unavailable'>('idle');
  readonly usernameTouched     = signal(false);
  readonly passwordTouched     = signal(false);

  // Real ingestion telemetry for this tenant — see loadIngestStats().
  readonly ingestEventsTotal   = signal(0);
  readonly ingestEvents1h      = signal(0);
  readonly ingestHits1h        = signal(0);
  // Real per-sensor event counts (last 1h), keyed by sensor key_prefix.
  readonly sensorEventCounts   = signal<Record<string, number>>({});

  // Real threat telemetry for this tenant from /api/severity
  readonly criticalThreats     = signal(0);
  readonly highThreats         = signal(0);
  readonly mediumThreats       = signal(0);
  readonly lowThreats          = signal(0);

  // Real per-minute event counts for the last 60 minutes — see
  // loadIngestTimeline(). No simulated/randomized points.
  readonly sparklinePoints     = signal<number[]>([]);

  readonly currentThroughputEps = computed(() => {
    const e1h = this.ingestEvents1h();
    if (e1h <= 0) return '0.0 EPS';
    const eps = e1h / 3600;
    return eps >= 10 ? `${Math.round(eps)} EPS` : `${eps.toFixed(1)} EPS`;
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
    const firstX = padX;
    const lastX = padX + chartWidth;
    return `${linePath} L ${lastX} 55 L ${firstX} 55 Z`;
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
  // 'analyst' role only — matches the donut chart's own "Analyst" segment,
  // which is computed separately in updateCharts() and does NOT include
  // senior_analyst (unlike analystUsers() above, kept for the seat bar).
  readonly pureAnalystUsers   = computed(() => this.users().filter(u => u.role === 'analyst').length);
  readonly seniorAnalystUsers = computed(() => this.users().filter(u => u.role === 'senior_analyst').length);
  readonly viewerUsers        = computed(() => this.users().filter(u => u.role === 'viewer').length);
  readonly assignableUsers    = computed(() => this.users());
  readonly accountHealthPct   = computed(() => {
    const total = this.users().length;
    return total > 0 ? Math.round((this.activeUsers() / total) * 100) : 100;
  });
  readonly suspendedUsers     = computed(() => this.users().length - this.activeUsers());
  readonly onlineSensorCount  = computed(() => this.sensorKeys().filter(s => s.active).length);
  readonly totalSensorCount   = computed(() => this.sensorKeys().length);

  readonly sensorCoveragePct   = computed(() => {
    const total = this.totalSensorCount();
    if (total === 0) return 100;
    return Math.round((this.onlineSensorCount() / total) * 100);
  });

  readonly totalThreatAlerts   = computed(() =>
    this.criticalThreats() + this.highThreats() + this.mediumThreats() + this.lowThreats()
  );

  readonly zeroTrustStatus     = computed<'OPTIMAL' | 'ELEVATED' | 'DEGRADED'>(() => {
    if (this.criticalThreats() > 0 || this.accountHealthPct() < 60) return 'DEGRADED';
    if (this.highThreats() > 0 || this.sensorCoveragePct() < 80) return 'ELEVATED';
    return 'OPTIMAL';
  });

  readonly postureScore        = computed(() => {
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

  readonly threatClearancePct  = computed(() => {
    if (this.criticalThreats() > 0) return Math.max(20, 100 - this.criticalThreats() * 25);
    if (this.highThreats() > 0) return Math.max(50, 100 - this.highThreats() * 10);
    return 100;
  });

  // One segment per real account — no fabricated seat cap.
  readonly seatBarSlots       = computed(() => Array.from({ length: Math.max(this.users().length, 1) }, (_, i) => i));

  readonly filteredAndSortedUsers = computed(() => {
    let result = this.users();
    const term = this.searchTerm();
    if (term) {
      const t = term.toLowerCase();
      result = result.filter(u =>
        u.username.toLowerCase().includes(t) ||
        this.getRoleLabel(u.role).toLowerCase().includes(t)
      );
    }
    const field = this.sortField();
    const asc   = this.sortAscending();
    return [...result].sort((a, b) => {
      let valA: any = a[field as keyof TenantUser];
      let valB: any = b[field as keyof TenantUser];
      if (field === 'status') { valA = a.active ? 1 : 0; valB = b.active ? 1 : 0; }
      if (typeof valA === 'string') valA = valA.toLowerCase();
      if (typeof valB === 'string') valB = valB.toLowerCase();
      if (valA < valB) return asc ? -1 : 1;
      if (valA > valB) return asc ? 1 : -1;
      return 0;
    });
  });

  // ── Form state ────────────────────────────────────────────────────────────

  userForm = {
    username: '',
    password: '',
    role: 'analyst',
    active: true,
    permissions: ['dashboard', 'health'] as string[],
  };

  // ── Constants ─────────────────────────────────────────────────────────────

  readonly donutChartOptions: any = {
    responsive: true,
    maintainAspectRatio: false,
    cutout: '76%',
    plugins: {
      legend: { display: false },
      tooltip: {
        backgroundColor: '#07070b', titleColor: '#ffffff', bodyColor: '#cbd5e1',
        borderColor: 'rgba(152,10,187,0.45)', borderWidth: 1, padding: 12,
        cornerRadius: 8, displayColors: true, boxWidth: 8, boxHeight: 8,
      }
    },
    elements: { arc: { borderWidth: 4, borderColor: '#0a0a0f', borderRadius: 4, hoverOffset: 6 } }
  };

  readonly lineChartOptions: any = {
    responsive: true,
    maintainAspectRatio: false,
    interaction: { mode: 'index', intersect: false },
    plugins: {
      legend: { display: false },
      tooltip: {
        backgroundColor: '#101426', titleColor: '#ffffff', bodyColor: '#8a94b2',
        borderColor: 'rgba(255,255,255,0.08)', borderWidth: 1, padding: 12, cornerRadius: 8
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
        backgroundColor: '#101426', titleColor: '#ffffff', bodyColor: '#8a94b2',
        borderColor: 'rgba(255,255,255,0.08)', borderWidth: 1, padding: 12, cornerRadius: 8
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

  readonly permissionOptions: PermissionOption[] = [
    // Shared / Overview
    {
      key: 'dashboard',
      label: 'Overview (Unified CMS)',
      description: 'Customizable main SOC overview across all licensed services',
      icon: LayoutDashboard,
    },
    {
      key: 'executive',
      label: 'Executive & Access',
      description: 'Management figures, user activity and access audit',
      icon: FolderSearch,
    },
    {
      key: 'ai-activity',
      label: 'ARIA AI Activity',
      description: 'Real-time ARIA triage & neural engine interactions',
      icon: Bot,
      requiredFeatures: ['ai'],
    },
    {
      key: 'ai-report',
      label: 'AI Threat Reports',
      description: 'AI-generated executive & threat intelligence reports',
      icon: Bot,
      requiredFeatures: ['ai'],
    },

    // NDR pages
    {
      key: 'alerts',
      label: 'NDR Alerts & Detection',
      description: 'Network alerts, triage, attack map, and ML anomaly detection',
      icon: Bell,
      requiredFeatures: ['ndr', 'soar'],
      subPages: (f) => [
        'Alerts',
        'Alert Triage',
        'Attack Map',
        'Machine Learning',
        ...(f.includes('ndr') && !f.includes('siem') ? ['Identity (UEBA)'] : []),
        ...(f.includes('siem') || f.includes('edr') ? ['XDR Incidents'] : []),
      ],
    },
    { key: 'logs',         label: 'Network Logs',          description: 'Raw & parsed network telemetry records', icon: FileText,     requiredFeatures: ['ndr'] },
    {
      key: 'assets',
      label: 'Network Assets',
      description: 'Discovered network hosts and service inventory',
      icon: Server,
      requiredFeatures: ['ndr', 'soar'],
      subPages: (f) => (!f.includes('siem') && !f.includes('edr') ? ['Asset Coverage'] : []),
    },
    { key: 'network-map',  label: 'Network Topology Map',  description: 'Interactive east-west & external topology', icon: Network,      requiredFeatures: ['ndr'] },
    { key: 'live',         label: 'Live Telemetry Stream', description: 'Real-time ProVigil Scout & Sentry stream',  icon: Radio,        requiredFeatures: ['ndr'] },
    {
      key: 'intel',
      label: 'Threat Intel (NDR)',
      description: 'IOC enrichment and reputation lookup',
      icon: Globe,
      requiredFeatures: ['threat_intel'],
      subPages: (f) => (f.includes('ndr') && !f.includes('siem') ? ['Threat Feeds'] : []),
    },
    { key: 'rules',        label: 'NDR Rules',             description: 'Network SIGMA & correlation rules',         icon: Gem,          requiredFeatures: ['ndr'] },
    { key: 'retrospective',label: 'Retrospective Scan',    description: 'Historical rule re-scan over network logs', icon: RotateCcw,    requiredFeatures: ['ndr'] },
    { key: 'honeypots',    label: 'Deception Honeypots',   description: 'Network decoy trap management',             icon: Shield,       requiredFeatures: ['ndr'] },
    { key: 'soar',         label: 'SOAR & Playbooks',      description: 'Cases, automated playbooks & response',     icon: Zap,          requiredFeatures: ['soar'] },
    { key: 'evidence',     label: 'Evidence Locker',       description: 'PCAP & forensic artifact locker',           icon: FolderSearch, requiredFeatures: ['ndr'] },
    { key: 'health',       label: 'System Health',         description: 'Engine, sensor & pipeline health',          icon: Activity,     requiredFeatures: ['ndr'] },

    // SIEM pages
    {
      key: 'siem',
      label: 'Full SIEM Suite (Master Switch)',
      description: 'Grants access to every SIEM monitoring, detection & AI page',
      icon: Layers,
      requiredFeatures: ['siem'],
      isSuiteMaster: true,
    },
    { key: 'siem-dashboard', label: 'SIEM Overview',           description: 'Log & endpoint security events overview', icon: ShieldAlert, requiredFeatures: ['siem'] },
    {
      key: 'siem-alerts',
      label: 'SIEM Alerts & Investigation',
      description: 'Rule alerts, triage, investigation, suppressions & AI analysis',
      icon: Bell,
      requiredFeatures: ['siem'],
      subPages: (f) => [
        'Alerts',
        'Alert Triage',
        'Investigation',
        'Suppressions',
        'Security Posture',
        'Identity (UEBA)',
        'XDR Incidents',
        ...(f.includes('ai') ? ['AI Copilot', 'AI Oversight'] : []),
        ...(f.includes('threat_intel') ? ['Threat Intel', 'Threat Swarm'] : []),
      ],
    },
    { key: 'siem-logs',      label: 'SIEM Telemetry Logs',     description: 'Ingested log search & live stream',       icon: ScrollText,  requiredFeatures: ['siem'] },
    { key: 'siem-collectors', label: 'Log Collectors',         description: 'Collectors and the computers and devices sending logs through them', icon: Inbox, requiredFeatures: ['siem'] },
    {
      key: 'siem-rules',
      label: 'SIEM & Sigma Rules',
      description: 'Detection rules, Sigma studio & retrospective scans',
      icon: Gem,
      requiredFeatures: ['siem'],
      subPages: () => ['Rules', 'Sigma Detection', 'Retrospective'],
    },
    { key: 'siem-parsers',   label: 'Dynamic Parsers',         description: 'Learned log decoders & custom parsers',   icon: Cpu,         requiredFeatures: ['siem'] },
    { key: 'siem-logtest',   label: 'Logtest Console',         description: 'Interactive rule & decoder testing',      icon: Terminal,    requiredFeatures: ['siem'] },
    {
      key: 'siem-mitre',
      label: 'MITRE ATT&CK & Predictions',
      description: 'ATT&CK matrix, Red Swarm & threat forecasting',
      icon: Shield,
      requiredFeatures: ['siem'],
      subPages: () => ['MITRE ATT&CK', 'Red Swarm', 'Threat Predictions'],
    },

    // EDR pages (all display labels use EDR terminology; backend keys remain siem-* for compatibility)
    {
      key: 'edr',
      label: 'Full EDR Suite (Master Switch)',
      description: 'Grants access to every EDR page except endpoint deployment',
      icon: Server,
      requiredFeatures: ['edr'],
      isSuiteMaster: true,
    },
    {
      key: 'siem-agents',
      label: 'EDR Endpoint Fleet & Risk',
      description: 'Managed endpoints, coverage, deception & risk fabric',
      icon: Server,
      requiredFeatures: ['edr'],
      subPages: () => ['Endpoint Fleet', 'Asset Coverage', 'Deception', 'Intent Radar', 'Risk Fabric'],
    },
    { key: 'siem-agent-deploy',    label: 'EDR Endpoint Deployment',       description: 'Enroll and deploy new endpoint agents',   icon: Server,      requiredFeatures: ['edr'] },
    { key: 'siem-vulnerabilities', label: 'EDR Vulnerabilities (CVE)',     description: 'CVE detections & patch posture per host', icon: Bug,         requiredFeatures: ['edr'] },
    { key: 'siem-compliance',      label: 'EDR Compliance Audit',          description: 'Endpoint configuration assessment',       icon: ShieldCheck, requiredFeatures: ['edr'] },
    { key: 'siem-fim',             label: 'EDR File Integrity (FIM)',      description: 'Real-time endpoint file integrity events',icon: FileCheck,   requiredFeatures: ['edr'] },
    { key: 'siem-active-response', label: 'EDR Active Response',           description: 'Host containment & IP block actions',     icon: Zap,         requiredFeatures: ['edr'] },
  ];

  // ── License-aware permission computed signals ──────────────────────────────
  readonly hasXdrFeature = computed(() => {
    const f = this._tenantFeatures();
    return f.includes('siem') || f.includes('edr');
  });

  readonly permissionCategories = computed<PermissionCategory[]>(() => {
    const feats = this._tenantFeatures();
    const hasNdr = feats.includes('ndr');
    const hasSiem = feats.includes('siem');
    const hasEdr = feats.includes('edr');

    const licensed = this.permissionOptions.filter(p => {
      if (!p.requiredFeatures || p.requiredFeatures.length === 0) return true;
      return p.requiredFeatures.some(f => feats.includes(f));
    });

    const cats: { id: 'shared' | 'ndr' | 'siem' | 'edr'; title: string; accent: 'cyan' | 'emerald' | 'sky' | 'violet'; keys: string[] }[] = [
      {
        id: 'shared',
        title: 'OVERVIEW & SHARED',
        accent: 'cyan',
        keys: ['dashboard', 'executive', 'ai-activity', 'ai-report'],
      },
      {
        id: 'ndr',
        title: 'NDR · THREATS, NETWORK & DETECTION',
        accent: 'emerald',
        keys: hasNdr
          ? ['alerts', 'logs', 'assets', 'network-map', 'live', 'intel', 'rules', 'retrospective', 'honeypots', 'soar', 'evidence', 'health']
          : [],
      },
      {
        id: 'siem',
        title: 'SIEM · LOGS, DETECTION & AI',
        accent: 'sky',
        keys: hasSiem
          ? ['siem', 'siem-dashboard', 'siem-alerts', 'siem-logs', 'siem-collectors', 'siem-rules', 'siem-parsers', 'siem-logtest', 'siem-mitre', ...(hasNdr ? [] : ['soar'])]
          : [],
      },
      {
        id: 'edr',
        title: 'EDR · ENDPOINTS, RISK & RESPONSE',
        accent: 'violet',
        keys: hasEdr
          ? ['edr', 'siem-agents', 'siem-agent-deploy', 'siem-vulnerabilities', 'siem-compliance', 'siem-fim', 'siem-active-response']
          : [],
      },
    ];

    return cats
      .map(cat => ({
        id: cat.id,
        title: cat.title,
        accent: cat.accent,
        options: cat.keys
          .map(k => licensed.find(p => p.key === k))
          .filter((p): p is PermissionOption => Boolean(p))
          .map(p => ({ ...p, resolvedSubPages: p.subPages ? p.subPages(feats) : [] })),
      }))
      .filter(cat => cat.options.length > 0);
  });

  readonly filteredPermissionCategories = computed<PermissionCategory[]>(() => {
    const filter = this.permServiceFilter();
    const q = this.permSearch().trim().toLowerCase();
    return this.permissionCategories()
      .filter(cat => filter === 'all' || cat.id === filter)
      .map(cat => {
        if (!q) return cat;
        const matching = cat.options.filter(o =>
          o.label.toLowerCase().includes(q) ||
          o.description.toLowerCase().includes(q) ||
          o.resolvedSubPages.some(sp => sp.toLowerCase().includes(q))
        );
        return { ...cat, options: matching };
      })
      .filter(cat => cat.options.length > 0);
  });

  readonly roleOptions = [
    { value: 'analyst',        label: 'Analyst',        tier: 'blue',   summary: 'Triage, investigation & monitoring' },
    { value: 'senior_analyst', label: 'Senior Analyst', tier: 'violet', summary: 'Full detection, SOAR & containment' },
    { value: 'viewer',         label: 'Viewer',         tier: 'slate',  summary: 'Read-only overview & health' },
  ];

  // ── Private internals ─────────────────────────────────────────────────────

  private usernameTimer: ReturnType<typeof setTimeout> | null = null;
  private usernameCheckSub: Subscription | null = null;
  private messageTimer: ReturnType<typeof setTimeout> | null = null;
  private readonly plainUsernamePattern = /^[A-Za-z][A-Za-z0-9._-]{2,48}[A-Za-z0-9]$/;
  private readonly emailPattern = /^[A-Za-z0-9](?:[A-Za-z0-9._+-]{0,62}[A-Za-z0-9])?@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z]{2,})+$/;
  private permLabelsCache = new Map<string, string[]>();
  // Lazy document click listener — only attached while a sensor dropdown is open
  private docClickListener: (() => void) | null = null;
  private telemetryTickerTimer: any = null;

  trackByUserId(_: number, user: TenantUser) { return user.id; }
  trackByIndex(i: number)                    { return i; }

  constructor(
    private api: Api,
    private auth: AuthService,
    private tenantStatus: TenantStatusService,
    @Optional() private route?: ActivatedRoute,
  ) {
    effect(() => {
      const keys = this.tenantStatus.sensorKeys();
      if (!this.tenantStatus.sensorKeysLoaded()) return;
      const tid = this.tenantId;
      this.sensorKeys.set(keys.filter((k: any) => k.tenant_id === tid && k.active !== false));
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
      const jwtFeats = this.auth.getTenantFeatures();
      this._tenantFeatures.set(jwtFeats.length ? jwtFeats : ['ndr']);
    }
    this.route?.queryParams.subscribe(params => {
      if (params['tab'] === 'sensors') {
        this.activeSectionTab.set('sensors');
      }
      if (params['action'] === 'create') {
        this.activeSectionTab.set('users');
        this.openCreateForm();
      }
    });
    this.loadUsers();
    this.loadSensorData();
  }

  ngOnDestroy() {
    this.clearUsernameCheck();
    this.removeDocClickListener();
    if (this.messageTimer) clearTimeout(this.messageTimer);
  }

  switchTab(tab: 'users' | 'sensors') {
    this.activeSectionTab.set(tab);
  }

  // ── Getters ───────────────────────────────────────────────────────────────

  get usernameError() { return this.validateUsername(this.userForm.username); }

  get usernameFeedback() {
    const status = this.usernameStatus();
    if (this.editingUser() || this.usernameError) return '';
    if (status === 'checking')    return 'Checking username availability...';
    if (status === 'available')   return 'Username is available';
    if (status === 'taken')       return 'Username already exists';
    if (status === 'unavailable') return 'Could not check username availability';
    return '';
  }

  get usernameFeedbackType(): 'neutral' | 'success' | 'error' {
    const status = this.usernameStatus();
    if (status === 'available') return 'success';
    if (status === 'taken' || status === 'unavailable') return 'error';
    return 'neutral';
  }

  get passwordErrors() {
    return this.validatePassword(this.userForm.password, this.userForm.username, !this.editingUser());
  }

  passwordStrength(): number {
    const p = this.userForm.password || '';
    let score = 0;
    if (p.length >= 8) score++;
    if (/[A-Z]/.test(p)) score++;
    if (/[0-9]/.test(p)) score++;
    if (/[!@#$%^&*()\-_=+\[\]{}|;':",.\/<>?]/.test(p)) score++;
    return score;
  }

  passwordStrengthLabel(): string { return (['', 'Weak', 'Fair', 'Good', 'Strong'])[this.passwordStrength()] || ''; }
  passwordStrengthColor(): string { return (['', '#ef4444', '#f59e0b', '#3b82f6', '#22c55e'])[this.passwordStrength()] || ''; }

  get canSaveUser() {
    return (
      !this.saving() && !this.usernameError &&
      this.passwordErrors.length === 0 &&
      (this.editingUser() || this.usernameStatus() === 'available')
    );
  }

  // ── Users ─────────────────────────────────────────────────────────────────

  loadUsers() {
    this.loading.set(true);
    this.api.getUsers().subscribe({
      next: (data: any) => {
        this.permLabelsCache.clear();
        const tid = this.tenantId;
        this.users.set(
          (data.users || [])
            .filter((u: TenantUser) => u.tenant_id === tid)
            .filter((u: TenantUser) => this.isManageableTenantUser(u))
            .map((u: TenantUser) => ({
              ...u,
              active: u.active !== false,
              permissions: this.normalizePermissions(u.permissions, u.role),
              // ClickHouse sends "YYYY-MM-DD HH:mm:ss" with no timezone —
              // browsers parse that as LOCAL time, silently shifting every
              // timestamp by the viewer's UTC offset. Normalize to real UTC
              // once here so the growth chart, table, and CSV export all
              // agree with the server.
              created_at: this.toUtcIsoString(u.created_at),
            }))
        );
        this.updateCharts();
        this.loading.set(false);
      },
      error: () => {
        this.loading.set(false);
        this.showMessage('Failed to load tenant users', 'error');
      },
    });
  }

  // ── Sensor assignment ─────────────────────────────────────────────────────

  loadSensorData() {
    this.sensorAssignLoading.set(true);

    // Sensor keys come from the shared TenantStatusService poll (see the
    // effect() wired up in the constructor) rather than a call here - this
    // used to fetch getSensorKeys() independently, in parallel with that
    // same shared poll's own identical call, on every page load.
    this.tenantStatus.startPolling();

    this.api.getSensorAssignments().subscribe({
      next: (res) => {
        this.sensorAssignments.set(res.assignments || []);
        this.sensorAssignLoading.set(false);
      },
      error: () => {
        this.sensorAssignLoading.set(false);
      }
    });
  }

  getUserSensorIds(userId: string): string[] {
    return this.sensorAssignments().filter(a => a.user_id === userId).map(a => a.sensor_id);
  }

  getSensorLabel(prefix: string): string {
    const s = this.sensorKeys().find(k => k.key_prefix === prefix);
    return s ? (s.name || s.key_prefix) : prefix;
  }

  getAvailableSensors(userId: string): SensorKey[] {
    const assigned = new Set(this.getUserSensorIds(userId));
    return this.sensorKeys().filter(k => !assigned.has(k.key_prefix));
  }

  private addDocClickListener() {
    if (this.docClickListener) return; // already attached
    this.docClickListener = () => {
      const open = this.sensorDropdownOpen();
      if (Object.keys(open).some(k => open[k])) this.sensorDropdownOpen.set({});
      this.removeDocClickListener();
    };
    document.addEventListener('click', this.docClickListener);
  }

  private removeDocClickListener() {
    if (this.docClickListener) {
      document.removeEventListener('click', this.docClickListener);
      this.docClickListener = null;
    }
  }

  toggleSensorDropdown(userId: string, event: Event) {
    event.stopPropagation();
    const wasOpen = !!this.sensorDropdownOpen()[userId];
    if (wasOpen) {
      this.sensorDropdownOpen.set({});
      this.removeDocClickListener();
    } else {
      this.sensorDropdownOpen.set({ [userId]: true });
      this.addDocClickListener();
    }
  }

  isSensorSelected(userId: string, sensorId: string): boolean {
    return (this.pendingSensorSel()[userId] || []).includes(sensorId);
  }

  toggleSensorSelection(userId: string, sensorId: string) {
    this.pendingSensorSel.update(sel => {
      const current = sel[userId] || [];
      return {
        ...sel,
        [userId]: current.includes(sensorId)
          ? current.filter(id => id !== sensorId)
          : [...current, sensorId]
      };
    });
  }

  getSelectedCount(userId: string): number {
    return (this.pendingSensorSel()[userId] || []).length;
  }

  addSensorsToUser(userId: string) {
    const toAssign = [...(this.pendingSensorSel()[userId] || [])];
    if (toAssign.length === 0) return;

    this.sensorAssignSaving.set(true);
    this.sensorDropdownOpen.set({});
    const total = toAssign.length;
    let done = 0, errors = 0;

    for (const sensorId of toAssign) {
      this.api.assignSensor(userId, sensorId).subscribe({
        next: () => {
          this.sensorAssignments.update(s => [...s, { user_id: userId, sensor_id: sensorId }]);
          done++;
          if (done + errors === total) {
            this.pendingSensorSel.update(s => ({ ...s, [userId]: [] }));
            this.sensorAssignSaving.set(false);
            this.showMessage(
              errors === 0
                ? `${total} sensor(s) assigned. Analyst must re-login for changes to take effect.`
                : `${total - errors} assigned, ${errors} failed.`,
              errors === 0 ? 'success' : 'error'
            );
          }
        },
        error: () => {
          errors++;
          if (done + errors === total) {
            this.pendingSensorSel.update(s => ({ ...s, [userId]: [] }));
            this.sensorAssignSaving.set(false);
            this.showMessage(`${total - errors} assigned, ${errors} failed.`, 'error');
          }
        }
      });
    }
  }

  removeSensorFromUser(userId: string, sensorId: string) {
    this.sensorAssignSaving.set(true);
    this.api.unassignSensor(userId, sensorId).subscribe({
      next: () => {
        this.sensorAssignments.update(s =>
          s.filter(a => !(a.user_id === userId && a.sensor_id === sensorId))
        );
        this.sensorAssignSaving.set(false);
        this.showMessage('Sensor removed. Analyst must log out and back in.', 'success');
      },
      error: () => {
        this.sensorAssignSaving.set(false);
        this.showMessage('Failed to remove sensor assignment', 'error');
      }
    });
  }

  // ── User form ─────────────────────────────────────────────────────────────

  openCreateForm() {
    this.clearUsernameCheck();
    this.usernameTouched.set(false);
    this.passwordTouched.set(false);
    this.showPassword.set(false);
    this.permSearch.set('');
    this.permServiceFilter.set('all');
    this.cloneSourceUserId.set('');
    this.editingUser.set(null);
    this.userForm = {
      username: '', password: '', role: 'analyst', active: true,
      permissions: this.defaultPermissionsFor('analyst'),
    };
    this.permRevision.update(v => v + 1);
    this.showForm.set(true);
  }

  openEditForm(user: TenantUser) {
    this.clearUsernameCheck();
    this.usernameTouched.set(false);
    this.passwordTouched.set(false);
    this.showPassword.set(false);
    this.permSearch.set('');
    this.permServiceFilter.set('all');
    this.cloneSourceUserId.set('');
    this.editingUser.set(user);
    this.userForm = {
      username: user.username, password: '', role: user.role,
      active: user.active !== false,
      permissions: this.normalizePermissions(user.permissions, user.role),
    };
    this.permRevision.update(v => v + 1);
    this.showForm.set(true);
  }

  closeForm() {
    this.clearUsernameCheck();
    this.showForm.set(false);
  }

  onUsernameChange() {
    this.clearUsernameCheck();
    if (this.editingUser() || this.usernameError) { this.usernameStatus.set('idle'); return; }
    const username = this.userForm.username.trim();
    this.usernameStatus.set('checking');
    this.usernameTimer = setTimeout(() => {
      this.usernameCheckSub = this.auth.checkUsername(username).subscribe({
        next: (res) => {
          if (this.userForm.username.trim() !== username) return;
          this.usernameStatus.set(res.exists ? 'taken' : 'available');
        },
        error: () => {
          if (this.userForm.username.trim() !== username) return;
          this.usernameStatus.set('unavailable');
        },
      });
    }, 400);
  }

  saveUser() {
    const validationError = this.firstValidationError();
    if (validationError) { this.showMessage(validationError, 'error'); return; }

    const editing = this.editingUser();
    if (editing) {
      this.saving.set(true);
      const permissions = this.normalizePermissions(this.userForm.permissions, this.userForm.role);
      const userId      = editing.id;
      const wasActive   = editing.active !== false;
      const nowActive   = this.userForm.active;
      const statusChanged = wasActive !== nowActive;

      this.api.updateUserPermissions(userId, permissions).subscribe({
        next: (data: any) => {
          if (data.status !== 'ok') {
            this.saving.set(false);
            this.showMessage(data.message || 'Failed to update user access', 'error');
            return;
          }

          const afterPermissions = () => {
            if (statusChanged) {
              this.api.setUserStatus(userId, nowActive).subscribe({
                next: (sd: any) => {
                  if (sd.status === 'ok') {
                    this.afterSaveComplete(userId, permissions, nowActive);
                  } else {
                    this.saving.set(false);
                    this.showMessage(sd.message || 'Permissions saved but failed to update status', 'error');
                  }
                },
                error: () => {
                  this.saving.set(false);
                  this.showMessage('Permissions saved but failed to update status', 'error');
                }
              });
            } else {
              this.afterSaveComplete(userId, permissions, nowActive);
            }
          };

          if (this.userForm.password.trim()) {
            this.api.resetUserPassword(userId, this.userForm.password).subscribe({
              next: (pd: any) => {
                if (pd.status === 'ok') { afterPermissions(); }
                else {
                  this.saving.set(false);
                  this.showMessage(pd.message || 'Access updated, but failed to reset password', 'error');
                }
              },
              error: () => {
                this.saving.set(false);
                this.showMessage('Access updated, but failed to reset password', 'error');
              }
            });
          } else {
            afterPermissions();
          }
        },
        error: () => {
          this.saving.set(false);
          this.showMessage('Failed to update user access', 'error');
        },
      });
      return;
    }

    this.saving.set(true);
    const permissions = this.normalizePermissions(this.userForm.permissions, this.userForm.role);
    this.api.createUser({
      username: this.userForm.username.trim(),
      password: this.userForm.password,
      role: this.userForm.role,
      tenant_id: this.tenantId,
      permissions,
    }).subscribe({
      next: (data: any) => {
        this.saving.set(false);
        if (data.status === 'ok') {
          this.closeForm();
          this.showMessage('User created for this tenant', 'success');
          this.loadUsers();
        } else {
          this.showMessage(data.message || 'Failed to create user', 'error');
        }
      },
      error: () => { this.saving.set(false); this.showMessage('Failed to create user', 'error'); },
    });
  }

  private afterSaveComplete(userId: string, permissions: string[], active: boolean) {
    this.saving.set(false);
    this.users.update(list => list.map(u => u.id === userId ? { ...u, permissions, active } : u));
    this.updateCharts();
    this.closeForm();
    this.showMessage(active ? 'User updated successfully' : 'User disabled successfully', 'success');
  }

  deleteUser(user: TenantUser) {
    if (!confirm(`Delete user "${user.username}" from this tenant?`)) return;
    this.api.deleteUser(user.id).subscribe({
      next: () => {
        this.users.update(list => list.filter(u => u.id !== user.id));
        this.showMessage('User deleted', 'success');
      },
      error: () => this.showMessage('Failed to delete user', 'error'),
    });
  }

  isCategoryAllSelected(cat: PermissionCategory): boolean {
    if (!cat.options.length) return false;
    return cat.options.every(o => this.hasPermission(o.key));
  }

  categoryEnabledCount(cat: PermissionCategory): number {
    return cat.options.filter(o => !o.isSuiteMaster && this.hasPermission(o.key)).length;
  }

  categoryTotalCount(cat: PermissionCategory): number {
    return cat.options.filter(o => !o.isSuiteMaster).length;
  }

  toggleCategory(cat: PermissionCategory) {
    const allSelected = this.isCategoryAllSelected(cat);
    const catKeys = new Set(cat.options.map(o => o.key));
    const current = new Set(this.userForm.permissions);

    if (allSelected) {
      for (const k of catKeys) current.delete(k);
    } else {
      for (const k of catKeys) current.add(k);
    }
    this.userForm.permissions = Array.from(current);
    this.permRevision.update(v => v + 1);
  }

  /** A product's suite key ('siem', 'edr') stands for its whole group. */
  private suiteCategory(permission: string) {
    if (permission !== 'siem' && permission !== 'edr') return undefined;
    return this.permissionCategories().find(c => c.id === permission);
  }

  isUnlockedBySuite(catId: string, key: string): boolean {
    if (catId === 'siem' && key !== 'siem' && this.userForm.permissions.includes('siem')) return true;
    if (catId === 'edr' && key !== 'edr' && key !== 'siem-agent-deploy' && this.userForm.permissions.includes('edr')) return true;
    return false;
  }

  isXdrUnlocked(): boolean {
    return this.hasPermission('alerts') || this.hasPermission('siem-alerts');
  }

  toggleXdrAccess(): void {
    const feats = this._tenantFeatures();
    const targetKey = feats.includes('siem') ? 'siem-alerts' : 'alerts';
    if (this.isXdrUnlocked()) {
      const next = new Set(this.userForm.permissions);
      next.delete('alerts');
      next.delete('siem-alerts');
      this.userForm.permissions = Array.from(next);
    } else {
      const next = new Set(this.userForm.permissions);
      next.add(targetKey);
      this.userForm.permissions = Array.from(next);
    }
    this.permRevision.update(v => v + 1);
  }

  togglePermission(permission: string) {
    const suite = this.suiteCategory(permission);
    if (suite) {
      this.toggleCategory(suite);
      return;
    }
    const selected = new Set(this.userForm.permissions);
    if (selected.has(permission)) selected.delete(permission); else selected.add(permission);
    this.userForm.permissions = Array.from(selected);
    this.permRevision.update(v => v + 1);
  }

  hasPermission(permission: string) {
    const suite = this.suiteCategory(permission);
    if (suite && suite.options.length > 1) {
      const nonMaster = suite.options.filter(o => o.key !== permission);
      if (nonMaster.length > 0 && nonMaster.every(o => this.userForm.permissions.includes(o.key))) return true;
    }
    return this.userForm.permissions.includes(permission);
  }

  grantAllLicensed(): void {
    this.userForm.permissions = this.licensedPermissionOptions().map(p => p.key);
    this.permRevision.update(v => v + 1);
  }

  clearAllPermissions(): void {
    this.userForm.permissions = [];
    this.permRevision.update(v => v + 1);
  }

  applyRolePreset(role: string): void {
    this.userForm.permissions = this.defaultPermissionsFor(role);
    this.permRevision.update(v => v + 1);
  }

  clonePermissionsFromUser(userId: string): void {
    this.cloneSourceUserId.set(userId);
    const src = this.users().find(u => u.id === userId);
    if (!src) return;
    this.userForm.permissions = this.normalizePermissions(src.permissions, src.role);
    this.permRevision.update(v => v + 1);
  }

  userInitials(name: string): string {
    const cleaned = (name || '').trim();
    if (!cleaned) return 'NA';
    const parts = cleaned.split(/[._\-\s]+/).filter(Boolean);
    if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
    return cleaned.slice(0, 2).toUpperCase();
  }

  generateTempPassword(): void {
    const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
    const lower = 'abcdefghijkmnopqrstuvwxyz';
    const nums = '23456789';
    const syms = '!@#$%^&*';
    const all = upper + lower + nums + syms;
    const pick = (src: string) => {
      const below = (n: number): number => {
        const v = crypto.getRandomValues(new Uint32Array(1))[0];
        return v < Math.floor(2 ** 32 / n) * n ? v % n : below(n);
      };
      return src[below(src.length)];
    };
    const chars = [pick(upper), pick(lower), pick(nums), pick(syms)];
    for (let i = 0; i < 10; i++) chars.push(pick(all));
    for (let i = chars.length - 1; i > 0; i--) {
      const v = crypto.getRandomValues(new Uint32Array(1))[0];
      const j = v % (i + 1);
      [chars[i], chars[j]] = [chars[j], chars[i]];
    }
    this.userForm.password = chars.join('');
    this.passwordTouched.set(true);
    this.showPassword.set(true);
  }

  onRoleChange() {
    if (!this.editingUser()) {
      this.userForm.permissions = this.defaultPermissionsFor(this.userForm.role);
      this.permRevision.update(v => v + 1);
    }
  }

  selectRole(value: string) {
    if (this.editingUser()) return;
    this.userForm.role = value;
    this.onRoleChange();
  }

  getUserStatus(user: TenantUser): 'active' | 'disabled' { return user.active !== false ? 'active' : 'disabled'; }
  getRoleLabel(role: string) { return this.roleOptions.find(o => o.value === role)?.label || role; }

  getPermissionLabels(user: TenantUser): string[] {
    const hit = this.permLabelsCache.get(user.id);
    if (hit) return hit;
    const permissions = this.normalizePermissions(user.permissions, user.role);
    const labels = this.permissionOptions.filter(o => permissions.includes(o.key)).map(o => o.label);
    this.permLabelsCache.set(user.id, labels);
    return labels;
  }

  toggleSort(field: keyof TenantUser | 'status') {
    if (this.sortField() === field) this.sortAscending.update(v => !v);
    else { this.sortField.set(field); this.sortAscending.set(true); }
  }

  toggleSelection(userId: string) {
    this.selectedUserIds.update(s => {
      const next = new Set(s);
      if (next.has(userId)) next.delete(userId); else next.add(userId);
      return next;
    });
  }

  toggleAll() {
    const visible = this.filteredAndSortedUsers();
    this.selectedUserIds.update(s => {
      if (visible.length > 0 && visible.every(u => s.has(u.id))) return new Set<string>();
      return new Set(visible.map(u => u.id));
    });
  }

  isAllSelected(): boolean {
    const visible = this.filteredAndSortedUsers();
    return visible.length > 0 && visible.every(u => this.selectedUserIds().has(u.id));
  }

  bulkUpdateStatus(active: boolean) {
    const ids = this.selectedUserIds();
    if (ids.size === 0) return;
    const action = active ? 'enable' : 'disable';
    if (!confirm(`Are you sure you want to ${action} ${ids.size} users?`)) return;

    let completed = 0;
    const total = ids.size;
    this.saving.set(true);

    ids.forEach(id => {
      this.api.setUserStatus(id, active).subscribe({
        next: () => {
          completed++;
          if (completed === total) {
            this.selectedUserIds.set(new Set());
            this.saving.set(false);
            this.showMessage(`Successfully ${action}d ${total} users`, 'success');
            this.loadUsers();
          }
        },
        error: () => {
          completed++;
          if (completed === total) { this.saving.set(false); this.loadUsers(); }
        }
      });
    });
  }

  exportToCSV() {
    const data = this.filteredAndSortedUsers().map(u => ({
      Username: u.username,
      Role: this.getRoleLabel(u.role),
      Status: u.active ? 'Active' : 'Disabled',
      Created: u.created_at ? new Date(u.created_at).toLocaleString() : 'Unknown',
      Permissions: this.normalizePermissions(u.permissions, u.role).join('; ')
    }));
    if (data.length === 0) { this.showMessage('No users to export', 'error'); return; }
    const headers = Object.keys(data[0]);
    const csv = [headers.join(','), ...data.map(row => headers.map(h => `"${(row as any)[h]}"`).join(','))].join('\n');
    const blob      = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const objectUrl = URL.createObjectURL(blob);
    const link      = document.createElement('a');
    link.setAttribute('href', objectUrl);
    link.setAttribute('download', `tenant_users_export_${Date.now()}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(objectUrl);
  }

  showMessage(message: string, type: 'success' | 'error') {
    this.message.set(message);
    this.messageType.set(type);
    if (this.messageTimer) clearTimeout(this.messageTimer);
    this.messageTimer = setTimeout(() => { this.message.set(''); this.messageTimer = null; }, 5000);
  }

  // ── Private helpers ───────────────────────────────────────────────────────

  private updateCharts() {
    const list     = this.users();
    const analyst  = list.filter(u => u.role === 'analyst').length;
    const senior   = list.filter(u => u.role === 'senior_analyst').length;
    const viewer   = list.filter(u => u.role === 'viewer').length;

    this.roleChartData.set({
      labels: ['Analyst', 'Senior Analyst', 'Viewer'],
      datasets: [{
        data: [analyst, senior, viewer],
        backgroundColor: ['#e879f9', '#980abb', '#6366f1'],
        hoverBackgroundColor: ['#f0abfc', '#c026d3', '#818cf8'],
        borderWidth: 4,
        borderColor: '#0a0a0f',
        hoverOffset: 6
      }]
    });

    const active   = this.activeUsers();
    const disabled = list.length - active;
    this.statusChartData.set({
      labels: ['Active', 'Disabled'],
      datasets: [{
        data: [active, disabled],
        backgroundColor: ['#10b981', '#1a1224'],
        hoverBackgroundColor: ['#34d399', '#2b183a'],
        borderWidth: 4,
        borderColor: '#0a0a0f',
        hoverOffset: 6
      }]
    });
  }

  /** Normalizes a ClickHouse "YYYY-MM-DD HH:mm:ss" (implicitly UTC, no
   *  offset) timestamp to a real UTC ISO string, so `new Date(...)` and the
   *  Angular `date` pipe parse it correctly regardless of the viewer's
   *  timezone — otherwise it's silently read as local time. */
  private toUtcIsoString(value?: string): string | undefined {
    if (!value) return value;
    const normalized = value.includes('T') ? value : value.replace(' ', 'T');
    return /Z$|[+-]\d{2}:\d{2}$/.test(normalized) ? normalized : `${normalized}Z`;
  }

  // ── License-aware permission helpers ──────────────────────────────────────

  readonly licensedPermissionOptions = computed(() =>
    this.permissionCategories().flatMap(c => c.options.filter(o => !o.isSuiteMaster))
  );

  readonly licensedPermissionCategories = computed(() =>
    this.permissionCategories()
  );

  readonly visibleEnabledCount = computed(() => {
    this.permRevision();
    const licensed = new Set(this.licensedPermissionOptions().map(p => p.key));
    return this.userForm.permissions.filter(p => licensed.has(p)).length;
  });

  private defaultPermissionsFor(role: string): string[] {
    const licensed = this.licensedPermissionOptions().map(p => p.key);
    if (role === 'viewer')         return ['dashboard', 'health'].filter(k => licensed.includes(k));
    if (role === 'senior_analyst') return licensed;
    // analyst: dashboard + everything except enforce pages (honeypots/retrospective) and deploying agents
    const enforce = new Set(['honeypots', 'retrospective', 'siem-agent-deploy', 'executive']);
    return licensed.filter(k => !enforce.has(k));
  }

  private normalizePermissions(value: unknown, role: string): string[] {
    const permissions = Array.isArray(value)
      ? value
      : typeof value === 'string' ? value.split(',') : this.defaultPermissionsFor(role);
    return Array.from(new Set(
      permissions.map(p => String(p).trim()).filter(Boolean)
        .map(p => p.endsWith(':view') ? p.replace(':view', '') : p)
        .map(p => p === 'network' ? 'network-map' : p)
    ));
  }

  private isManageableTenantUser(user: TenantUser) {
    if (['admin', 'super_admin', 'tenant_admin'].includes(user.role)) return false;
    const me = this.auth.getUser();
    return user.id !== me?.id && user.username !== me?.username;
  }

  private firstValidationError() {
    const status = this.usernameStatus();
    if (this.usernameError) return this.usernameError;
    if (!this.editingUser() && status === 'checking')    return 'Wait for username availability check';
    if (!this.editingUser() && status === 'taken')       return 'Username already exists';
    if (!this.editingUser() && status === 'unavailable') return 'Could not check username availability';
    if (!this.editingUser() && status !== 'available')   return 'Confirm username availability';
    return this.passwordErrors[0] || '';
  }

  private validateUsername(username: string) {
    const value = (username || '').trim();
    if (!value) return 'Username or email is required';
    if (/\s/.test(value)) return 'Username or email cannot contain spaces';

    if (value.includes('@')) {
      if (value.length > 100) return 'Email must be 100 characters or less';
      if (value.includes('..') || !this.emailPattern.test(value)) {
        return 'Enter a valid email address (e.g. john@company.com)';
      }
    } else {
      if (value.length < 4) return 'Username must be at least 4 characters';
      if (value.length > 50) return 'Username must be 50 characters or less';
      if (!/^[A-Za-z]/.test(value)) return 'Username must start with a letter';
      if (!/[A-Za-z0-9]$/.test(value)) return 'Username must end with a letter or number';
      if (/[._-]{2,}/.test(value)) return 'Username cannot contain consecutive special characters';
      if (!this.plainUsernamePattern.test(value)) {
        return 'Use letters, numbers, dot, underscore, or hyphen only';
      }
      if ((value.match(/[A-Za-z]/g) || []).length < 2) {
        return 'Username must contain at least 2 letters';
      }
    }

    if (!this.editingUser() && this.users().some(u => u.username?.trim().toLowerCase() === value.toLowerCase())) {
      return 'Username or email already exists';
    }
    return '';
  }

  private validatePassword(password: string, username: string, required: boolean) {
    const value = password || '';
    const errors: string[] = [];
    if (!value) { if (required) errors.push('Password is required'); return errors; }
    if (value.length < 8)            errors.push('Password must be at least 8 characters');
    if (!/[A-Z]/.test(value))        errors.push('Password needs an uppercase letter');
    if (!/[a-z]/.test(value))        errors.push('Password needs a lowercase letter');
    if (!/[0-9]/.test(value))        errors.push('Password needs a number');
    if (!/[^A-Za-z0-9]/.test(value)) errors.push('Password needs a special character');
    if (username.trim() && value.toLowerCase() === username.trim().toLowerCase()) errors.push('Password cannot be the same as username');
    return errors;
  }

  private clearUsernameCheck() {
    if (this.usernameTimer) { clearTimeout(this.usernameTimer); this.usernameTimer = null; }
    this.usernameCheckSub?.unsubscribe();
    this.usernameCheckSub = null;
    this.usernameStatus.set('idle');
  }
}
