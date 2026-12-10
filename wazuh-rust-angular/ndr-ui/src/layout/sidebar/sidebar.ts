import { Component, OnDestroy, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { NavigationEnd, Router, RouterModule } from '@angular/router';
import { filter, Subscription } from 'rxjs';
import {
  LayoutDashboard, LayoutGrid, FileBarChart, Plug, Bell, FileText, ShieldAlert, Search,
  Database, Settings, Network, Zap, FolderSearch, Bot, Server, Inbox,
  ChevronDown, Map as MapIcon, Shield, RotateCcw,
  ScrollText, ListChecks,
  Cpu, Bug, ShieldCheck, FileCheck, Terminal, Monitor, Globe,
  ListFilter, EyeOff, Crosshair, Gauge, Brain, Users, Share2, Target, Sparkles, Scale, ScanSearch, FileSearch,
  LucideAngularModule
} from 'lucide-angular';
import { AuthService } from '../../services/auth/auth';

interface NavItem {
  label: string;
  route: string;
  icon: any;
  permission?: string;
  queryParams?: Record<string, string>;
}

interface NavGroup {
  section: string;
  collapsed: boolean;
  items: NavItem[];
  /** The module heading shown above the module's first group (NDR, SIEM) when both are licensed. */
  product?: string;
}

@Component({
  selector: 'app-sidebar',
  standalone: true,
  imports: [CommonModule, RouterModule, LucideAngularModule],
  templateUrl: './sidebar.html',
  styleUrl: './sidebar.css',
})
export class Sidebar implements OnInit, OnDestroy {
  navGroups: NavGroup[] = [];
  ChevronDownIcon = ChevronDown;
  private navigationSub?: Subscription;

  constructor(private auth: AuthService, private router: Router) {}

  ngOnInit() {
    this.buildNavigation();
  }

  trackGroup(index: number, group: NavGroup) {
    return group.section;
  }

  trackItem(index: number, item: NavItem) {
    return item.route;
  }

  ngOnDestroy() { this.navigationSub?.unsubscribe(); }

  toggleGroup(group: NavGroup) { group.collapsed = !group.collapsed; }

  isActive(item: NavItem): boolean {
    if (item.queryParams) {
      const tree = this.router.createUrlTree([item.route], { queryParams: item.queryParams });
      return this.router.isActive(tree, { paths: 'exact', queryParams: 'exact', fragment: 'ignored', matrixParams: 'ignored' });
    }
    return this.router.isActive(item.route, { paths: 'exact', queryParams: 'ignored', fragment: 'ignored', matrixParams: 'ignored' });
  }

  private buildNavigation() {
    // Preserve collapsed state across navigation rebuilds
    const collapsed = new Map<string, boolean>();
    this.navGroups.forEach(g => collapsed.set(g.section, g.collapsed));
 
    const user = this.auth.getUser();
    const isDefaultTenant = user?.tenant_id === 'default';
 
    const has = (p: string) => this.auth.hasPermission(p);

    // NDR pages follow the client's licence (the `ndr` feature), like the SIEM ones follow `siem`
    const hasNdr = this.auth.hasFeature('ndr');

    const overviewItems: NavItem[] = [];
    // Overview: one page, NDR's overview then the SIEM overview (each when licensed); a SIEM-only
    // client's Overview is the SIEM overview page
    const overviewHasSiem = this.auth.hasFeature('siem') && has('siem-dashboard');
    if (hasNdr && (has('dashboard') || overviewHasSiem)) overviewItems.push({ label: 'Overview', route: '/analyst/dashboard', icon: LayoutDashboard, permission: 'dashboard' });
    else if (overviewHasSiem) overviewItems.push({ label: 'Overview', route: '/analyst/siem-classic/console/overview', icon: LayoutDashboard, permission: 'siem-dashboard' });
    if (overviewItems.length) overviewItems.push({ label: 'My Dashboards', route: '/analyst/dashboards', icon: LayoutGrid });
    if (overviewItems.length && has('executive')) overviewItems.push({ label: 'Executive & Access', route: '/analyst/reports-center', icon: FileBarChart, permission: 'executive' });
    if (overviewItems.length) overviewItems.push({ label: 'Integrations', route: '/analyst/integrations', icon: Plug });

    const threatItems: NavItem[] = [];
    if (hasNdr && has('alerts')) threatItems.push({ label: 'Alerts',       route: '/analyst/alerts',     icon: Bell,    permission: 'alerts' });
    if (hasNdr && has('alerts')) threatItems.push({ label: 'Alert Triage', route: '/analyst/triage',     icon: ListChecks, permission: 'alerts' });
    if (hasNdr && has('intel') && this.auth.hasFeature('threat_intel'))  threatItems.push({ label: 'Threat Intel', route: '/analyst/intel',       icon: Search,  permission: 'intel'  });
    if (hasNdr && has('alerts')) threatItems.push({ label: 'Attack Map',   route: '/analyst/threat-map',  icon: MapIcon, permission: 'alerts' });

    const networkItems: NavItem[] = [];
    if (hasNdr && has('logs'))        networkItems.push({ label: 'Network',     route: '/analyst/logs',        icon: FileText, permission: 'logs'        });
    if (hasNdr && has('network-map')) networkItems.push({ label: 'Network Map', route: '/analyst/network-map', icon: Network,  permission: 'network-map' });
    if (hasNdr && has('alerts'))      networkItems.push({ label: 'Machine Learning', route: '/analyst/ml', icon: Brain, permission: 'alerts' });
    if (hasNdr && has('assets'))      networkItems.push({ label: 'Assets',      route: '/analyst/assets',      icon: Server,   permission: 'assets'      });
    // pages NDR shares with SIEM (UEBA from agentless logs, threat feeds, asset coverage): in the
    // SIEM menu when the client has SIEM, else here
    if (hasNdr && !this.auth.hasFeature('siem')) {
      if (has('alerts')) threatItems.push({ label: 'Identity (UEBA)', route: '/analyst/siem-identity', icon: Users, permission: 'alerts' });
      if (has('intel') && this.auth.hasFeature('threat_intel')) threatItems.push({ label: 'Threat Feeds', route: '/analyst/siem-threat-intel', icon: Globe, permission: 'intel' });
      if (has('assets') && !this.auth.hasFeature('edr')) networkItems.push({ label: 'Asset Coverage', route: '/analyst/siem-coverage', icon: Monitor, permission: 'assets' });
    }

    const enforceItems: NavItem[] = [];
    if (hasNdr && has('rules'))       enforceItems.push({ label: 'Rules',         route: '/analyst/rules',         icon: ShieldAlert, permission: 'rules'  });
    if (hasNdr && has('retrospective')) enforceItems.push({ label: 'Retrospective', route: '/analyst/retrospective', icon: RotateCcw,   permission: 'retrospective' });
    if (hasNdr && has('honeypots'))   enforceItems.push({ label: 'Honeypots',     route: '/analyst/honeypots',     icon: Shield,      permission: 'honeypots' });

    const systemItems: NavItem[] = [];
    if (hasNdr && has('health')) systemItems.push({ label: 'System Health', route: '/analyst/health', icon: Database, permission: 'health' });
    if (hasNdr && isDefaultTenant && has('setup')) systemItems.push({ label: 'Sensor Setup', route: '/analyst/setup', icon: Settings, permission: 'setup' });

    const responseItems: NavItem[] = [];
    if (hasNdr && has('soar') && this.auth.hasFeature('soar'))
      responseItems.push({ label: 'SOAR', route: '/analyst/soar', icon: Zap, permission: 'soar' });
    if (hasNdr && has('evidence')) responseItems.push({ label: 'Evidence', route: '/analyst/evidence', icon: FolderSearch, permission: 'evidence' });

    const intelItems: NavItem[] = [];
    if (hasNdr && has('ai-activity') && this.auth.isTenantAiEnabled())
      intelItems.push({ label: 'AI Activity', route: '/analyst/ai-activity', icon: Bot, permission: 'ai-activity' });

    // SIEM: logs and detection engineering (watch, investigate, detect, intel, AI oversight).
    // EDR: the endpoint agent (fleet, endpoint response, integrity, endpoint risk), its own licence module.
    const hasSiem = this.auth.hasFeature('siem');
    const hasEdr = this.auth.hasFeature('edr');
    // licence modules beyond SIEM/NDR: AI pages and threat-intel pages
    const aiOn = this.auth.isTenantAiEnabled();
    const intelOn = this.auth.hasFeature('threat_intel');
    const AI_PAGES = ['/analyst/siem-copilot'];
    const INTEL_PAGES = ['/analyst/siem-threat-intel', '/analyst/siem-swarm'];
    const byModule = (i: NavItem) => (aiOn || !AI_PAGES.includes(i.route)) && (intelOn || !INTEL_PAGES.includes(i.route));
    const licensed = (on: boolean) => (items: NavItem[]) => on ? items.filter(i => has(i.permission!) && byModule(i)) : [];
    const siemGroup = licensed(hasSiem), edrGroup = licensed(hasEdr);

    const monitorItems = siemGroup([
      { label: 'Alerts',              route: '/analyst/siem-classic/console/alerts',    icon: Bell,        permission: 'siem-alerts' },
      { label: 'Alert Triage',        route: '/analyst/siem-triage',                    icon: ListFilter,  permission: 'siem-alerts' },
      { label: 'Telemetry',           route: '/analyst/siem-classic/console/telemetry', icon: ScrollText,  permission: 'siem-logs' },
      { label: 'Collectors',          route: '/analyst/siem-collectors',                icon: Inbox,       permission: 'siem-agents' },
    ]);
    const investigateItems = siemGroup([
      { label: 'AI Copilot',          route: '/analyst/siem-copilot',     icon: Bot,         permission: 'siem-alerts' },
      { label: 'Investigation',       route: '/analyst/siem-investigate', icon: ScanSearch,  permission: 'siem-alerts' },
    ]);
    // the per-tenant SOAR (cases and playbooks; one page for NDR and SIEM, in NDR's menu when licensed)
    if (hasSiem && !hasNdr && has('soar') && this.auth.hasFeature('soar'))
      investigateItems.push({ label: 'Cases & Playbooks', route: '/analyst/soar', icon: FolderSearch, permission: 'soar' });
    const detectionItems = siemGroup([
      { label: 'Rules',               route: '/analyst/siem-rules',          icon: ShieldAlert, permission: 'siem-rules' },
      { label: 'Sigma Detection',     route: '/analyst/siem-sigma',          icon: FileSearch,  permission: 'siem-rules' },
      { label: 'Dynamic Parsers',     route: '/analyst/parsers',             icon: Cpu,         permission: 'siem-parsers' },
      { label: 'Logtest',             route: '/analyst/logtest',             icon: Terminal,    permission: 'siem-logtest' },
      { label: 'Retrospective',       route: '/analyst/siem-retrospective',  icon: RotateCcw,   permission: 'siem-rules' },
      { label: 'Suppressions',        route: '/analyst/siem-suppressions',   icon: EyeOff,      permission: 'siem-alerts' },
      { label: 'MITRE ATT&CK',        route: '/analyst/mitre',               icon: Shield,      permission: 'siem-mitre' },
      { label: 'Red Swarm',           route: '/analyst/redswarm',            icon: Zap,         permission: 'siem-mitre' },
    ]);
    const intelSiemItems = siemGroup([
      { label: 'Threat Intel',        route: '/analyst/siem-threat-intel',  icon: Globe,       permission: 'siem-alerts' },
      { label: 'Identity (UEBA)',     route: '/analyst/siem-identity',      icon: Users,       permission: 'siem-alerts' },
      { label: 'Threat Predictions',  route: '/analyst/siem-predictions',   icon: Crosshair,   permission: 'siem-mitre' },
      { label: 'Threat Swarm',        route: '/analyst/siem-swarm',         icon: Share2,      permission: 'siem-alerts' },
      { label: 'Security Posture',    route: '/analyst/siem-posture',       icon: ShieldCheck, permission: 'siem-alerts' },
    ]);
    const oversightItems = siemGroup([
      { label: 'AI Oversight',        route: '/analyst/siem-ai-oversight',  icon: Scale,     permission: 'siem-alerts' },
    ]).filter(() => aiOn);

    // the agent fleet: in EDR with EDR, else in SIEM (the agent then only collects logs)
    const fleet: NavItem = { label: 'Agent Fleet', route: '/analyst/agents', icon: Server, permission: 'siem-agents' };
    if (!hasEdr) monitorItems.push(...siemGroup([fleet]));
    const endpointItems = edrGroup([
      fleet,
      { label: 'Asset Coverage',      route: '/analyst/siem-coverage',   icon: Monitor,     permission: 'siem-agents' },
      { label: 'Vulnerabilities',     route: '/analyst/vulnerabilities', icon: Bug,         permission: 'siem-vulnerabilities' },
    ]);
    const endpointResponseItems = edrGroup([
      { label: 'Active Response',     route: '/analyst/active-response', icon: Zap,         permission: 'siem-active-response' },
      { label: 'Deception',           route: '/analyst/deception',       icon: Sparkles,    permission: 'siem-agents' },
    ]);
    const integrityItems = edrGroup([
      { label: 'File Integrity (FIM)', route: '/analyst/fim',            icon: FileCheck,   permission: 'siem-fim' },
      { label: 'Compliance',          route: '/analyst/compliance',      icon: ShieldCheck, permission: 'siem-compliance' },
    ]);
    const endpointRiskItems = edrGroup([
      { label: 'Intent Radar',        route: '/analyst/intent-prediction', icon: Target,    permission: 'siem-agents' },
      { label: 'Risk Fabric',         route: '/analyst/risk-fabric',       icon: Network,   permission: 'siem-agents' },
    ]);

    // XDR incidents and their tuning (xdr_engine.rs: host alerts, with network detections when NDR is on)
    if ((hasSiem || hasEdr) && has('alerts|siem-alerts')) {
      overviewItems.push({ label: 'XDR Incidents', route: '/xdr/alerts', icon: Shield });
      overviewItems.push({ label: 'XDR Tuning', route: '/xdr/tuning', icon: Settings });
    }

    // Overview (shared) first, then NDR, SIEM and EDR; a product heading above each product's
    // groups when the client has more than one. Section names are unique (they key the collapse state).
    const group = (section: string, items: NavItem[]): NavGroup[] => items.length ? [{ section, collapsed: false, items }] : [];
    const products = [
      { name: 'NDR', groups: [
        ...group('THREATS', threatItems),
        ...group('NETWORK', networkItems),
        ...group('DETECTION', enforceItems),
        ...group('RESPONSE', responseItems),
        ...group('AI', intelItems),
        ...group('SENSORS', systemItems),
      ] },
      { name: 'SIEM', groups: [
        ...group('LOG MONITORING', monitorItems),
        ...group('INVESTIGATE', investigateItems),
        ...group('LOG DETECTION', detectionItems),
        ...group('THREAT INTEL & IDENTITY', intelSiemItems),
        ...group('AI OVERSIGHT', oversightItems),
      ] },
      { name: 'EDR', groups: [
        ...group('ENDPOINTS', endpointItems),
        ...group('ENDPOINT RESPONSE', endpointResponseItems),
        ...group('INTEGRITY & COMPLIANCE', integrityItems),
        ...group('ENDPOINT RISK', endpointRiskItems),
      ] },
    ].filter(p => p.groups.length);
    if (products.length > 1) products.forEach(p => p.groups[0].product = p.name);
    this.navGroups = [...group('OVERVIEW', overviewItems), ...products.flatMap(p => p.groups)];

    // Restore any previously collapsed groups so navigation doesn't reset them
    this.navGroups.forEach(g => {
      if (collapsed.has(g.section)) g.collapsed = collapsed.get(g.section)!;
    });
  }
}
