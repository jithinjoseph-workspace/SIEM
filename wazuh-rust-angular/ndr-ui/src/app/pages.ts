import {
  Activity, Ban, Bell, Bot, Brain, Bug, Cloud, Cpu, Crosshair, Database, EyeOff, FileBarChart, FileCheck, FileSearch,
  FileText, FolderSearch, Gauge, Globe, HelpCircle, Inbox, LayoutDashboard, ListChecks, ListFilter, Map as MapIcon,
  Monitor, Network, Plug, Radio, RotateCcw, Scale, ScanSearch, ScrollText, Search, Server, Settings, Share2, Shield,
  ShieldAlert, ShieldCheck, Sliders, Sparkles, Target, Terminal, User, Users, Zap,
} from 'lucide-angular';
import type { Level } from '../services/auth/permissions';

/**
 * Every page of the analyst and client admin consoles, with the licence module it belongs to, the
 * permission it needs and its place in the menu. The menus, the route check (auth-guard.ts), the
 * search bar and the user form all read this list; pages.spec.ts fails when a route is missing here.
 * Modules are named as in provigil-common modules.rs; 'siem|edr' is either of them.
 */
export interface Page {
  route: string;
  label: string;
  /** '' = every client */
  module: string;
  /** a second module the page also needs ('ai' also means: switched on for the client) */
  with?: string;
  /** not for clients that have this module */
  without?: string;
  /** undefined = every signed-in user; 'a|b' is either of them */
  permission?: string;
  /** the least level of it that opens the page; undefined = 'view' */
  level?: Level;
  icon?: any;
  /** product heading and group in the menu; undefined = not in the menu */
  menu?: [product: string, section: string];
  /** in the menu of the default client only */
  defaultClientOnly?: true;
}

const A = '/analyst', CONSOLE = '/analyst/siem-classic/console', T = '/tenant-admin';

export const PAGES: Page[] = [
  // ── every client ──
  // Overview: who may open it is AuthService.mayOpen (it shows the parts of NDR, SIEM and EDR)
  { route: `${A}/dashboard`,      label: 'Overview',           module: 'ndr|siem|edr', icon: LayoutDashboard, menu: ['', 'OVERVIEW'] },
  { route: `${A}/reports-center`, label: 'Executive & Access', module: '', permission: 'executive', icon: FileBarChart, menu: ['', 'OVERVIEW'] },
  { route: `${A}/integrations`,   label: 'Integrations',       module: '', icon: Plug, menu: ['', 'OVERVIEW'] },
  { route: '/xdr/alerts',         label: 'XDR Incidents',      module: 'siem|edr', permission: 'alerts|siem-alerts', icon: Shield, menu: ['', 'OVERVIEW'] },
  { route: '/xdr/tuning',         label: 'XDR Tuning',         module: 'siem|edr', permission: 'alerts|siem-alerts', level: 'full', icon: Settings, menu: ['', 'OVERVIEW'] },
  { route: `${A}/settings`,       label: 'Settings',           module: '' },
  { route: `${A}/support`,        label: 'Support',            module: '' },
  { route: `${A}/security`,       label: 'Security',           module: '' },

  // ── NDR ──
  { route: `${A}/alerts`,        label: 'Alerts',           module: 'ndr', permission: 'alerts',        icon: Bell,         menu: ['NDR', 'THREATS'] },
  { route: `${A}/triage`,        label: 'Alert Triage',     module: 'ndr', permission: 'alerts',        icon: ListChecks,   menu: ['NDR', 'THREATS'] },
  { route: `${A}/threat-map`,    label: 'Attack Map',       module: 'ndr', permission: 'alerts',        icon: MapIcon,      menu: ['NDR', 'THREATS'] },
  { route: `${A}/logs`,          label: 'Network',          module: 'ndr', permission: 'logs',          icon: FileText,     menu: ['NDR', 'NETWORK'] },
  { route: `${A}/network-map`,   label: 'Network Map',      module: 'ndr', permission: 'network-map',   icon: Network,      menu: ['NDR', 'NETWORK'] },
  { route: `${A}/ml`,            label: 'Machine Learning', module: 'ndr', permission: 'alerts', level: 'work',        icon: Brain,        menu: ['NDR', 'NETWORK'] },
  { route: `${A}/assets`,        label: 'Assets',           module: 'ndr', permission: 'assets',        icon: Server,       menu: ['NDR', 'NETWORK'] },
  { route: `${A}/live`,          label: 'Live Stream',      module: 'ndr', permission: 'live' },
  { route: `${A}/rules`,         label: 'Rules',            module: 'ndr', permission: 'rules',         icon: ShieldAlert,  menu: ['NDR', 'DETECTION'] },
  { route: `${A}/retrospective`, label: 'Retrospective',    module: 'ndr', permission: 'retrospective', level: 'full', icon: RotateCcw,    menu: ['NDR', 'DETECTION'] },
  { route: `${A}/honeypots`,     label: 'Honeypots',        module: 'ndr', permission: 'honeypots',     icon: Shield,       menu: ['NDR', 'DETECTION'] },
  { route: `${A}/tls-servers`,   label: 'TLS Servers',      module: 'ndr', permission: 'alerts',        icon: ScanSearch,   menu: ['NDR', 'DETECTION'] },
  { route: `${A}/evidence`,      label: 'Evidence',         module: 'ndr', permission: 'evidence',      icon: FolderSearch, menu: ['NDR', 'DETECTION'] },
  { route: `${A}/ai-activity`,   label: 'AI Activity',      module: 'ndr', with: 'ai', permission: 'ai-activity', icon: Bot, menu: ['NDR', 'AI'] },
  // every analyst may read the AI report, a viewer not
  { route: `${A}/ai-report`,     label: 'AI Report',        module: 'ndr', with: 'ai', permission: 'ai-report|alerts|dashboard', level: 'work' },
  { route: `${A}/health`,        label: 'System Health',    module: 'ndr', permission: 'health',        icon: Database,     menu: ['NDR', 'SENSORS'] },
  { route: `${A}/setup`,         label: 'Sensor Setup',     module: 'ndr', permission: 'setup',         icon: Settings,     menu: ['NDR', 'SENSORS'], defaultClientOnly: true },

  // ── SIEM ──
  { route: `${CONSOLE}/alerts`,       label: 'Alerts',             module: 'siem', permission: 'siem-alerts',     icon: Bell,        menu: ['SIEM', 'LOG MONITORING'] },
  { route: `${A}/siem-triage`,        label: 'Alert Triage',       module: 'siem', permission: 'siem-alerts',     icon: ListFilter,  menu: ['SIEM', 'LOG MONITORING'] },
  { route: `${CONSOLE}/telemetry`,    label: 'Telemetry',          module: 'siem', permission: 'siem-logs',       icon: ScrollText,  menu: ['SIEM', 'LOG MONITORING'] },
  { route: `${A}/siem-collectors`,    label: 'Collectors',         module: 'siem', permission: 'siem-collectors', icon: Inbox,       menu: ['SIEM', 'LOG MONITORING'] },
  { route: `${A}/siem-copilot`,       label: 'AI Copilot',         module: 'siem', with: 'ai', permission: 'siem-alerts', level: 'work', icon: Bot, menu: ['SIEM', 'INVESTIGATE'] },
  { route: `${A}/siem-investigate`,   label: 'Investigation',      module: 'siem', permission: 'siem-alerts', level: 'work',     icon: ScanSearch,  menu: ['SIEM', 'INVESTIGATE'] },
  { route: `${A}/siem-posture`,       label: 'Security Posture',   module: 'siem', permission: 'siem-alerts',     icon: ShieldCheck, menu: ['SIEM', 'INVESTIGATE'] },
  { route: `${A}/siem-rules`,         label: 'Rules',              module: 'siem', permission: 'siem-rules',      icon: ShieldAlert, menu: ['SIEM', 'LOG DETECTION'] },
  { route: `${A}/siem-sigma`,         label: 'Sigma Detection',    module: 'siem', permission: 'siem-rules',      icon: FileSearch,  menu: ['SIEM', 'LOG DETECTION'] },
  { route: `${A}/parsers`,            label: 'Dynamic Parsers',    module: 'siem', permission: 'siem-parsers',    icon: Cpu,         menu: ['SIEM', 'LOG DETECTION'] },
  { route: `${A}/logtest`,            label: 'Logtest',            module: 'siem', permission: 'siem-logtest',    icon: Terminal,    menu: ['SIEM', 'LOG DETECTION'] },
  { route: `${A}/siem-retrospective`, label: 'Retrospective',      module: 'siem', permission: 'siem-rules', level: 'full',      icon: RotateCcw,   menu: ['SIEM', 'LOG DETECTION'] },
  { route: `${A}/siem-suppressions`,  label: 'Suppressions',       module: 'siem', permission: 'siem-alerts', level: 'work',     icon: EyeOff,      menu: ['SIEM', 'LOG DETECTION'] },
  { route: `${A}/mitre`,              label: 'MITRE ATT&CK',       module: 'siem', permission: 'siem-mitre',      icon: Shield,      menu: ['SIEM', 'LOG DETECTION'] },
  { route: `${A}/redswarm`,           label: 'Red Swarm',          module: 'siem', permission: 'siem-mitre', level: 'full',      icon: Zap,         menu: ['SIEM', 'LOG DETECTION'] },
  { route: `${A}/siem-predictions`,   label: 'Threat Predictions', module: 'siem', permission: 'siem-mitre',      icon: Crosshair,   menu: ['SIEM', 'LOG DETECTION'] },
  { route: `${A}/siem-ai-oversight`,  label: 'AI Oversight',       module: 'siem', with: 'ai', permission: 'siem-alerts', level: 'full', icon: Scale, menu: ['SIEM', 'AI OVERSIGHT'] },
  { route: `${CONSOLE}/overview`,     label: 'SIEM Overview',      module: 'siem', permission: 'siem-dashboard' },
  { route: `${CONSOLE}/rules`,        label: 'Console Rules',      module: 'siem', permission: 'siem-rules' },
  { route: CONSOLE,                   label: 'SIEM Console',       module: 'siem', permission: 'siem-console' },

  // ── EDR (its permissions keep their siem- names, auth.ts EDR_PERMISSIONS) ──
  { route: `${A}/agents`,            label: 'Agent Fleet',          module: 'edr', permission: 'siem-agents',          icon: Server,      menu: ['EDR', 'ENDPOINTS'] },
  { route: `${A}/siem-coverage`,     label: 'Asset Coverage',       module: 'edr', permission: 'siem-agents',          icon: Monitor,     menu: ['EDR', 'ENDPOINTS'] },
  { route: `${A}/vulnerabilities`,   label: 'Vulnerabilities',      module: 'edr', permission: 'siem-vulnerabilities', icon: Bug,         menu: ['EDR', 'ENDPOINTS'] },
  { route: `${A}/active-response`,   label: 'Active Response',      module: 'edr', permission: 'siem-active-response', icon: Zap,         menu: ['EDR', 'ENDPOINT RESPONSE'] },
  { route: `${A}/deception`,         label: 'Deception',            module: 'edr', permission: 'siem-agents',          icon: Sparkles,    menu: ['EDR', 'ENDPOINT RESPONSE'] },
  { route: `${A}/fim`,               label: 'File Integrity (FIM)', module: 'edr', permission: 'siem-fim',             icon: FileCheck,   menu: ['EDR', 'INTEGRITY & COMPLIANCE'] },
  { route: `${A}/compliance`,        label: 'Compliance',           module: 'edr', permission: 'siem-compliance',      icon: ShieldCheck, menu: ['EDR', 'INTEGRITY & COMPLIANCE'] },
  { route: `${A}/intent-prediction`, label: 'Intent Radar',         module: 'edr', permission: 'siem-agents|siem-active-response', level: 'work', icon: Target,      menu: ['EDR', 'ENDPOINT RISK'] },
  { route: `${A}/risk-fabric`,       label: 'Risk Fabric',          module: 'edr', permission: 'siem-agents|siem-active-response', level: 'work', icon: Network,     menu: ['EDR', 'ENDPOINT RISK'] },

  // ── SOAR ──
  { route: `${A}/soar`,  label: 'Cases & Playbooks', module: 'soar', permission: 'soar', icon: Zap, menu: ['SOAR', 'RESPONSE'] },
  { route: `${A}/cases`, label: 'Case details',      module: 'soar', permission: 'soar' },

  // ── Threat Intelligence ── (the first page asks the NDR engine)
  { route: `${A}/intel`,             label: 'Threat Intel', module: 'threat_intel', with: 'ndr', permission: 'intel', icon: Search, menu: ['THREAT INTELLIGENCE', 'THREAT INTEL'] },
  { route: `${A}/siem-threat-intel`, label: 'Threat Feeds', module: 'threat_intel', permission: 'siem-alerts|intel', icon: Globe,  menu: ['THREAT INTELLIGENCE', 'THREAT INTEL'] },
  { route: `${A}/siem-swarm`,        label: 'Threat Swarm', module: 'threat_intel', permission: 'siem-alerts|intel', icon: Share2, menu: ['THREAT INTELLIGENCE', 'THREAT INTEL'] },

  // ── UEBA ──
  { route: `${A}/siem-identity`, label: 'Identity (UEBA)', module: 'ueba', permission: 'ueba', icon: Users, menu: ['UEBA', 'USERS & IDENTITY'] },

  // ── client admin (tenant admins have every permission) ──
  { route: `${T}/overview`,          label: 'Overview',            module: '', icon: LayoutDashboard, menu: ['', 'IDENTITY & ACCESS'] },
  { route: `${T}/users`,             label: 'Users & Sensors',     module: '', icon: Users,           menu: ['', 'IDENTITY & ACCESS'] },
  { route: `${T}/trusted-domains`,   label: 'Trusted Domains',     module: '', icon: Globe,           menu: ['', 'IDENTITY & ACCESS'] },
  { route: `${T}/sessions`,          label: 'Active Sessions',     module: '', icon: Activity,        menu: ['', 'IDENTITY & ACCESS'] },
  { route: `${T}/setup`,             label: 'Sensor Setup',        module: 'ndr', icon: Settings,     menu: ['', 'NDR'] },
  { route: `${T}/azure-flows`,       label: 'Azure Flow Logs',     module: 'ndr', icon: Cloud,        menu: ['', 'NDR'] },
  { route: `${T}/siem-sources`,      label: 'Log Sources',         module: 'siem|ueba', icon: Radio,  menu: ['', 'LOG SOURCES'] },
  { route: `${T}/syslog-devices`,    label: 'Syslog Devices',      module: 'siem|ueba', icon: Radio,  menu: ['', 'LOG SOURCES'] },
  // SIEM without EDR: collectors only (the agent runs on the collector)
  { route: `${T}/agent-deployment`,  label: 'Log Collection',      module: 'siem', without: 'edr', icon: Server, menu: ['', 'LOG SOURCES'] },
  { route: `${T}/agent-deployment`,  label: 'Agent Deployment',    module: 'edr', icon: Server,       menu: ['', 'EDR'] },
  { route: `${T}/endpoint-policies`, label: 'Endpoint Policies',   module: 'edr', icon: Ban,          menu: ['', 'EDR'] },
  { route: `${T}/settings`,          label: 'Detection Settings',  module: '', icon: Sliders,         menu: ['', 'DATA & AI'] },
  { route: `${T}/retention`,         label: 'Retention & Archive', module: 'siem|ueba', icon: Server, menu: ['', 'DATA & AI'] },
  { route: `${T}/analyst-insights`,  label: 'Analyst Insights',    module: 'siem', icon: Gauge,       menu: ['', 'DATA & AI'] },
  { route: `${T}/threat-swarm`,      label: 'Threat Swarm',        module: 'threat_intel', icon: Share2, menu: ['', 'DATA & AI'] },
  // the approval policy for automatic actions is SOAR's too
  { route: `${T}/ai-guardrails`,     label: 'AI Guardrails',       module: 'siem|soar', icon: Scale,  menu: ['', 'DATA & AI'] },
  { route: `${T}/profile`,           label: 'My Profile',          module: '', icon: User,            menu: ['', 'OPERATIONS'] },
  { route: `${T}/support`,           label: 'Support Center',      module: '', icon: HelpCircle,      menu: ['', 'OPERATIONS'] },
  { route: `${T}/security`,          label: 'Security',            module: '' },
];

/** The entries of an address ('/analyst/cases/7' is Case details); usually one. */
export function pagesAt(url: string): Page[] {
  const path = url.split(/[?#]/)[0];
  const hits = PAGES.filter(p => path === p.route || path.startsWith(p.route + '/'));
  const longest = Math.max(0, ...hits.map(p => p.route.length));
  return hits.filter(p => p.route.length === longest);
}

/** Whether a client has the modules of a page; `has` answers for one module. */
export function pageLicensed(p: Page, has: (module: string) => boolean): boolean {
  const any = (list: string) => list.split('|').some(has);
  return (!p.module || any(p.module)) && (!p.with || any(p.with)) && !(p.without && any(p.without));
}

/** Menu groups in list order, from the pages the user may open. */
export function menuGroups(pages: Page[]): { product: string; section: string; pages: Page[] }[] {
  const groups: { product: string; section: string; pages: Page[] }[] = [];
  for (const p of pages) {
    if (!p.menu) continue;
    const [product, section] = p.menu;
    const g = groups.find(x => x.product === product && x.section === section);
    if (g) g.pages.push(p);
    else groups.push({ product, section, pages: [p] });
  }
  return groups;
}
