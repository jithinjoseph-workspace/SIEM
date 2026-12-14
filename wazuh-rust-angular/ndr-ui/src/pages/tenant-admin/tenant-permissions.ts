import {
  Activity, Bell, Bot, Bug, Cpu, FileCheck, FileText, FolderSearch,
  Gem, Globe, Inbox, Layers, LayoutDashboard, Network, Radio, RotateCcw,
  ScrollText, Server, Shield, ShieldAlert, ShieldCheck, Terminal, Users, Zap
} from 'lucide-angular';
import { pageLicensed, PAGES } from '../../app/pages';

export interface PermissionOption {
  key: string;
  label: string;
  description: string;
  icon: any;
  /** the module ('a+b': both), for a permission no page in app/pages.ts names */
  module?: string;
  isSuiteMaster?: boolean;
}

export interface PermissionCategory {
  id: 'shared' | 'ndr' | 'siem' | 'edr' | 'soar' | 'tip' | 'ueba';
  title: string;
  accent: 'cyan' | 'emerald' | 'sky' | 'violet';
  options: (PermissionOption & { resolvedSubPages: string[] })[];
}

export const TENANT_PERMISSION_OPTIONS: PermissionOption[] = [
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
  },
  {
    key: 'ai-report',
    label: 'AI Threat Reports',
    description: 'AI-generated executive & threat intelligence reports',
    icon: Bot,
    module: 'ndr+ai',
  },

  // NDR pages
  {
    key: 'alerts',
    label: 'NDR Alerts & Detection',
    description: 'Network alerts, triage, attack map, and ML anomaly detection',
    icon: Bell,
  },
  { key: 'logs',         label: 'Network Logs',          description: 'Raw & parsed network telemetry records', icon: FileText },
  {
    key: 'assets',
    label: 'Network Assets',
    description: 'Discovered network hosts and service inventory',
    icon: Server,
  },
  { key: 'network-map',  label: 'Network Topology Map',  description: 'Interactive east-west & external topology', icon: Network },
  { key: 'live',         label: 'Live Telemetry Stream', description: 'Real-time ProVigil Scout & Sentry stream',  icon: Radio },
  {
    key: 'intel',
    label: 'Threat Intelligence',
    description: 'Indicator look-up, threat feeds and the Threat Swarm',
    icon: Globe,
  },
  { key: 'rules',        label: 'NDR Rules',             description: 'Network SIGMA & correlation rules',         icon: Gem },
  { key: 'retrospective',label: 'Retrospective Scan',    description: 'Historical rule re-scan over network logs', icon: RotateCcw },
  { key: 'honeypots',    label: 'Deception Honeypots',   description: 'Network decoy trap management',             icon: Shield },
  { key: 'soar',         label: 'SOAR & Playbooks',      description: 'Cases, automated playbooks & response',     icon: Zap },
  { key: 'evidence',     label: 'Evidence Locker',       description: 'PCAP & forensic artifact locker',           icon: FolderSearch },
  { key: 'health',       label: 'System Health',         description: 'Engine, sensor & pipeline health',          icon: Activity },

  // SIEM pages
  {
    key: 'siem',
    label: 'Full SIEM Suite (Master Switch)',
    description: 'Grants access to every SIEM monitoring, detection & AI page',
    icon: Layers,
    isSuiteMaster: true,
    module: 'siem',
  },
  { key: 'siem-dashboard', label: 'SIEM Overview',           description: 'Log & endpoint security events overview', icon: ShieldAlert },
  {
    key: 'siem-alerts',
    label: 'SIEM Alerts & Investigation',
    description: 'Rule alerts, triage, investigation, suppressions & AI analysis',
    icon: Bell,
  },
  { key: 'siem-logs',      label: 'SIEM Telemetry Logs',     description: 'Ingested log search & live stream',       icon: ScrollText },
  { key: 'siem-collectors', label: 'Log Collectors',         description: 'Collectors and the computers and devices sending logs through them', icon: Inbox },
  {
    key: 'siem-rules',
    label: 'SIEM & Sigma Rules',
    description: 'Detection rules, Sigma studio & retrospective scans',
    icon: Gem,
  },
  { key: 'siem-parsers',   label: 'Dynamic Parsers',         description: 'Learned log decoders & custom parsers',   icon: Cpu },
  { key: 'siem-logtest',   label: 'Logtest Console',         description: 'Interactive rule & decoder testing',      icon: Terminal },
  {
    key: 'siem-mitre',
    label: 'MITRE ATT&CK & Predictions',
    description: 'ATT&CK matrix, Red Swarm & threat forecasting',
    icon: Shield,
  },

  // EDR pages (all display labels use EDR terminology; backend keys remain siem-* for compatibility)
  {
    key: 'edr',
    label: 'Full EDR Suite (Master Switch)',
    description: 'Grants access to every EDR page except endpoint deployment',
    icon: Server,
    isSuiteMaster: true,
    module: 'edr',
  },
  {
    key: 'siem-agents',
    label: 'EDR Endpoint Fleet & Risk',
    description: 'Managed endpoints, coverage, deception & risk fabric',
    icon: Server,
  },
  { key: 'siem-agent-deploy',    label: 'EDR Endpoint Deployment',       description: 'Enroll and deploy new endpoint agents',   icon: Server, module: 'edr' },
  { key: 'siem-vulnerabilities', label: 'EDR Vulnerabilities (CVE)',     description: 'CVE detections & patch posture per host', icon: Bug },
  { key: 'siem-compliance',      label: 'EDR Compliance Audit',          description: 'Endpoint configuration assessment',       icon: ShieldCheck },
  { key: 'siem-fim',             label: 'EDR File Integrity (FIM)',      description: 'Real-time endpoint file integrity events',icon: FileCheck },
  { key: 'siem-active-response', label: 'EDR Active Response',           description: 'Host containment & IP block actions',     icon: Zap },

  // UEBA
  { key: 'ueba', label: 'Identity (UEBA)', description: 'User risk, unusual sign-ins, sessions & Active Directory', icon: Users },
];

/** The names of the pages a permission opens for a client with these modules. */
const pagesOf = (key: string, feats: string[]) => PAGES
  .filter(p => p.permission?.split('|').includes(key) && pageLicensed(p, m => feats.includes(m)))
  .map(p => p.label);

const CATEGORIES: { id: PermissionCategory['id']; title: string; accent: PermissionCategory['accent']; keys: string[] }[] = [
  { id: 'shared', title: 'OVERVIEW & SHARED', accent: 'cyan', keys: ['dashboard', 'executive', 'ai-activity', 'ai-report'] },
  { id: 'ndr', title: 'NDR · THREATS, NETWORK & DETECTION', accent: 'emerald',
    keys: ['alerts', 'logs', 'assets', 'network-map', 'live', 'rules', 'retrospective', 'honeypots', 'evidence', 'health'] },
  { id: 'siem', title: 'SIEM · LOGS, DETECTION & AI', accent: 'sky',
    keys: ['siem', 'siem-dashboard', 'siem-alerts', 'siem-logs', 'siem-collectors', 'siem-rules', 'siem-parsers', 'siem-logtest', 'siem-mitre'] },
  { id: 'edr', title: 'EDR · ENDPOINTS, RISK & RESPONSE', accent: 'violet',
    keys: ['edr', 'siem-agents', 'siem-agent-deploy', 'siem-vulnerabilities', 'siem-compliance', 'siem-fim', 'siem-active-response'] },
  { id: 'soar', title: 'SOAR · CASES & PLAYBOOKS', accent: 'emerald', keys: ['soar'] },
  { id: 'tip', title: 'TIP · THREAT INTELLIGENCE', accent: 'sky', keys: ['intel'] },
  { id: 'ueba', title: 'UEBA · USERS & IDENTITY', accent: 'violet', keys: ['ueba'] },
];

/** The permissions a client's licence has, under the product they belong to. */
export function buildPermissionCategories(feats: string[]): PermissionCategory[] {
  const product: Record<string, string> = { ndr: 'ndr', siem: 'siem', edr: 'edr', soar: 'soar', tip: 'threat_intel', ueba: 'ueba' };
  return CATEGORIES
    .filter(c => c.id === 'shared' || feats.includes(product[c.id]))
    .map(({ keys, ...cat }) => ({
      ...cat,
      options: keys
        .map(k => TENANT_PERMISSION_OPTIONS.find(p => p.key === k)!)
        .map(p => ({ ...p, resolvedSubPages: pagesOf(p.key, feats) }))
        .filter(p => p.key === 'dashboard' || p.resolvedSubPages.length > 0 || p.module?.split('+').every(m => feats.includes(m))),
    }))
    .filter(cat => cat.options.length > 0);
}
