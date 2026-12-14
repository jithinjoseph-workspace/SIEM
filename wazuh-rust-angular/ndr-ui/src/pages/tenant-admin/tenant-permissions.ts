import {
  Activity, Bell, Bot, Bug, Cpu, FileCheck, FileText, FolderSearch,
  Gem, Globe, Inbox, Layers, LayoutDashboard, Network, Radio, RotateCcw,
  ScrollText, Server, Shield, ShieldAlert, ShieldCheck, Terminal, Users, Zap
} from 'lucide-angular';

export interface PermissionOption {
  key: string;
  label: string;
  description: string;
  icon: any;
  requiredFeatures?: string[];
  isSuiteMaster?: boolean;
  subPages?: (feats: string[]) => string[];
}

export interface PermissionCategory {
  id: 'shared' | 'ndr' | 'siem' | 'edr' | 'ueba';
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

  // UEBA
  { key: 'ueba', label: 'Identity (UEBA)', description: 'User risk, unusual sign-ins, sessions & Active Directory', icon: Users, requiredFeatures: ['ueba'] },
];

export function buildPermissionCategories(feats: string[]): PermissionCategory[] {
  const hasNdr = feats.includes('ndr');
  const hasSiem = feats.includes('siem');
  const hasEdr = feats.includes('edr');

  const licensed = TENANT_PERMISSION_OPTIONS.filter(p => {
    if (!p.requiredFeatures || p.requiredFeatures.length === 0) return true;
    return p.requiredFeatures.some(f => feats.includes(f));
  });

  const cats: { id: PermissionCategory['id']; title: string; accent: 'cyan' | 'emerald' | 'sky' | 'violet'; keys: string[] }[] = [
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
    {
      id: 'ueba',
      title: 'UEBA · USERS & IDENTITY',
      accent: 'violet',
      keys: ['ueba'],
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
}
