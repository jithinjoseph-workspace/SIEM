import { Routes } from '@angular/router';
import { provideCharts, withDefaultRegisterables } from 'ng2-charts';
import { authGuard } from '../services/auth/auth-guard';
import { homeGuard, siemHomeRedirect, xdrGuard } from './home.guard';

export const routes: Routes = [
  // Smart home redirect — sends user to the right dashboard based on installed product
  { path: '', pathMatch: 'full', canActivate: [homeGuard], loadComponent: () => import('../pages/login/login').then(m => m.Login) },
  {
    path: 'login',
    loadComponent: () => import('../pages/login/login')
      .then(m => m.Login)
  },

  /* ── ANALYST pages (wrapped by AnalystLayout → .analyst-shell) ─── */
  {
    path: 'analyst',
    canActivate: [authGuard],
    loadComponent: () => import('../layout/analyst-layout/analyst-layout')
      .then(m => m.AnalystLayout),
    children: [
      { path: 'dashboard',   canActivate: [authGuard, siemHomeRedirect], data: { role: 'analyst' }, loadComponent: () => import('../pages/analyst/dashboard/dashboard').then(m => m.Dashboard) },
      { path: 'alerts',      canActivate: [authGuard], data: { role: 'analyst', permission: 'alerts'      }, loadComponent: () => import('../pages/analyst/alerts/alerts').then(m => m.Alerts) },
      { path: 'triage',      canActivate: [authGuard], data: { role: 'analyst', permission: 'alerts'      }, loadComponent: () => import('../pages/analyst/triage/triage').then(m => m.Triage) },
      { path: 'logs',        canActivate: [authGuard], data: { role: 'analyst', permission: 'logs'        }, loadComponent: () => import('../pages/analyst/logs/logs').then(m => m.Logs) },
      { path: 'live',        canActivate: [authGuard], data: { role: 'analyst', permission: 'live'        }, loadComponent: () => import('../pages/analyst/live/live').then(m => m.Live) },
      { path: 'intel',       canActivate: [authGuard], data: { role: 'analyst', permission: 'intel'       }, loadComponent: () => import('../pages/analyst/intel/intel').then(m => m.Intel) },
      { path: 'health',      canActivate: [authGuard], data: { role: 'analyst', permission: 'health'      }, loadComponent: () => import('../pages/analyst/health/health').then(m => m.Health) },
      { path: 'network-map', canActivate: [authGuard], data: { role: 'analyst', permission: 'network-map' }, loadComponent: () => import('../pages/analyst/network-map/network-map').then(m => m.NetworkMap) },
      { path: 'soar',        canActivate: [authGuard], data: { role: 'analyst', permission: 'soar'        }, loadComponent: () => import('../pages/analyst/soar/soar').then(m => m.Soar) },
      { path: 'cases/:id',   canActivate: [authGuard], data: { role: 'analyst', permission: 'soar'        }, loadComponent: () => import('../pages/analyst/case/case-page').then(m => m.CasePage) },
      { path: 'evidence',    canActivate: [authGuard], data: { role: 'analyst', permission: 'evidence'    }, loadComponent: () => import('../pages/analyst/evidence/evidence').then(m => m.EvidenceComponent) },
      { path: 'ai-activity', canActivate: [authGuard], data: { role: 'analyst', permission: 'ai-activity' }, loadComponent: () => import('../pages/analyst/ai-activity/ai-activity').then(m => m.AiActivity) },
      { path: 'threat-map',  canActivate: [authGuard], data: { role: 'analyst', permission: 'alerts' }, loadComponent: () => import('../pages/analyst/threat-map/threat-map').then(m => m.ThreatMap) },
      { path: 'ai-report',   canActivate: [authGuard], data: { role: 'analyst', permission: 'ai-report'   }, loadComponent: () => import('../pages/analyst/ai-report/ai-report').then(m => m.AiReport) },
      { path: 'ml',          canActivate: [authGuard], data: { role: 'analyst', permission: 'alerts'      }, loadComponent: () => import('../pages/analyst/ml/ml').then(m => m.Ml) },
      { path: 'assets',      canActivate: [authGuard], data: { role: 'analyst', permission: 'assets'      }, loadComponent: () => import('../pages/analyst/assets/assets').then(m => m.Assets) },
      { path: 'rules',       canActivate: [authGuard], data: { permission: 'rules'                        }, loadComponent: () => import('../pages/analyst/rules/rules').then(m => m.Rules) },
      { path: 'setup',       canActivate: [authGuard], data: { permission: 'setup'                        }, loadComponent: () => import('../pages/analyst/setup/setup').then(m => m.Setup) },
      { path: 'settings',    canActivate: [authGuard], loadComponent: () => import('../pages/analyst/settings/settings').then(m => m.Settings) },
      { path: 'support',        canActivate: [authGuard], loadComponent: () => import('../pages/analyst/support/support').then(m => m.Support) },
      { path: 'security',       canActivate: [authGuard], loadComponent: () => import('../pages/shared/two-step/two-step').then(m => m.TwoStep) },
      { path: 'honeypots',      canActivate: [authGuard], data: { permission: 'honeypots'     }, loadComponent: () => import('../pages/analyst/honeypots/honeypots').then(m => m.Honeypots) },
      { path: 'retrospective',  canActivate: [authGuard], data: { permission: 'retrospective' }, loadComponent: () => import('../pages/analyst/retrospective/retrospective').then(m => m.Retrospective) },
      /* ── ProVigil Unified SIEM Suite ── */
      { path: 'agents',         canActivate: [authGuard], data: { permission: 'siem-agents' }, loadComponent: () => import('../pages/analyst/agents/agents').then(m => m.Agents) },
      { path: 'risk-fabric',    canActivate: [authGuard], data: { permission: 'siem-agents' }, loadComponent: () => import('../pages/analyst/risk-fabric/risk-fabric').then(m => m.RiskFabric) },
      { path: 'intent-prediction', canActivate: [authGuard], data: { permission: 'siem-agents' }, loadComponent: () => import('../pages/analyst/intent-prediction/intent-prediction').then(m => m.IntentPrediction) },
      { path: 'deception',         canActivate: [authGuard], data: { permission: 'siem-agents' }, loadComponent: () => import('../pages/analyst/deception/deception').then(m => m.Deception) },
      { path: 'redswarm',       canActivate: [authGuard], data: { permission: 'siem-mitre' }, loadComponent: () => import('../pages/analyst/redswarm/redswarm').then(m => m.RedswarmComponent) },
      { path: 'parsers',        canActivate: [authGuard], data: { permission: 'siem-parsers' }, loadComponent: () => import('../pages/analyst/parsers/parsers').then(m => m.Parsers) },
      { path: 'mitre',          canActivate: [authGuard], data: { permission: 'siem-mitre' }, loadComponent: () => import('../pages/analyst/mitre/mitre').then(m => m.MitreMatrix) },
      { path: 'vulnerabilities',canActivate: [authGuard], data: { permission: 'siem-vulnerabilities' }, loadComponent: () => import('../pages/analyst/vulnerabilities/vulnerabilities').then(m => m.Vulnerabilities) },
      { path: 'compliance',     canActivate: [authGuard], data: { permission: 'siem-compliance' }, loadComponent: () => import('../pages/analyst/compliance/compliance').then(m => m.Compliance) },
      { path: 'fim',            canActivate: [authGuard], data: { permission: 'siem-fim' }, loadComponent: () => import('../pages/analyst/fim/fim').then(m => m.Fim) },
      { path: 'active-response',canActivate: [authGuard], data: { permission: 'siem-active-response' }, loadComponent: () => import('../pages/analyst/active-response/active-response').then(m => m.ActiveResponse) },
      { path: 'logtest',        canActivate: [authGuard], data: { permission: 'siem-logtest' }, loadComponent: () => import('../pages/analyst/logtest/logtest').then(m => m.Logtest) },
      /* SIEM analyst AI pages (siem-api /api/v1/siem/*), separate from the NDR's triage / AI activity / retrospective */
      { path: 'siem-triage',        canActivate: [authGuard], data: { permission: 'siem-alerts' }, loadComponent: () => import('../pages/siem-ai/triage/siem-triage').then(m => m.SiemTriage) },
      { path: 'siem-suppressions',  canActivate: [authGuard], data: { permission: 'siem-alerts' }, loadComponent: () => import('../pages/siem-ai/suppressions/siem-suppressions').then(m => m.SiemSuppressions) },
      { path: 'integrations',       canActivate: [authGuard], loadComponent: () => import('../pages/siem-ai/integrations/integrations').then(m => m.Integrations) },
      { path: 'reports-center',     canActivate: [authGuard], data: { permission: 'executive' }, loadComponent: () => import('../pages/siem-ai/reports/reports-center').then(m => m.ReportsCenter) },
      { path: 'dashboards',         redirectTo: '/analyst/dashboard', pathMatch: 'full' },
      { path: 'siem-collectors',    canActivate: [authGuard], data: { permission: 'siem-collectors' }, loadComponent: () => import('../pages/siem-ai/collectors/siem-collectors').then(m => m.SiemCollectors) },
      { path: 'siem-coverage',      canActivate: [authGuard], data: { permission: 'siem-agents|assets' }, loadComponent: () => import('../pages/siem-ai/coverage/siem-coverage').then(m => m.SiemCoverage) },
      { path: 'siem-identity',      canActivate: [authGuard], data: { permission: 'siem-alerts|alerts' }, loadComponent: () => import('../pages/siem-ai/identity/siem-identity').then(m => m.SiemIdentity) },
      { path: 'siem-posture',       canActivate: [authGuard], data: { permission: 'siem-alerts' }, loadComponent: () => import('../pages/siem-ai/posture/siem-posture').then(m => m.SiemPosture) },
      { path: 'siem-predictions',   canActivate: [authGuard], data: { permission: 'siem-mitre' },  loadComponent: () => import('../pages/siem-ai/predictions/siem-predictions').then(m => m.SiemPredictions) },
      { path: 'siem-retrospective', canActivate: [authGuard], data: { permission: 'siem-rules' },  loadComponent: () => import('../pages/siem-ai/retrospective/siem-retrospective').then(m => m.SiemRetrospective) },
      { path: 'siem-my-insights',   redirectTo: '/analyst/siem-ai-oversight?tab=usage' },
      { path: 'siem-memory',        redirectTo: '/analyst/siem-ai-oversight?tab=memory' },
      { path: 'siem-swarm',         canActivate: [authGuard], data: { permission: 'siem-alerts' }, loadComponent: () => import('../pages/siem-ai/swarm/siem-swarm').then(m => m.SiemSwarm) },
      { path: 'siem-decisions',     redirectTo: '/analyst/siem-ai-oversight?tab=decisions' },
      { path: 'siem-ai-oversight',  canActivate: [authGuard], data: { permission: 'siem-alerts' }, loadComponent: () => import('../pages/siem-ai/oversight/siem-ai-oversight').then(m => m.SiemAiOversight) },
      // the editable rules page (ProVigil ruleset + the tenant's custom Sigma rules) for SIEM tenants
      { path: 'siem-rules',         canActivate: [authGuard], data: { permission: 'siem-rules' }, loadComponent: () => import('../pages/analyst/rules/rules').then(m => m.Rules) },
      { path: 'siem-investigate',   canActivate: [authGuard], data: { permission: 'siem-alerts' }, loadComponent: () => import('../pages/siem-ai/investigate/siem-investigate').then(m => m.SiemInvestigate) },
      { path: 'siem-copilot',       canActivate: [authGuard], data: { permission: 'siem-alerts' }, loadComponent: () => import('../pages/siem-ai/copilot/siem-copilot').then(m => m.SiemCopilot) },
      { path: 'siem-threat-intel',  canActivate: [authGuard], data: { permission: 'siem-alerts|intel' }, loadComponent: () => import('../pages/siem-ai/threat-intel/siem-threat-intel').then(m => m.SiemThreatIntel) },
      { path: 'siem-sigma',         canActivate: [authGuard], data: { permission: 'siem-rules' },  loadComponent: () => import('../pages/siem-ai/sigma/siem-sigma').then(m => m.SiemSigma) },

      /* SIEM pages copied from frontend-angular (pages/siem-classic) */
      {
        path: 'siem-classic',
        canActivate: [authGuard],
        loadComponent: () => import('../pages/siem-classic/siem-classic-shell').then(m => m.SiemClassicShell),
        children: [
          { path: '',          redirectTo: 'console', pathMatch: 'full' },
          { path: 'console',   canActivate: [authGuard], data: { permission: 'siem-console' },   loadComponent: () => import('../pages/siem-classic/siem-console').then(m => m.SiemConsole) },
          /* one console tab per page (no console banner / tab bar) */
          /* removed duplicates: their addresses lead to the page that has the same data */
          { path: 'console/overview', canActivate: [authGuard], data: { permission: 'siem-dashboard', tab: 'dashboard' }, loadComponent: () => import('../pages/siem-classic/siem-console').then(m => m.SiemConsole) },
          { path: 'console/alerts', canActivate: [authGuard], data: { permission: 'siem-alerts', tab: 'alerts' }, loadComponent: () => import('../pages/siem-classic/siem-console').then(m => m.SiemConsole) },
          { path: 'console/telemetry', canActivate: [authGuard], data: { permission: 'siem-logs', tab: 'telemetry' }, loadComponent: () => import('../pages/siem-classic/siem-console').then(m => m.SiemConsole) },
          { path: 'console/agents', redirectTo: '/analyst/agents' },
          { path: 'console/rules', canActivate: [authGuard], data: { permission: 'siem-rules', tab: 'rules' }, loadComponent: () => import('../pages/siem-classic/siem-console').then(m => m.SiemConsole) },
          { path: 'console/simulator', redirectTo: '/analyst/redswarm' },
          { path: 'console/copilot', redirectTo: '/analyst/siem-copilot' },
          { path: 'console/mitre', redirectTo: '/analyst/mitre' },
          { path: 'console/vulnerabilities', redirectTo: '/analyst/vulnerabilities' },
          { path: 'console/compliance', redirectTo: '/analyst/compliance' },
          { path: 'console/fim', redirectTo: '/analyst/fim' },
          { path: 'console/logtest', redirectTo: '/analyst/logtest' },
          { path: 'console/active-response', redirectTo: '/analyst/active-response' },
          { path: 'console/parsers', redirectTo: '/analyst/parsers' },
          { path: 'console/xdr-3d', redirectTo: '/analyst/siem-classic/console/overview' },
          { path: 'overview', redirectTo: '/analyst/siem-classic/console/overview' },
          { path: 'dashboard', redirectTo: '/analyst/siem-classic/console/overview' },
          { path: 'agents', redirectTo: '/analyst/agents' },
          { path: 'alerts', redirectTo: '/analyst/siem-classic/console/alerts' },
          { path: 'logs', redirectTo: '/analyst/siem-classic/console/telemetry' },
          { path: 'rules', redirectTo: '/analyst/siem-classic/console/rules' },
          { path: 'sources', redirectTo: '/tenant-admin/siem-sources' },
          { path: 'xdr-3d', redirectTo: '/analyst/siem-classic/console/overview' },
        ]
      },
    ]
  },

  /* ── XDR unified pages — all authenticated users ──────────────────── */
  {
    path: 'xdr',
    canActivate: [authGuard],
    loadComponent: () => import('../layout/analyst-layout/analyst-layout').then(m => m.AnalystLayout),
    children: [
      {
        path: 'alerts',
        canActivate: [authGuard, xdrGuard],
        data: { permission: 'alerts|siem-alerts' },
        loadComponent: () => import('../pages/xdr/alerts/xdr-alerts').then(m => m.XdrAlerts),
      },
      {
        path: 'tuning',
        canActivate: [authGuard, xdrGuard],
        data: { permission: 'alerts|siem-alerts' },
        loadComponent: () => import('../pages/xdr/tuning/xdr-tuning').then(m => m.XdrTuning),
      },
    ],
  },

  /* ── SIEM pages — all embedded in analyst dashboard or moved to admin/tenant-admin ── */
  { path: 'siem/dashboard', redirectTo: '/analyst/siem-classic/console/overview',  pathMatch: 'full' },
  { path: 'siem/logs',      redirectTo: '/analyst/siem-classic/console/telemetry', pathMatch: 'full' },
  { path: 'siem/sources',   redirectTo: '/tenant-admin/siem-sources', pathMatch: 'full' },

  /* ── ADMIN pages ──────────────────────────────────────────────────── */
  {
    path: 'admin',
    canActivate: [authGuard],
    data: { role: 'admin' },
    loadComponent: () => import('../layout/admin-layout/admin-layout').then(m => m.AdminLayout),
    children: [
      { path: '', redirectTo: 'overview', pathMatch: 'full' },
      { path: 'overview',        loadComponent: () => import('../pages/admin/overview/overview').then(m => m.Overview) },
      { path: 'tenants',         loadComponent: () => import('../pages/admin/tenants/tenants').then(m => m.Tenants) },
      { path: 'users',           loadComponent: () => import('../pages/admin/users/users').then(m => m.Users) },
      { path: 'engines',         loadComponent: () => import('../pages/admin/engines/engines').then(m => m.Engines) },
      { path: 'sensors',         loadComponent: () => import('../pages/admin/sensors/sensors').then(m => m.Sensors) },
      { path: 'nodes',           loadComponent: () => import('../pages/admin/nodes/nodes').then(m => m.Nodes) },
      { path: 'retention',       data: { admin: true }, loadComponent: () => import('../pages/shared/retention/retention').then(m => m.Retention) },
      { path: 'announcements',   loadComponent: () => import('../pages/admin/announcements/announcements').then(m => m.Announcements) },
      { path: 'rules',           loadComponent: () => import('../pages/admin/rules/rules').then(m => m.AdminRules) },
      { path: 'telemetry',       loadComponent: () => import('../pages/admin/telemetry/telemetry').then(m => m.Telemetry) },
      { path: 'ai-providers',    loadComponent: () => import('../pages/admin/ai-providers/ai-providers').then(m => m.AiProviders) },
      { path: 'trusted-cloud',   loadComponent: () => import('../pages/admin/trusted-cloud/trusted-cloud').then(m => m.TrustedCloud) },
      { path: 'trusted-domains', loadComponent: () => import('../pages/admin/trusted-domains/trusted-domains').then(m => m.TrustedDomains) },
      { path: 'smtp-config',     loadComponent: () => import('../pages/admin/smtp-config/smtp-config').then(m => m.SmtpConfig) },
      { path: 'support',         loadComponent: () => import('../pages/admin/support/support').then(m => m.Support) },
      { path: 'security',        loadComponent: () => import('../pages/shared/two-step/two-step').then(m => m.TwoStep) },
      { path: 'siem-sources',    loadComponent: () => import('../pages/siem/sources/siem-sources').then(m => m.SiemSources) },
      { path: 'siem-manager',    loadComponent: () => import('../pages/admin/siem-manager/siem-manager').then(m => m.SiemManager) },
      { path: 'swarm',           loadComponent: () => import('../pages/admin/swarm-federation/swarm-federation').then(m => m.SwarmFederation) },
    ]
  },

  /* ── TENANT ADMIN pages ───────────────────────────────────────────── */
  {
    path: 'tenant-admin',
    canActivate: [authGuard],
    loadComponent: () => import('../layout/tenant-admin-layout/tenant-admin-layout')
      .then(m => m.TenantAdminLayout),
    children: [
      { path: '',               redirectTo: 'overview', pathMatch: 'full' },
      { path: 'overview',       loadComponent: () => import('../pages/tenant-admin/overview/overview').then(m => m.TenantOverview),
                                 providers: [provideCharts(withDefaultRegisterables())] },
      { path: 'users',          loadComponent: () => import('../pages/tenant-admin/users/users').then(m => m.UsersSection),
                                 providers: [provideCharts(withDefaultRegisterables())] },
      { path: 'trusted-domains',loadComponent: () => import('../pages/tenant-admin/trusted-domains/trusted-domains').then(m => m.TrustedDomains) },
      { path: 'sessions',       loadComponent: () => import('../pages/tenant-admin/sessions/sessions').then(m => m.Sessions) },
      { path: 'profile',        loadComponent: () => import('../pages/tenant-admin/profile/profile').then(m => m.Profile) },
      { path: 'security',       loadComponent: () => import('../pages/shared/two-step/two-step').then(m => m.TwoStep) },
      { path: 'setup',          loadComponent: () => import('../pages/tenant-admin/setup/setup').then(m => m.Setup) },
      { path: 'siem-sources',   loadComponent: () => import('../pages/siem/sources/siem-sources').then(m => m.SiemSources) },
      { path: 'syslog-devices', loadComponent: () => import('../pages/tenant-admin/syslog-devices/syslog-devices').then(m => m.SyslogDevices) },
      { path: 'retention',      loadComponent: () => import('../pages/shared/retention/retention').then(m => m.Retention) },
      { path: 'analyst-insights', loadComponent: () => import('../pages/tenant-admin/analyst-insights/analyst-insights').then(m => m.AnalystInsights) },
      { path: 'threat-swarm',     loadComponent: () => import('../pages/tenant-admin/threat-swarm/threat-swarm').then(m => m.ThreatSwarm) },
      { path: 'ai-guardrails',    loadComponent: () => import('../pages/tenant-admin/ai-guardrails/ai-guardrails').then(m => m.AiGuardrails) },
      { path: 'endpoint-policies', loadComponent: () => import('../pages/tenant-admin/endpoint-policies/endpoint-policies').then(m => m.EndpointPolicies) },
      { path: 'agent-deployment', loadComponent: () => import('../pages/tenant-admin/agent-deployment/agent-deployment').then(m => m.AgentDeployment) },
      { path: 'settings',       loadComponent: () => import('../pages/tenant-admin/settings/settings').then(m => m.TenantSettings) },
      { path: 'support',        loadComponent: () => import('../pages/tenant-admin/support/support').then(m => m.TenantSupport) },
    ]
  },

  { path: '**', redirectTo: 'login' }
];
