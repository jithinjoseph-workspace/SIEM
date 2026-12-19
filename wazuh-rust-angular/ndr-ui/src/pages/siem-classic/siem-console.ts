import { Component, OnInit, OnDestroy, inject, signal, computed, input } from '@angular/core';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { Observable, of, shareReplay, Subscription, switchMap, timeout } from 'rxjs';
import { HttpClient } from '@angular/common/http';
import { AuthService } from '../../services/auth/auth';
import { Api } from '../../services/api/api';
import { SiemService } from './core/services/siem.service';
import { SiemService as TenantSiemService, outcomeText } from '../../services/siem/siem.service';
import { Agent, Alert, RawEvent, Rule, SiemStats, AiAnalysisResponse, AiAnalysisRequest, AiChatMessage, ProcessNode } from './core/models/siem.models';
import { CyberThreatGlobeComponent } from './components/cyber-threat-globe/cyber-threat-globe.component';
import { AlertCausalityModalComponent, CaseLink } from './components/alert-causality-modal/alert-causality-modal';

/** The console's own tabs; agents, MITRE, vulnerabilities, compliance, FIM, logtest,
 *  active response and parsers are their own pages (the analyst menu). */
/** The simulator became Red Swarm (simulations marked as such, on real agents); the chat, the AI Copilot page. */
type ActiveTab = 'dashboard' | 'alerts' | 'telemetry' | 'rules';

/** Alerts read for the list; live ones are added on top. */
const ALERTS_LISTED = 100;
/** The popup stops waiting for an alert's details after this, and shows what it has. */
const DETAILS_WAIT_MS = 20_000;
/** A day of a busy computer's events is searched for it. */
const TREE_WAIT_MS = 60_000;

/** Route path of each console tab (see app.routes.ts). */
export const CONSOLE_TAB_PATHS: Record<string, string> = {
  dashboard: 'overview', alerts: 'alerts', telemetry: 'telemetry', rules: 'rules',
};

@Component({
  selector: 'app-siem-console',
  standalone: true,
  imports: [CommonModule, FormsModule, RouterLink, CyberThreatGlobeComponent, AlertCausalityModalComponent],
  templateUrl: './siem-console.html',
  styleUrls: ['./siem-console.css']
})
export class SiemConsole implements OnInit, OnDestroy {
  private siemService = inject(SiemService);
  private http = inject(HttpClient);
  private route = inject(ActivatedRoute);
  private router = inject(Router);
  private auth = inject(AuthService);
  private api = inject(Api);
  private reports = inject(TenantSiemService);
  reportBusy = signal(false);
  /** Opened as a single ndr-ui page (route data `tab`): no banner, no tab bar. */
  embedded = signal<boolean>(false);
  /** The same, placed inside another page: `<app-siem-console tab="dashboard">` (the Overview's SIEM tab). */
  tab = input<ActiveTab | undefined>(undefined);
  private pageTab = (): ActiveTab | undefined => this.tab() ?? this.route.snapshot.data?.['tab'];
  private subs = new Subscription();

  // State signals
  activeTab = signal<ActiveTab>('dashboard');
  stats = signal<SiemStats>({
    total_events: 0,
    total_alerts: 0,
    critical_alerts: 0,
    high_alerts: 0,
    medium_alerts: 0,
    low_alerts: 0,
    active_agents: 0,
    total_agents: 0
  });

  alerts = signal<Alert[]>([]);
  agents = signal<Agent[]>([]);
  rules = signal<Rule[]>([]);
  rawEvents = signal<RawEvent[]>([]);
  isConnected = signal<boolean>(false);

  // Telemetry signals
  selectedSource = signal<string>('all');
  telemetryQuery = signal<string>('');
  /** ?restore=<id>: the events of a restore from the archive instead of the live ones */
  restoreId = signal<string>(this.route.snapshot.queryParamMap.get('restore') ?? '');
  selectedRawEvent = signal<RawEvent | null>(null);
  autoRefreshTelemetry = signal<boolean>(true);

  // Filters & Search
  searchQuery = signal<string>('');
  selectedSeverity = signal<string>('all');
  selectedAlert = signal<Alert | null>(null);

  // AI SOC Analyst & Copilot State (Powered by Groq)
  isAnalyzingAi = signal<boolean>(false);
  currentAiAnalysis = signal<AiAnalysisResponse | null>(null);
  aiAnalysisError = signal<string | null>(null);
  selectedAiModel = signal<string>('openai/gpt-oss-120b');
  aiAvailableModels = ['openai/gpt-oss-120b', 'groq/compound', 'groq/compound-mini', 'llama-3.3-70b-versatile'];
  
  copiedCmdIndex = signal<number | null>(null);
  activeResponseStatus = signal<string | null>(null);

  /** The lowest level listed: 5+ shows single failed logins too, 7+ is the level that opens an
   *  incident, 0 is everything (specs/alert-lifecycle.md, issue 1). */
  readonly levelChoices = [{ min: 5, label: 'LEVEL 5+' }, { min: 7, label: 'LEVEL 7+' }, { min: 0, label: 'ALL LEVELS' }];
  minLevel = signal(5);

  setMinLevel(level: number) {
    this.minLevel.set(level);
    this.loadAlerts();
  }

  /** Also the alerts an exception hides. */
  withHidden = signal(false);
  toggleHidden() {
    this.withHidden.update((on) => !on);
    this.loadAlerts();
  }

  setSeverity(severity: string) {
    this.selectedSeverity.set(severity);
    this.loadAlerts();
  }

  private alertSearchTimer?: ReturnType<typeof setTimeout>;
  /** The search runs on the server, over every stored alert (not only the newest loaded). */
  searchAlerts(q: string) {
    this.searchQuery.set(q);
    this.alertsLoading.set(true);
    clearTimeout(this.alertSearchTimer);
    this.alertSearchTimer = setTimeout(() => this.loadAlerts(), 400);
  }

  /** The levels listed: the severity's, from the lowest level shown. */
  private levels = computed(() => {
    const [min, max] = ({ critical: [12, 255], high: [8, 11], medium: [4, 7], low: [0, 3] } as Record<string, number[]>)[this.selectedSeverity()] ?? [0, 255];
    return { min: Math.max(min, this.minLevel()), max };
  });

  alertsLoading = signal(false);
  alertsFailed = signal(false);
  private alertsAsked = 0;
  private loadAlerts() {
    const asked = ++this.alertsAsked;
    const { min, max } = this.levels();
    this.alertsLoading.set(true);
    this.siemService.getAlerts(ALERTS_LISTED, min, max, this.searchQuery().trim(), this.withHidden()).subscribe({
      // a slow answer to an earlier choice or search is dropped
      next: (data) => { if (asked === this.alertsAsked) { this.alerts.set(data); this.alertsLoading.set(false); this.alertsFailed.set(false); } },
      error: (e) => { console.warn('Could not fetch alerts', e); if (asked === this.alertsAsked) { this.alertsLoading.set(false); this.alertsFailed.set(true); } },
    });
  }

  /** Live alerts come at every level: only the chosen ones are listed. */
  filteredAlerts = computed(() => {
    const { min, max } = this.levels();
    return this.alerts().filter((a) => a.rule.level >= min && a.rule.level <= max);
  });
  readonly listed = ALERTS_LISTED;
  readonly byId = (_: number, x: { id: string }) => x.id;

  // --- Platform computed properties ---

  filteredRawEvents = computed(() => {
    const list = this.rawEvents();
    const src = this.selectedSource();
    const q = this.telemetryQuery().toLowerCase().trim();

    return list.filter(ev => {
      if (src !== 'all') {
        const sourceStr = typeof ev.source === 'string' ? ev.source : JSON.stringify(ev.source);
        if (!sourceStr.toLowerCase().includes(src.toLowerCase())) return false;
      }
      if (!q) return true;
      return (
        ev.message.toLowerCase().includes(q) ||
        ev.agent_id.toLowerCase().includes(q) ||
        ev.location.toLowerCase().includes(q) ||
        (ev.metadata ? JSON.stringify(ev.metadata).toLowerCase().includes(q) : false)
      );
    });
  });

  private started = false;
  ngOnInit() {
    const tab = this.pageTab();
    if (tab) {
      this.embedded.set(true);
      this.switchTab(tab);
    }
    this.started = true;
    this.loadTab(this.activeTab());

    // Live alerts missed while the connection was down are read when it is back
    let was = false, dropped = false;
    this.subs.add(
      this.siemService.getConnectionStatus().subscribe(connected => {
        this.isConnected.set(connected);
        if (connected && dropped) this.loadAlerts();
        dropped = !connected && (was || dropped);
        was = connected;
      })
    );

    // Subscribe to live incoming alerts via WebSocket
    this.subs.add(
      this.siemService.getAlertStream().subscribe(alert => {
        // a search's list is the server's answer, read again every minute
        if (this.searchQuery().trim()) return;
        // Prepend new alert; the newest 500 only, so a tab left open does not grow without end
        this.alerts.update(prev => [alert, ...prev.filter(a => a.id !== alert.id)].slice(0, 500));
      })
    );

    const every = (ms: number, run: () => void) => {
      const id = setInterval(run, ms);
      this.subs.add({ unsubscribe: () => clearInterval(id) });
    };
    // new alerts come live: this only catches what the live connection missed
    every(60_000, () => { if (this.activeTab() !== 'rules' && this.activeTab() !== 'telemetry') this.loadTab(this.activeTab()); });
    every(10_000, () => { if (this.showsStats()) this.refreshStats(); });
    every(4_000, () => { if (this.activeTab() === 'telemetry' && this.autoRefreshTelemetry()) this.loadRawEvents(); });
  }

  /** The tenant's PDF security report of the last 7 days. */
  downloadReport() {
    this.reportBusy.set(true);
    this.reports.downloadReportPdf(168).subscribe({ next: () => this.reportBusy.set(false), error: () => this.reportBusy.set(false) });
  }

  ngOnDestroy() {
    clearTimeout(this.alertSearchTimer);
    clearTimeout(this.searchTimer);
    this.subs.unsubscribe();
  }

  /** The figures are on the dashboard, and on the tab bar of the whole console. */
  private showsStats = () => this.activeTab() === 'dashboard' || !this.embedded();

  /** What the open tab shows, and nothing of the others. */
  private loadTab(tab: ActiveTab) {
    if (this.showsStats()) this.refreshStats();
    if (tab === 'telemetry') this.loadRawEvents();
    if (tab === 'rules') {
      this.siemService.getRules().subscribe({
        next: (data) => this.rules.set(data),
        error: (e) => console.warn('Could not fetch rules', e)
      });
    }
    if (tab === 'dashboard' || tab === 'alerts') {
      this.loadAlerts();
      this.siemService.getAgents().subscribe({
        next: (data) => this.agents.set(data),
        error: (e) => console.warn('Could not fetch agents', e)
      });
    }
  }

  private searchTimer?: ReturnType<typeof setTimeout>;
  /** The search runs on the server, over every stored event (not only the newest loaded). */
  searchTelemetry(q: string) {
    this.telemetryQuery.set(q);
    clearTimeout(this.searchTimer);
    this.searchTimer = setTimeout(() => this.loadRawEvents(), 400);
  }

  loadRawEvents() {
    this.siemService.getRawEvents(150, this.selectedSource(), this.telemetryQuery(), this.restoreId()).subscribe({
      next: (data) => this.rawEvents.set(data),
      error: (e) => console.warn('Could not fetch raw events', e)
    });
  }

  backToLive() {
    this.restoreId.set('');
    this.router.navigate([], { queryParams: { restore: null }, queryParamsHandling: 'merge' });
    this.loadRawEvents();
  }

  openRawEventDetails(event: RawEvent) {
    this.selectedRawEvent.set(event);
  }

  closeRawEventDetails() {
    this.selectedRawEvent.set(null);
  }

  getSourceBadgeClass(source: any): string {
    const s = (typeof source === 'string' ? source : JSON.stringify(source)).toLowerCase();
    if (s.includes('window') || s.includes('security') || s.includes('system') || s.includes('application')) return 'badge-windows';
    if (s.includes('syscollector')) return 'badge-syscollector';
    if (s.includes('sca')) return 'badge-sca';
    if (s.includes('registry')) return 'badge-registry';
    if (s.includes('fim') || s.includes('syscheck')) return 'badge-fim';
    return 'badge-generic';
  }

  getSourceLabel(source: any): string {
    if (typeof source === 'string') return source.toUpperCase();
    return JSON.stringify(source).toUpperCase();
  }

  refreshStats() {
    this.siemService.getStats().subscribe({
      next: (data) => this.stats.set(data),
      error: (e) => console.warn('Could not fetch stats', e)
    });
  }

  switchTab(tab: ActiveTab) {
    // As a single page, links to another tab open that tab's ndr-ui page.
    if (this.embedded() && this.pageTab() !== tab) {
      this.router.navigate(['/analyst/siem-classic/console', CONSOLE_TAB_PATHS[tab] ?? tab]);
      return;
    }
    this.activeTab.set(tab);
    if (this.started) this.loadTab(tab);
  }

  /** The open alert: the list has its short form, the whole one is read when it is opened. */
  detailsState = signal<'idle' | 'loading' | 'error'>('idle');
  private details: Observable<Alert> = of();
  openAlertDetails(alert: Alert) {
    this.selectedAlert.set(alert);
    // another alert's analysis is not this one's
    this.currentAiAnalysis.set(null);
    this.aiAnalysisError.set(null);
    this.isAnalyzingAi.set(false);
    this.loadProcessTree(alert);
    this.details = alert.partial ? this.siemService.getAlert(alert).pipe(timeout(DETAILS_WAIT_MS), shareReplay(1)) : of(alert);
    this.detailsState.set(alert.partial ? 'loading' : 'idle');
    const open = () => this.selectedAlert()?.id === alert.id;
    this.details.subscribe({
      next: (full) => { if (open()) { this.selectedAlert.set(full); this.detailsState.set('idle'); } },
      error: () => { if (open()) this.detailsState.set('error'); },
    });
  }

  closeAlertDetails() {
    this.selectedAlert.set(null);
    this.processTree.set(null);
  }

  /** The alert's process tree (EDR): null = none for this alert (not a Sysmon process event). */
  processTree = signal<ProcessNode[] | null>(null);
  processTreeState = signal<'idle' | 'loading' | 'error' | 'not-found'>('idle');
  /** The alerts raised on any process of the tree. */
  processAlerts = signal<Alert[]>([]);
  expandedProcess = signal<string | null>(null);

  /** The Sysmon process the alert is about (its event's ProcessGuid, or the source process's). */
  alertProcessGuid(alert: Alert): string | null {
    const ed = alert.data?.['win']?.['eventdata'] ?? {};
    const g = ed.processGuid || ed.sourceProcessGuid;
    // all zeros: Sysmon's "process already gone", not a process to build a tree for
    return typeof g === 'string' && /^\{?[0-9a-fA-F-]{32,38}\}?$/.test(g) && /[1-9a-fA-F]/.test(g) ? g : null;
  }

  loadProcessTree(alert: Alert) {
    this.processTree.set(null);
    this.processAlerts.set([]);
    this.expandedProcess.set(null);
    const guid = this.alertProcessGuid(alert);
    if (!guid) { this.processTreeState.set('idle'); return; }
    this.processTreeState.set('loading');
    this.siemService.getProcessTree(alert.agent.id, guid, new Date(alert.timestamp).getTime() || Date.now()).pipe(timeout(TREE_WAIT_MS)).subscribe({
      next: r => {
        if (this.selectedAlert()?.id !== alert.id) return;
        // start not found anywhere: the alert's own event still names the process
        const ed = alert.data?.['win']?.['eventdata'] ?? {};
        const own = ed.processGuid ? { image: ed.image, pid: ed.processId } : { image: ed.sourceImage, pid: ed.sourceProcessId };
        const nodes = (r.nodes ?? []).map(n => n.role === 'focal' && !n.image && typeof own.image === 'string'
          ? { ...n, image: own.image.replace(/\\\\/g, '\\'), pid: n.pid ?? (Number(own.pid) || null) } : n);
        this.processAlerts.set(r.alerts ?? []);
        this.processTree.set(nodes);
        this.processTreeState.set(r.found ? 'idle' : 'not-found');
      },
      error: () => { if (this.selectedAlert()?.id === alert.id) this.processTreeState.set('error'); },
    });
  }

  /** The endpoint of the open alert, from the agent list: whether it is online, its system. */
  alertAgent = computed(() => this.agents().find(a => a.id === this.selectedAlert()?.agent.id) ?? null);

  /** Why no action can be sent to the open alert's computer, '' when one can: the EDR agent does them. */
  noResponse = computed(() => {
    const a = this.selectedAlert();
    if (a?.agent.id.startsWith('fwd-')) return `The logs of ${a.agent.name} come through a collector. No ProVigil agent runs on it, so nothing can be stopped, quarantined or blocked from here: do it on the computer itself.`;
    return this.auth.canOpen('/analyst/active-response') ? '' : 'Actions on a computer need the EDR licence and the Active Response permission.';
  });

  /** The full case page; `propose` opens one of its dialogs filled in. */
  openCase(c: CaseLink) {
    this.router.navigate(['/cases', c.id], { state: { propose: c.propose } });
  }

  /** Hides the same alerts from now on (the Suppressions page stops it); the case opens once that is saved. */
  addException(x: { alert: Alert; field?: { path: string; contains: string }; reason: string; then?: CaseLink }) {
    const { rule, agent } = x.alert;
    const failed = (why: string) => this.activeResponseStatus.set(`The exception was not saved: ${why}`);
    this.activeResponseStatus.set('Saving the exception…');
    this.reports.createSiemSuppression({
      rule_id: rule.id, agent_id: agent.id, duration_hours: 168, reason: x.reason,
      field_path: x.field?.path, field_contains: x.field?.contains, permanent: x.field ? true : undefined,
    }).subscribe({
      next: (r: any) => {
        if (r?.error) { failed(r.error); return; }
        this.activeResponseStatus.set(`✓ Rule ${rule.id} will not be shown again for this on ${agent.name}`);
        setTimeout(() => this.activeResponseStatus.set(null), 6000);
        this.loadAlerts();
        if (x.then) this.openCase(x.then);
      },
      error: () => failed('the server did not answer, or you may not add exceptions'),
    });
  }

  saveCaseNote(n: { id: string; text: string }) {
    const say = (text: string) => { this.activeResponseStatus.set(text); setTimeout(() => this.activeResponseStatus.set(null), 5000); };
    this.api.addSoarCaseComment(n.id, n.text).subscribe({
      next: (r: any) => say(r?.status === 'error' ? `The note was not saved: ${r.message || 'refused'}` : '✓ Saved to the case notes'),
      error: () => say('The note was not saved: the case could not be reached, or you may not change cases'),
    });
  }

  processName(path: string): string {
    return (path || '').split('\\').pop() || path || '(unknown)';
  }

  activityKinds(n: ProcessNode): [string, number][] {
    return Object.entries(n.activity?.counts ?? {});
  }

  /** The alert's process (from the tree, else its own event data): what Terminate acts on. */
  alertProcess(alert: Alert): { pid: number; image: string } | null {
    const f = this.processTree()?.find(n => n.role === 'focal' && n.pid);
    if (f?.pid) return { pid: f.pid, image: f.image };
    const ed = alert.data?.['win']?.['eventdata'] ?? {};
    const pid = Number(ed.processId);
    return pid > 4 ? { pid, image: String(ed.image ?? '').replace(/\\\\/g, '\\') } : null;
  }

  getLevelBadgeClass(level: number): string {
    if (level >= 12) return 'badge-critical';
    if (level >= 8) return 'badge-high';
    if (level >= 4) return 'badge-medium';
    return 'badge-low';
  }

  getLevelLabel(level: number): string {
    if (level >= 12) return 'CRITICAL';
    if (level >= 8) return 'HIGH';
    if (level >= 4) return 'MEDIUM';
    return 'LOW';
  }

  triggerAiAnalyzeForRawEvent(event: RawEvent, customPrompt?: string) {
    this.selectedRawEvent.set(event);
    this.currentAiAnalysis.set(null);
    this.aiAnalysisError.set(null);
    this.isAnalyzingAi.set(true);

    const req: AiAnalysisRequest = {
      event_id: event.id,
      model: this.selectedAiModel(),
      source: event.source,
      message: event.message,
      location: event.location,
      agent_id: event.agent_id,
      metadata: event.metadata,
      custom_prompt: customPrompt
    };

    this.siemService.analyzeEvent(req).subscribe({
      next: (res) => {
        this.currentAiAnalysis.set(res);
        this.isAnalyzingAi.set(false);
      },
      error: (err) => {
        console.error('AI Analysis failed', err);
        this.aiAnalysisError.set(err?.error?.message || err?.message || 'Groq AI analysis request failed');
        this.isAnalyzingAi.set(false);
      }
    });
  }

  /** Everything about the alert's source IP, else its host (Investigation). */
  investigateAlert(a: Alert) {
    this.router.navigate(['/analyst/siem-investigate'], { queryParams: { q: a.decoded?.src_ip || a.agent?.name || a.agent?.id, days: 7, ...this.alertFocus(a) } });
  }

  /** The alert's own rule and time, so Investigate shows it and the events around it, not the live log. */
  private alertFocus(a: Alert) {
    const t = Math.floor(Date.parse(a.timestamp as any) / 1000), rule = Number(a.rule?.id);
    return t > 0 && rule > 0 ? { rule, from: t, to: t } : {};
  }

  /** The AI Copilot opens a case with the alert as evidence and says why it happened. */
  openCaseForAlert(a: Alert) {
    this.router.navigate(['/analyst/siem-copilot'], { queryParams: { ask: `Open a case for alert ${a.id}, collect the evidence and tell me why it happened` } });
  }

  triggerAiAnalyzeForAlert(alert: Alert, customPrompt?: string) {
    if (this.selectedAlert()?.id !== alert.id || this.detailsState() === 'error') this.openAlertDetails(alert);
    this.currentAiAnalysis.set(null);
    this.aiAnalysisError.set(null);
    this.isAnalyzingAi.set(true);

    // the analysis reads the whole log, not the list's start of it
    this.details.pipe(switchMap((full) => this.siemService.analyzeEvent({
      alert_id: full.id,
      model: this.selectedAiModel(),
      source: 'AlertEngine',
      message: full.full_log,
      location: full.location,
      agent_id: full.agent.name,
      custom_prompt: customPrompt
    }))).subscribe({
      next: (res) => {
        if (this.selectedAlert()?.id !== alert.id) return;
        this.currentAiAnalysis.set(res);
        this.isAnalyzingAi.set(false);
      },
      error: (err) => {
        console.error('AI Analysis failed', err);
        if (this.selectedAlert()?.id !== alert.id) return;
        this.aiAnalysisError.set(err?.error?.message || err?.message || 'Groq AI analysis request failed');
        this.isAnalyzingAi.set(false);
      }
    });
  }

  /** A host on the globe: its page in the Agent Fleet (EDR), else the collectors. */
  onGlobeInspect(agentId: string) {
    if (this.auth.canOpen('/analyst/agents')) this.router.navigate(['/analyst/agents'], { queryParams: { agent: agentId } });
    else this.router.navigate(['/analyst/siem-collectors']);
  }

  /** `extra`: the action's own fields (kill_process: pid + image + guid, quarantine_file: path). */
  executeActiveResponse(action: 'block_ip' | 'kill_process' | 'quarantine_file' | 'yara_scan' | 'restart_agent' | 'unblock_ip', target: string, agentId = '001', extra: Record<string, unknown> = {}) {
    if (!target) return;
    this.activeResponseStatus.set(`Dispatching ${action} against ${target} to Agent ${agentId}...`);

    fetch(`/api/v1/agent/commands`, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        command_id: 'ar-' + Date.now(),
        agent_id: agentId,
        action: action,
        target: target,
        ...extra
      })
    })
      .then(async res => {
        const body = await res.json().catch(() => ({}));
        // the manager's own answer (sent, refused by the decision gate, invalid...)
        this.activeResponseStatus.set(res.ok ? outcomeText(body, `${action} sent to Agent ${agentId}`) : `[REFUSED] ${body.message || `HTTP ${res.status}`}`);
        setTimeout(() => this.activeResponseStatus.set(null), 15000);
      })
      .catch(err => {
        this.activeResponseStatus.set(`[ERROR] Failed to queue active response: ${err}`);
        setTimeout(() => this.activeResponseStatus.set(null), 5000);
      });
  }

  copyCommand(cmd: string, idx: number) {
    navigator.clipboard?.writeText(cmd);
    this.copiedCmdIndex.set(idx);
    setTimeout(() => this.copiedCmdIndex.set(null), 2000);
  }

}
