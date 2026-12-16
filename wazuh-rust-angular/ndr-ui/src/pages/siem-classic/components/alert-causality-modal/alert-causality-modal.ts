import {
  ChangeDetectionStrategy,
  Component,
  computed,
  effect,
  ElementRef,
  HostListener,
  input,
  output,
  signal,
  untracked,
  viewChild,
} from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';
import { Agent, AiAnalysisResponse, Alert, ProcessNode } from '../../core/models/siem.models';
import { buildCausality, CausalityGraph, CausalityGraphNode, baseName, eventData, IconKind, mitreText, processPath, touchedName } from './causality-graph';

export type Verdict = 'True Positive' | 'False Positive' | 'Benign';
/** The full case page; `propose`: one of its dialogs, filled in for a person to check and send. */
export type CaseLink = { id: string; propose?: { dialog: 'resolve' | 'disposition'; disposition: Verdict; text: string } };

export type ActiveResponseAction =
  | 'block_ip'
  | 'kill_process'
  | 'quarantine_file'
  | 'yara_scan'
  | 'restart_agent'
  | 'unblock_ip';

/** The icons' lines, drawn on a 24 x 24 field. */
const ICONS: Record<IconKind | 'user' | 'clock' | 'hash' | 'tree' | 'alert' | 'spark' | 'braces' | 'chart' | 'chevron' | 'focus' | 'copy', string> = {
  terminal: 'M4 5h16a1 1 0 0 1 1 1v12a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1zM7 9l3 3-3 3M12 15h5',
  process: 'M6 6h12v12H6zM10 10h4v4h-4zM9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4',
  code: 'M16 18l6-6-6-6M8 6l-6 6 6 6',
  key: 'M7 16a4 4 0 1 1 0-8 4 4 0 0 1 0 8zM11 12h10v4M17 12v3',
  file: 'M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8zM14 2v6h6M8 13h8M8 17h5',
  registry: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
  network: 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zM2 12h20M12 2c3 3 4 6.500 4 10s-1 7-4 10c-3-3-4-6.500-4-10s1-7 4-10z',
  shield: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10zM12 8v4M12 16h.01',
  endpoint: 'M3 4h18v12H3zM8 20h8M12 16v4',
  more: 'M5 12h.01M12 12h.01M19 12h.01',
  user: 'M12 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4 21v-1a6 6 0 0 1 6-6h4a6 6 0 0 1 6 6v1',
  clock: 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zM12 6v6l4 2',
  hash: 'M4 9h16M4 15h16M10 3L8 21M16 3l-2 18',
  tree: 'M3 3h6v6H3zM15 8h6v5h-6zM15 16h6v5h-6zM9 6h3v13h3M12 10.500h3',
  alert: 'M12 3L2 20h20zM12 10v4M12 17h.01',
  spark: 'M12 3l2 7 7 2-7 2-2 7-2-7-7-2 7-2z',
  braces: 'M8 3H6a2 2 0 0 0-2 2v5l-2 2 2 2v5a2 2 0 0 0 2 2h2M16 3h2a2 2 0 0 1 2 2v5l2 2-2 2v5a2 2 0 0 1-2 2h-2',
  chart: 'M3 20h18M6 16v-5M11 16V6M16 16v-8M20 16v-3',
  chevron: 'M6 9l6 6 6-6',
  focus: 'M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM3 7V5a2 2 0 0 1 2-2h2M17 3h2a2 2 0 0 1 2 2v2M21 17v2a2 2 0 0 1-2 2h-2M7 21H5a2 2 0 0 1-2-2v-2',
  copy: 'M9 9h11a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2h-9a2 2 0 0 1-2-2zM5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1',
};

const MIN_SCALE = 0.7;
const MAX_SCALE = 1.3;
const SPLIT_KEY = 'siem-alert-split';
const DEFAULT_SPLIT = 50;
const clampSplit = (percent: number) => Math.round(Math.min(80, Math.max(20, percent)));

@Component({
  selector: 'app-alert-causality-modal',
  standalone: true,
  imports: [CommonModule, FormsModule, RouterLink],
  templateUrl: './alert-causality-modal.html',
  styleUrls: ['./alert-causality-modal.css'],
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class AlertCausalityModalComponent {
  alert = input.required<Alert>();
  processTree = input<ProcessNode[] | null>(null);
  processTreeState = input<'idle' | 'loading' | 'error' | 'not-found'>('idle');
  /** The whole alert is read when it is opened; until then `alert` is the list's short form. */
  detailsState = input<'idle' | 'loading' | 'error'>('idle');
  /** The alerts on the tree's processes (server), besides those of `allAlerts` (the page's list). */
  chainAlerts = input<Alert[]>([]);
  allAlerts = input<Alert[]>([]);
  /** The alert's endpoint in the agent list; null when it is not there (removed, or not loaded yet). */
  agent = input<Agent | null>(null);
  activeResponseStatus = input<string | null>(null);
  /** Why nothing can be done on the endpoint from here ('' = actions are offered). */
  noResponse = input<string>('');
  isAnalyzingAi = input<boolean>(false);
  currentAiAnalysis = input<AiAnalysisResponse | null>(null);
  aiAnalysisError = input<string | null>(null);
  selectedAiModel = input<string>('openai/gpt-oss-120b');
  aiAvailableModels = input<string[]>([
    'openai/gpt-oss-120b',
    'groq/compound',
    'groq/compound-mini',
    'llama-3.3-70b-versatile',
  ]);
  copiedCmdIndex = input<number | null>(null);

  close = output<void>();
  selectAlert = output<Alert>();
  activeResponse = output<{
    action: ActiveResponseAction;
    target: string;
    agentId: string;
    extra?: Record<string, unknown>;
  }>();
  runAiAnalysis = output<Alert>();
  /** The full case; `resolve`: its dialog, filled in with the decision. */
  openCase = output<CaseLink>();
  newCase = output<Alert>();
  saveNote = output<{ id: string; text: string }>();
  /** A decision that this alert is no threat: hide the same alerts from now on, then open its case. */
  addException = output<{ alert: Alert; field?: { path: string; contains: string }; reason: string; then?: CaseLink }>();
  aiModelChange = output<string>();
  copyCmd = output<{ cmd: string; index: number }>();

  activeTab = signal<'telemetry' | 'alerts' | 'remediation' | 'json'>('telemetry');
  selectedNodeKey = signal<string | null>(null);
  actionsMenuOpen = signal<boolean>(false);
  sevFilter = signal<'ALL' | 'HIGH' | 'MEDIUM'>('ALL');
  localToast = signal<string | null>(null);

  private toastTimer: ReturnType<typeof setTimeout> | null = null;

  /** Until the whole alert and its process tree are read the popup would show half of it. */
  loading = computed(() => this.detailsState() === 'loading' || this.processTreeState() === 'loading');
  readonly icons = ICONS;
  readonly mitreOf = mitreText;
  readonly touched = touchedName;
  readonly byId = (_: number, x: { id: string }) => x.id;
  readonly byKey = (_: number, n: CausalityGraphNode) => n.key;
  alertScope = signal<'chain' | 'endpoint'>('chain');
  private expanded = signal<ReadonlySet<string>>(new Set());
  private graphScroll = viewChild<ElementRef<HTMLElement>>('graphScroll');

  constructor() {
    effect((done) => {
      const box = this.graphScroll()?.nativeElement;
      if (!box || typeof ResizeObserver === 'undefined') return;
      const seen = new ResizeObserver(() => this.measure());
      seen.observe(box);
      done(() => seen.disconnect());
    });
    let shown = '';
    effect(() => {
      const id = this.alert().id;
      this.processTree();
      this.loading();
      untracked(() => {
        if (id !== shown) {
          shown = id;
          this.selectedNodeKey.set(null);
          this.expanded.set(new Set());
          this.activeTab.set('telemetry');
          this.alertScope.set('chain');
          this.actionsMenuOpen.set(false);
          this.decision.set(null);
          this.reason.set('');
          this.dontRepeat.set(true);
        }
      });
      // after the new graph is drawn
      setTimeout(() => { this.measure(); this.scrollToFocal('auto'); });
    });
  }

  /** The room for the graph; it follows the screen's size and the divider. Outer sizes: a scroll
   *  bar that comes and goes must not change them. */
  private room = signal({ width: Infinity, height: Infinity });
  private measure() {
    const box = this.graphScroll()?.nativeElement;
    if (box?.offsetWidth) this.room.set({ width: box.offsetWidth - 2, height: box.offsetHeight - 2 });
  }

  /** The graph's share of the popup's height, in %; the divider under it changes it. */
  split = signal(clampSplit(Number(localStorage.getItem(SPLIT_KEY)) || DEFAULT_SPLIT));
  setSplit(percent: number) {
    this.split.set(clampSplit(percent));
    localStorage.setItem(SPLIT_KEY, String(this.split()));
  }
  resetSplit() { this.setSplit(DEFAULT_SPLIT); }

  dragSplit(e: PointerEvent, canvas: HTMLElement, shell: HTMLElement) {
    const bar = e.currentTarget as HTMLElement;
    if (e.type === 'pointerdown') {
      e.preventDefault(); // no text selection while dragging
      bar.setPointerCapture(e.pointerId);
    } else if (bar.hasPointerCapture(e.pointerId)) {
      this.setSplit(((e.clientY - canvas.getBoundingClientRect().top) / shell.clientHeight) * 100);
    }
  }

  keySplit(e: KeyboardEvent) {
    const by = e.key === 'ArrowUp' ? -4 : e.key === 'ArrowDown' ? 4 : 0;
    if (!by) return;
    e.preventDefault();
    this.setSplit(this.split() + by);
  }

  /** The graph is sized to its room: smaller as far as its text can be read (then it scrolls),
   *  and a little larger on a big screen. */
  scale = computed(() => {
    const { width, height } = this.causalityGraph();
    const room = this.room();
    return Math.max(MIN_SCALE, Math.min(MAX_SCALE, room.width / width, room.height / height));
  });

  @HostListener('document:keydown.escape')
  onEscape() {
    if (this.actionsMenuOpen()) {
      this.actionsMenuOpen.set(false);
      return;
    }
    this.close.emit();
  }

  incidentInfo = computed(() => {
    const inc = this.alert().data?.['incident'];
    if (inc && typeof inc === 'object') {
      return { id: inc.id, number: inc.number, status: inc.status || 'New' };
    }
    return null;
  });

  /** The AI's answer in words, for the case: which alert it judged, the verdict and why. */
  private analysisText(ai: AiAnalysisResponse): string {
    const a = this.alert();
    return [
      `AI analysis of one alert: rule ${a.rule.id} "${a.rule.description}" on ${a.agent.name}, ${new Date(a.timestamp).toLocaleString()}.`,
      `Verdict: ${ai.verdict ?? 'none'} (${ai.confidence_score}% sure, ${ai.model_used}).`,
      ai.verdict_reason, ai.summary,
    ].filter(Boolean).join('\n');
  }

  // ── the person's decision ──
  readonly verdicts: { key: Verdict; label: string; hint: string }[] = [
    { key: 'True Positive', label: 'True positive', hint: 'A real threat' },
    { key: 'False Positive', label: 'False positive', hint: 'The rule matched something else' },
    { key: 'Benign', label: 'Normal activity', hint: 'What the rule looks for, but expected here' },
  ];
  decision = signal<Verdict | null>(null);
  reason = signal('');
  dontRepeat = signal(true);

  decide(v: Verdict, reason = this.reason()) {
    this.decision.set(v);
    this.reason.set(reason);
  }
  decideAs(ai: AiAnalysisResponse) {
    if (ai.verdict && ai.verdict !== 'Undetermined') this.decide(ai.verdict, this.analysisText(ai));
  }

  /** What "do not show it again" would hide: this rule, on this computer, for this program (for good),
   *  or without a program for 7 days. null: level 12 and up is never hidden (the server's rule). */
  exception = computed(() => {
    const a = this.alert();
    if (a.rule.level >= 12) return null;
    const ed = eventData(a);
    const key = ['image', 'sourceImage', 'newProcessName'].find((k) => ed[k] && String(ed[k]).length <= 200);
    return { program: key ? baseName(String(ed[key])) : '', field: key ? { path: `data.win.eventdata.${key}`, contains: String(ed[key]) } : undefined };
  });

  saveDecision() {
    const v = this.decision(), text = this.reason().trim();
    if (!v || !text) return;
    const inc = this.incidentInfo();
    // a real threat stays open to be worked on; the others are closed
    const then: CaseLink | undefined = inc ? { id: inc.id, propose: { dialog: v === 'True Positive' ? 'disposition' : 'resolve', disposition: v, text } } : undefined;
    const x = this.exception();
    if (v !== 'True Positive' && x && this.dontRepeat()) this.addException.emit({ alert: this.alert(), field: x.field, reason: `${v}: ${text}`.slice(0, 400), then });
    else if (then) this.openCase.emit(then);
    else if (v === 'True Positive') this.newCase.emit(this.alert());
    this.decision.set(null);
  }
  /** Without a case, an exception is the only thing a "no threat" decision can save. */
  canSave = computed(() => !!this.decision() && !!this.reason().trim()
    && (this.decision() === 'True Positive' || !!this.incidentInfo() || (!!this.exception() && this.dontRepeat())));

  noteToCase(ai: AiAnalysisResponse, caseId: string) {
    this.saveNote.emit({ id: caseId, text: this.analysisText(ai) });
  }

  /** The PC the event comes from: the agent's name, and the computer's own when it differs (an agent
   *  can have another name, and a collector sends other computers' events). */
  computer = computed(() => {
    const pc = String(this.alert().data?.['win']?.['system']?.['computer'] ?? '');
    return pc && pc.toLowerCase() !== this.alert().agent.name.toLowerCase() ? pc : '';
  });

  causalityGraph = computed<CausalityGraph>(() =>
    buildCausality(this.alert(), this.processTree(), [...this.chainAlerts(), ...this.allAlerts()], this.expanded()));

  selectedNode = computed<CausalityGraphNode>(() => {
    const g = this.causalityGraph();
    const key = this.selectedNodeKey();
    return g.nodes.find((n) => n.key === key) ?? g.nodes.find((n) => n.isFocal) ?? g.nodes[0];
  });

  decoder = computed(() => [this.alert().decoded?.decoder_name, this.alert().location].filter(Boolean).join(' · '));

  focalProcess = computed<{ pid: number; image: string; name: string; guid: string } | null>(() => {
    const g = this.causalityGraph();
    const focal = g.nodes.find((n) => n.isFocal);
    return focal?.pid && focal.pid > 4 ? { pid: focal.pid, image: focal.path, name: focal.label, guid: focal.key } : null;
  });

  /** The process clicked in the chain, when Terminate can act on it. */
  selectedProcess = computed(() => {
    const n = this.selectedNode();
    return !this.noResponse() && n?.kind === 'process' && n.pid && n.pid > 4 ? { pid: n.pid, image: n.path, name: n.label, guid: n.key } : null;
  });

  /** Asks first: a program higher in the chain may hold the user's work. */
  terminateSelected() {
    const p = this.selectedProcess();
    if (!p || !confirm(`Terminate ${p.name} (PID ${p.pid}) on ${this.alert().agent.name}?\n\nEverything it started is closed too, and unsaved work in it is lost.`)) return;
    this.triggerAction('kill_process', '' + p.pid, { pid: p.pid, image: p.image, guid: p.guid });
  }

  /** Every alert on the chain: on its processes and on what they touched. */
  private onChain = computed<Alert[]>(() => {
    return [...this.causalityGraph().alerts].sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp));
  });
  private onEndpoint = computed<Alert[]>(() => this.allAlerts().filter((a) => a.agent.id === this.alert().agent.id));
  chainCount = computed(() => this.onChain().length);
  endpointCount = computed(() => this.onEndpoint().length);

  correlatedAlerts = computed<Alert[]>(() => {
    const sev = this.sevFilter();
    return (this.alertScope() === 'chain' ? this.onChain() : this.onEndpoint()).filter((a) =>
      sev === 'HIGH' ? a.rule.level >= 8 : sev === 'MEDIUM' ? a.rule.level >= 4 && a.rule.level < 8 : true);
  });

  /** The process an alert is about, for the table. */
  processOf(a: Alert): string {
    return baseName(processPath(a));
  }

  /** The log; one that is JSON on a single line (Windows events) is laid out to be read. */
  formattedLog = computed(() => {
    const log = this.alert().full_log ?? '';
    if (this.activeTab() !== 'json' || !log.startsWith('{')) return log;
    try { return JSON.stringify(JSON.parse(log), null, 2); } catch { return log; }
  });

  formattedJson = computed(() => {
    // Only stringify when the JSON tab is actually open to avoid upfront cost
    if (this.activeTab() !== 'json') return '';
    return JSON.stringify(this.alert(), null, 2);
  });

  selectNode(n: CausalityGraphNode) {
    if (n.kind === 'more') {
      const key = n.key.replace(/\|more$/, '');
      this.expanded.update((e) => new Set(e.has(key) ? [...e].filter((k) => k !== key) : [...e, key]));
      return;
    }
    this.selectedNodeKey.set(n.key);
    this.activeTab.set('telemetry');
  }

  focusThreat() {
    this.selectedNodeKey.set(null);
    this.scrollToFocal('smooth');
  }

  private scrollToFocal(behavior: ScrollBehavior) {
    const box = this.graphScroll()?.nativeElement;
    const focal = this.causalityGraph().nodes.find((n) => n.isFocal);
    if (box?.scrollTo && focal) box.scrollTo({ left: focal.x * this.scale() - box.clientWidth / 2, top: focal.y * this.scale() - box.clientHeight / 2, behavior });
  }

  triggerAction(
    action: ActiveResponseAction,
    target: string,
    extra?: Record<string, unknown>
  ) {
    this.actionsMenuOpen.set(false);
    this.activeResponse.emit({
      action,
      target,
      agentId: this.alert().agent.id,
      extra,
    });
  }

  openAiTriage() {
    this.activeTab.set('remediation');
    if (!this.currentAiAnalysis() && !this.isAnalyzingAi()) {
      this.runAiAnalysis.emit(this.alert());
    }
  }

  copySelectedTelemetry() {
    const n = this.selectedNode();
    const text = `${n.label} (${n.pidText})\nPath: ${n.path}\nUser: ${n.user || 'not recorded'}\nSHA256: ${n.sha256 || 'not recorded'}\nMITRE: ${n.mitre || '-'}\nCmd: ${n.cmd}\nEndpoint: ${this.alert().agent.name}${this.computer() ? ` (${this.computer()})` : ''} ${this.alert().agent.ip}`;
    navigator.clipboard?.writeText(text);
    this.showLocalToast(`Copied telemetry for ${n.label}`);
  }

  showLocalToast(msg: string) {
    this.localToast.set(msg);
    if (this.toastTimer) clearTimeout(this.toastTimer);
    this.toastTimer = setTimeout(() => this.localToast.set(null), 3000);
  }

  getLevelLabel(level: number): string {
    if (level >= 12) return 'CRITICAL';
    if (level >= 8) return 'HIGH';
    if (level >= 4) return 'MEDIUM';
    return 'LOW';
  }
}
