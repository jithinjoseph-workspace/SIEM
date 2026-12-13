import { Injectable, OnDestroy, inject, signal, Component, input } from '@angular/core';
import { CommonModule } from '@angular/common';
import { Router } from '@angular/router';
import { Subscription, catchError, of } from 'rxjs';
import { SiemService } from '../../../siem-classic/core/services/siem.service';
import { Agent, Alert, Rule, SiemStats } from '../../../siem-classic/core/models/siem.models';
import { CyberThreatGlobeComponent } from '../../../siem-classic/components/cyber-threat-globe/cyber-threat-globe.component';

@Injectable({ providedIn: 'root' })
export class SiemOverviewService implements OnDestroy {
  private siem = inject(SiemService);
  private loaded = false;
  private timer?: ReturnType<typeof setInterval>;
  private streamSub?: Subscription;

  readonly stats = signal<SiemStats>({
    total_events: 0,
    total_alerts: 0,
    critical_alerts: 0,
    high_alerts: 0,
    medium_alerts: 0,
    low_alerts: 0,
    active_agents: 0,
    total_agents: 0,
  });
  readonly alerts = signal<Alert[]>([]);
  readonly agents = signal<Agent[]>([]);
  readonly rules = signal<Rule[]>([]);

  ensureLoaded(): void {
    if (this.loaded) return;
    this.loaded = true;
    this.refresh();
    this.timer = setInterval(() => this.refresh(), 30_000);
    this.streamSub = this.siem.getAlertStream().subscribe({
      next: (alert) => {
        if (!alert) return;
        this.alerts.update((prev) => [alert, ...prev].slice(0, 100));
        this.stats.update((s) => ({
          ...s,
          total_alerts: s.total_alerts + 1,
          critical_alerts: s.critical_alerts + (alert.rule?.level >= 12 ? 1 : 0),
          high_alerts: s.high_alerts + (alert.rule?.level >= 8 && alert.rule?.level < 12 ? 1 : 0),
        }));
      },
    });
  }

  refresh(): void {
    this.siem.getStats().pipe(catchError(() => of(null))).subscribe((s) => {
      if (s) this.stats.set(s);
    });
    this.siem.getAlerts(100, 7).pipe(catchError(() => of([]))).subscribe((list) => {
      this.alerts.set(list || []);
    });
    this.siem.getAgents().pipe(catchError(() => of([]))).subscribe((list) => {
      this.agents.set(list || []);
    });
    this.siem.getRules().pipe(catchError(() => of([]))).subscribe((list) => {
      this.rules.set(list || []);
    });
  }

  ngOnDestroy(): void {
    if (this.timer) clearInterval(this.timer);
    this.streamSub?.unsubscribe();
  }
}

@Component({
  selector: 'app-siem-widget',
  standalone: true,
  imports: [CommonModule, CyberThreatGlobeComponent],
  template: `
    @switch (widgetKey()) {
      @case ('siem.kpi-log-events') {
        <div class="siem-card siem-kpi" role="button" tabindex="0" (click)="go('/analyst/siem-classic/console/telemetry')" (keydown.enter)="go('/analyst/siem-classic/console/telemetry')">
          <div class="kpi-head">
            <span class="kpi-title">TOTAL LOG EVENTS</span>
            <span class="kpi-chip cyan">LOG</span>
          </div>
          <div class="kpi-val">{{ siemData.stats().total_events | number }}</div>
          <div class="kpi-sub">High-throughput Tokio ingest stream</div>
        </div>
      }
      @case ('siem.kpi-triggered-alerts') {
        <div class="siem-card siem-kpi" role="button" tabindex="0" (click)="go('/analyst/siem-classic/console/alerts')" (keydown.enter)="go('/analyst/siem-classic/console/alerts')">
          <div class="kpi-head">
            <span class="kpi-title">TRIGGERED ALERTS</span>
            <span class="kpi-chip rose">{{ siemData.stats().critical_alerts }} L12+</span>
          </div>
          <div class="kpi-val rose">{{ siemData.stats().total_alerts | number }}</div>
          <div class="kpi-sub">Correlated rule detections</div>
        </div>
      }
      @case ('siem.kpi-active-agents') {
        <div class="siem-card siem-kpi" role="button" tabindex="0" (click)="go('/analyst/siem-collectors')" (keydown.enter)="go('/analyst/siem-collectors')">
          <div class="kpi-head">
            <span class="kpi-title">ACTIVE AGENT FLEET</span>
            <span class="kpi-chip emerald">FLEET</span>
          </div>
          <div class="kpi-val emerald">{{ siemData.stats().active_agents }} / {{ siemData.stats().total_agents }}</div>
          <div class="kpi-sub">Cross-platform Rust endpoints reporting</div>
        </div>
      }
      @case ('siem.kpi-detection-rules') {
        <div class="siem-card siem-kpi" role="button" tabindex="0" (click)="go('/analyst/siem-classic/console/rules')" (keydown.enter)="go('/analyst/siem-classic/console/rules')">
          <div class="kpi-head">
            <span class="kpi-title">DETECTION RULES</span>
            <span class="kpi-chip amber">SIGMA</span>
          </div>
          <div class="kpi-val cyan">{{ siemData.rules().length | number }}</div>
          <div class="kpi-sub">ProVigil rules loaded (plus Sigma)</div>
        </div>
      }
      @case ('siem.cyber-globe') {
        <div class="siem-card siem-globe-wrap">
          <app-cyber-threat-globe
            [agents]="siemData.agents()"
            [alerts]="siemData.alerts()"
            (inspectAgent)="go('/analyst/siem-collectors')"
          ></app-cyber-threat-globe>
        </div>
      }
      @case ('siem.severity-breakdown') {
        <div class="siem-card siem-panel">
          <div class="panel-head">
            <h3>Threat Severity Breakdown</h3>
            <span class="panel-meta">ProVigil Standard (L1 - L15)</span>
          </div>
          <div class="sev-list">
            <div class="sev-row">
              <span class="sev-tag crit">CRITICAL (L12-15)</span>
              <div class="sev-track"><div class="sev-fill crit" [style.width.%]="pct(siemData.stats().critical_alerts)"></div></div>
              <span class="sev-num">{{ siemData.stats().critical_alerts | number }}</span>
            </div>
            <div class="sev-row">
              <span class="sev-tag high">HIGH (L8-11)</span>
              <div class="sev-track"><div class="sev-fill high" [style.width.%]="pct(siemData.stats().high_alerts)"></div></div>
              <span class="sev-num">{{ siemData.stats().high_alerts | number }}</span>
            </div>
            <div class="sev-row">
              <span class="sev-tag med">MEDIUM (L4-7)</span>
              <div class="sev-track"><div class="sev-fill med" [style.width.%]="pct(siemData.stats().medium_alerts)"></div></div>
              <span class="sev-num">{{ siemData.stats().medium_alerts | number }}</span>
            </div>
            <div class="sev-row">
              <span class="sev-tag low">LOW (L1-3)</span>
              <div class="sev-track"><div class="sev-fill low" [style.width.%]="pct(siemData.stats().low_alerts)"></div></div>
              <span class="sev-num">{{ siemData.stats().low_alerts | number }}</span>
            </div>
          </div>
        </div>
      }
      @case ('siem.mitre-matrix') {
        <div class="siem-card siem-panel">
          <div class="panel-head">
            <h3>MITRE ATT&amp;CK Framework Mapping</h3>
            <button class="panel-btn" type="button" (click)="go('/analyst/mitre')">Open Matrix →</button>
          </div>
          <div class="mitre-grid">
            <div class="mitre-box">
              <div class="mitre-tactic">Credential Access</div>
              <div class="mitre-tech">T1110 - Brute Force</div>
              <div class="mitre-note">sshd auth failure correlation</div>
            </div>
            <div class="mitre-box">
              <div class="mitre-tactic">Persistence</div>
              <div class="mitre-tech">T1098 - Account Manipulation</div>
              <div class="mitre-note">/etc/passwd &amp; /etc/shadow FIM</div>
            </div>
            <div class="mitre-box">
              <div class="mitre-tactic">Execution</div>
              <div class="mitre-tech">T1059.001 - PowerShell</div>
              <div class="mitre-note">Encoded command / Mimikatz</div>
            </div>
            <div class="mitre-box">
              <div class="mitre-tactic">Impact</div>
              <div class="mitre-tech">T1486 - Data Encrypted</div>
              <div class="mitre-note">Ransomware canary detection</div>
            </div>
          </div>
        </div>
      }
      @case ('siem.recent-alerts') {
        <div class="siem-card siem-panel">
          <div class="panel-head">
            <h3>Recent High-Priority Threats</h3>
            <button class="panel-btn" type="button" (click)="go('/analyst/siem-classic/console/alerts')">View Full Stream →</button>
          </div>
          <div class="table-scroll">
            <table class="siem-mini-table">
              <thead>
                <tr>
                  <th>TIME</th>
                  <th>LEVEL</th>
                  <th>RULE ID</th>
                  <th>DESCRIPTION</th>
                  <th>AGENT</th>
                  <th>SOURCE</th>
                </tr>
              </thead>
              <tbody>
                @for (a of siemData.alerts().slice(0, 6); track $index) {
                  <tr (click)="go('/analyst/siem-classic/console/alerts')">
                    <td class="mono muted">{{ a.timestamp | date:'HH:mm:ss' }}</td>
                    <td><span class="lvl-pill" [class.crit]="a.rule.level >= 12" [class.high]="a.rule.level >= 8 && a.rule.level < 12">LVL {{ a.rule.level }}</span></td>
                    <td class="mono cyan">{{ a.rule.id }}</td>
                    <td>{{ a.rule.description }}</td>
                    <td><span class="agent-pill">{{ a.agent.name }}</span></td>
                    <td class="mono muted">{{ a.decoded.src_ip || a.decoded.file_path || 'internal' }}</td>
                  </tr>
                } @empty {
                  <tr><td colspan="6" class="empty-row">No high-priority SIEM alerts in queue.</td></tr>
                }
              </tbody>
            </table>
          </div>
        </div>
      }
    }
  `,
  styles: [`
    :host { display: block; height: 100%; }
    .siem-card {
      height: 100%;
      border-radius: 14px;
      background: linear-gradient(155deg, rgba(10, 17, 32, 0.92), rgba(3, 7, 18, 0.96));
      border: 1px solid rgba(56, 189, 248, 0.16);
      padding: 18px 20px;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
    }
    .siem-kpi { cursor: pointer; min-height: 160px; transition: transform 160ms ease, border-color 160ms ease; }
    .siem-kpi:hover { transform: translateY(-2px); border-color: rgba(6, 182, 212, 0.45); }
    .kpi-head { display: flex; justify-content: space-between; align-items: center; gap: 8px; }
    .kpi-title { font-family: var(--font-mono); font-size: 11px; font-weight: 700; letter-spacing: 0.12em; color: #94a3b8; }
    .kpi-chip { font-family: var(--font-mono); font-size: 10px; font-weight: 700; padding: 3px 8px; border-radius: 6px; border: 1px solid transparent; }
    .kpi-chip.cyan { background: rgba(6, 182, 212, 0.14); color: #67e8f9; border-color: rgba(6, 182, 212, 0.3); }
    .kpi-chip.rose { background: rgba(244, 63, 94, 0.14); color: #fda4af; border-color: rgba(244, 63, 94, 0.3); }
    .kpi-chip.emerald { background: rgba(16, 185, 129, 0.14); color: #6ee7b7; border-color: rgba(16, 185, 129, 0.3); }
    .kpi-chip.amber { background: rgba(245, 158, 11, 0.14); color: #fcd34d; border-color: rgba(245, 158, 11, 0.3); }
    .kpi-val { font-size: 30px; font-weight: 800; color: #f8fafc; font-family: var(--font-mono); margin: 10px 0 4px; }
    .kpi-val.rose { color: #fb7185; }
    .kpi-val.emerald { color: #34d399; }
    .kpi-val.cyan { color: #22d3ee; }
    .kpi-sub { font-size: 12px; color: #7a9aaa; }
    .siem-globe-wrap { padding: 8px; overflow: hidden; min-height: 360px; }
    .siem-panel { justify-content: flex-start; gap: 14px; }
    .panel-head { display: flex; justify-content: space-between; align-items: center; gap: 10px; }
    .panel-head h3 { margin: 0; font-size: 15px; font-weight: 700; color: #f1f5f9; }
    .panel-meta { font-family: var(--font-mono); font-size: 11px; color: #64748b; }
    .panel-btn {
      font-family: var(--font-mono); font-size: 11px; padding: 5px 10px; border-radius: 7px;
      border: 1px solid rgba(56, 189, 248, 0.3); background: rgba(6, 182, 212, 0.08); color: #67e8f9; cursor: pointer;
    }
    .panel-btn:hover { background: rgba(6, 182, 212, 0.18); }
    .sev-list { display: flex; flex-direction: column; gap: 12px; margin-top: 4px; }
    .sev-row { display: grid; grid-template-columns: 130px 1fr 48px; align-items: center; gap: 10px; }
    .sev-tag { font-family: var(--font-mono); font-size: 10px; font-weight: 700; padding: 3px 6px; border-radius: 5px; text-align: center; }
    .sev-tag.crit { background: rgba(244, 63, 94, 0.18); color: #fda4af; }
    .sev-tag.high { background: rgba(249, 115, 22, 0.18); color: #fdba74; }
    .sev-tag.med { background: rgba(234, 179, 8, 0.18); color: #fde047; }
    .sev-tag.low { background: rgba(56, 189, 248, 0.18); color: #7dd3fc; }
    .sev-track { height: 8px; border-radius: 999px; background: rgba(148, 163, 184, 0.12); overflow: hidden; }
    .sev-fill { height: 100%; border-radius: 999px; transition: width 300ms ease; }
    .sev-fill.crit { background: #f43f5e; }
    .sev-fill.high { background: #f97316; }
    .sev-fill.med { background: #eab308; }
    .sev-fill.low { background: #38bdf8; }
    .sev-num { font-family: var(--font-mono); font-size: 12px; color: #e2e8f0; text-align: right; }
    .mitre-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 10px; }
    .mitre-box { padding: 12px; border-radius: 10px; background: rgba(15, 23, 42, 0.7); border: 1px solid rgba(148, 163, 184, 0.14); }
    .mitre-tactic { font-family: var(--font-mono); font-size: 10px; text-transform: uppercase; color: #38bdf8; letter-spacing: 0.08em; }
    .mitre-tech { font-size: 13px; font-weight: 700; color: #f8fafc; margin: 4px 0; }
    .mitre-note { font-size: 11px; color: #94a3b8; }
    .table-scroll { overflow-x: auto; }
    .siem-mini-table { width: 100%; border-collapse: collapse; font-size: 12px; }
    .siem-mini-table th { text-align: left; font-family: var(--font-mono); font-size: 10px; color: #64748b; padding: 8px; border-bottom: 1px solid rgba(148, 163, 184, 0.15); }
    .siem-mini-table td { padding: 9px 8px; border-bottom: 1px solid rgba(148, 163, 184, 0.08); color: #e2e8f0; }
    .siem-mini-table tbody tr { cursor: pointer; }
    .siem-mini-table tbody tr:hover { background: rgba(56, 189, 248, 0.06); }
    .mono { font-family: var(--font-mono); }
    .muted { color: #94a3b8; }
    .cyan { color: #22d3ee; }
    .lvl-pill { font-family: var(--font-mono); font-size: 10px; font-weight: 700; padding: 2px 6px; border-radius: 5px; background: rgba(234, 179, 8, 0.16); color: #fde047; }
    .lvl-pill.crit { background: rgba(244, 63, 94, 0.2); color: #fda4af; }
    .lvl-pill.high { background: rgba(249, 115, 22, 0.2); color: #fdba74; }
    .agent-pill { font-family: var(--font-mono); font-size: 11px; padding: 2px 7px; border-radius: 6px; background: rgba(34, 197, 94, 0.12); color: #86efac; }
    .empty-row { text-align: center; color: #64748b; padding: 20px !important; }
  `]
})
export class SiemWidgetComponent {
  readonly widgetKey = input.required<string>();
  protected siemData = inject(SiemOverviewService);
  private router = inject(Router);

  constructor() {
    this.siemData.ensureLoaded();
  }

  pct(count: number): number {
    const total = this.siemData.stats().total_alerts || 0;
    return total > 0 ? Math.min(100, (count / total) * 100) : 0;
  }

  go(path: string): void {
    this.router.navigate([path]);
  }
}
