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
        <div class="siem-card siem-kpi siem-flow-violet" role="button" tabindex="0" (click)="go('/analyst/siem-classic/console/telemetry')" (keydown.enter)="go('/analyst/siem-classic/console/telemetry')">
          <div class="kpi-head">
            <span class="kpi-title text-flow-violet"><span class="flow-dot dot-flow-violet"></span>TOTAL LOG EVENTS</span>
            <span class="kpi-chip violet">LOG</span>
          </div>
          <div class="kpi-val">{{ siemData.stats().total_events | number }}</div>
          <div class="kpi-sub">High-throughput Tokio ingest stream</div>
        </div>
      }
      @case ('siem.kpi-triggered-alerts') {
        <div class="siem-card siem-kpi siem-flow-red" role="button" tabindex="0" (click)="go('/analyst/siem-classic/console/alerts')" (keydown.enter)="go('/analyst/siem-classic/console/alerts')">
          <div class="kpi-head">
            <span class="kpi-title text-flow-red"><span class="flow-dot dot-flow-red"></span>TRIGGERED ALERTS</span>
            <span class="kpi-chip rose">{{ siemData.stats().critical_alerts }} L12+</span>
          </div>
          <div class="kpi-val">{{ siemData.stats().total_alerts | number }}</div>
          <div class="kpi-sub">Correlated rule detections</div>
        </div>
      }
      @case ('siem.kpi-active-agents') {
        <div class="siem-card siem-kpi siem-flow-darkblue" role="button" tabindex="0" (click)="go('/analyst/siem-collectors')" (keydown.enter)="go('/analyst/siem-collectors')">
          <div class="kpi-head">
            <span class="kpi-title text-flow-blue"><span class="flow-dot dot-flow-blue"></span>ACTIVE AGENT FLEET</span>
            <span class="kpi-chip blue">FLEET</span>
          </div>
          <div class="kpi-val">{{ siemData.stats().active_agents }} / {{ siemData.stats().total_agents }}</div>
          <div class="kpi-sub">Cross-platform Rust endpoints reporting</div>
        </div>
      }
      @case ('siem.kpi-detection-rules') {
        <div class="siem-card siem-kpi siem-flow-yellow" role="button" tabindex="0" (click)="go('/analyst/siem-classic/console/rules')" (keydown.enter)="go('/analyst/siem-classic/console/rules')">
          <div class="kpi-head">
            <span class="kpi-title text-flow-yellow"><span class="flow-dot dot-flow-yellow"></span>DETECTION RULES</span>
            <span class="kpi-chip amber">SIGMA</span>
          </div>
          <div class="kpi-val">{{ siemData.rules().length | number }}</div>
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
      border-radius: 12px;
      background: linear-gradient(180deg, #0D0D12 0%, #07070A 100%);
      border: 1px solid rgba(161, 161, 170, 0.22);
      box-shadow: 0 16px 36px -10px rgba(0, 0, 0, 0.8), inset 0 1px 0 rgba(255, 255, 255, 0.05);
      padding: 18px 20px;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      transition: border-color 160ms ease, box-shadow 160ms ease, transform 200ms cubic-bezier(0.16, 1, 0.3, 1);
    }
    .siem-kpi {
      cursor: pointer;
      min-height: 144px;
      justify-content: flex-start;
      gap: 12px;
    }
    .siem-flow-violet {
      background: linear-gradient(180deg, #0E0E14 0%, #07070A 100%);
      border-color: rgba(168, 85, 247, 0.65);
      box-shadow: 0 16px 32px -8px rgba(0, 0, 0, 0.85), inset 0 3px 0 #A855F7;
    }
    .siem-flow-violet:hover {
      background: linear-gradient(180deg, rgba(124, 58, 237, 0.18) 0%, #09090D 52%);
      border-color: rgba(192, 132, 252, 0.95);
      box-shadow: 0 0 32px -4px rgba(139, 92, 246, 0.6), 0 18px 36px -8px rgba(0, 0, 0, 0.85), inset 0 3px 0 #C084FC;
      transform: translateY(-3px);
    }
    .siem-flow-darkblue {
      background: linear-gradient(180deg, rgba(30, 64, 175, 0.26) 0%, rgba(15, 16, 30, 0.97) 48%);
      border-color: rgba(59, 130, 246, 0.48);
      box-shadow: 0 0 24px -8px rgba(37, 99, 235, 0.35), 0 16px 32px -8px rgba(0, 0, 0, 0.78), inset 0 3px 0 #2563EB;
    }
    .siem-flow-darkblue:hover {
      border-color: rgba(96, 165, 250, 0.88);
      box-shadow: 0 0 30px -4px rgba(37, 99, 235, 0.55), 0 18px 36px -8px rgba(0, 0, 0, 0.85), inset 0 3px 0 #3B82F6;
      transform: translateY(-3px);
    }
    .siem-flow-red {
      background: linear-gradient(180deg, rgba(220, 38, 38, 0.22) 0%, rgba(22, 13, 20, 0.97) 48%);
      border-color: rgba(239, 68, 68, 0.75);
      box-shadow: 0 0 26px -6px rgba(239, 68, 68, 0.45), 0 16px 32px -8px rgba(0, 0, 0, 0.78), inset 0 3px 0 #EF4444;
    }
    .siem-flow-red:hover {
      border-color: rgba(248, 113, 113, 0.95);
      box-shadow: 0 0 32px -4px rgba(239, 68, 68, 0.6), 0 18px 36px -8px rgba(0, 0, 0, 0.85), inset 0 3px 0 #F87171;
      transform: translateY(-3px);
    }
    .siem-flow-yellow {
      background: linear-gradient(180deg, rgba(234, 179, 8, 0.18) 0%, rgba(20, 17, 24, 0.97) 48%);
      border-color: rgba(250, 204, 21, 0.52);
      box-shadow: 0 0 24px -8px rgba(234, 179, 8, 0.32), 0 16px 32px -8px rgba(0, 0, 0, 0.78), inset 0 3px 0 #EAB308;
    }
    .siem-flow-yellow:hover {
      border-color: rgba(250, 204, 21, 0.88);
      box-shadow: 0 0 30px -4px rgba(234, 179, 8, 0.5), 0 18px 36px -8px rgba(0, 0, 0, 0.85), inset 0 3px 0 #FACC15;
      transform: translateY(-3px);
    }
    .kpi-head { display: flex; justify-content: space-between; align-items: center; gap: 8px; }
    .kpi-title { display: inline-flex; align-items: center; gap: 8px; font-family: var(--font-mono); font-size: 11px; font-weight: 700; letter-spacing: 0.08em; }
    .flow-dot { width: 8px; height: 8px; border-radius: 999px; flex-shrink: 0; }
    .text-flow-violet { color: #D2BBFF; }
    .dot-flow-violet { background-color: #7C3AED; box-shadow: 0 0 8px rgba(124, 58, 237, 0.8); }
    .text-flow-blue { color: #93C5FD; }
    .dot-flow-blue { background-color: #3B82F6; box-shadow: 0 0 8px rgba(59, 130, 246, 0.8); }
    .text-flow-red { color: #FCA5A5; }
    .dot-flow-red { background-color: #EF4444; box-shadow: 0 0 8px rgba(239, 68, 68, 0.8); }
    .text-flow-yellow { color: #FDE047; }
    .dot-flow-yellow { background-color: #EAB308; box-shadow: 0 0 8px rgba(234, 179, 8, 0.8); }
    .kpi-chip { font-family: var(--font-mono); font-size: 10px; font-weight: 700; padding: 3px 8px; border-radius: 6px; border: 1px solid transparent; }
    .kpi-chip.violet { background: rgba(124, 58, 237, 0.25); color: #D2BBFF; border-color: rgba(210, 187, 255, 0.4); }
    .kpi-chip.blue { background: rgba(37, 99, 235, 0.22); color: #93C5FD; border-color: rgba(96, 165, 250, 0.4); }
    .kpi-chip.rose { background: rgba(239, 68, 68, 0.2); color: #FCA5A5; border-color: rgba(248, 113, 113, 0.4); }
    .kpi-chip.amber { background: rgba(234, 179, 8, 0.18); color: #FDE047; border-color: rgba(250, 204, 21, 0.4); }
    .kpi-val { font-size: 36px; font-weight: 700; color: #E7DFF0; font-family: var(--font-display); line-height: 1.1; margin: 4px 0 0; font-variant-numeric: tabular-nums; }
    .kpi-sub { font-size: 12px; color: #B8AFC7; font-family: var(--font-sans); }
    .siem-globe-wrap { padding: 8px; overflow: hidden; min-height: 360px; }
    .siem-panel { justify-content: flex-start; gap: 14px; }
    .siem-panel:hover { border-color: rgba(168, 85, 247, 0.65); box-shadow: 0 18px 40px -10px rgba(0, 0, 0, 0.85), 0 0 26px -6px rgba(124, 58, 237, 0.32), inset 0 1px 0 rgba(210, 187, 255, 0.18); }
    .panel-head { display: flex; justify-content: space-between; align-items: center; gap: 10px; }
    .panel-head h3 { margin: 0; font-family: var(--font-display); font-size: 16px; font-weight: 600; color: #E7DFF0; }
    .panel-meta { font-family: var(--font-mono); font-size: 11px; color: #B8AFC7; }
    .panel-btn {
      font-family: var(--font-mono); font-size: 11px; padding: 6px 12px; border-radius: 8px;
      border: 1px solid rgba(161, 161, 170, 0.22); background: #0C0C11; color: #D2BBFF; cursor: pointer;
      transition: background 120ms ease, border-color 120ms ease;
    }
    .panel-btn:hover { background: #14141D; border-color: rgba(168, 85, 247, 0.7); }
    .sev-list { display: flex; flex-direction: column; gap: 12px; margin-top: 4px; }
    .sev-row { display: grid; grid-template-columns: 130px 1fr 48px; align-items: center; gap: 10px; }
    .sev-tag { font-family: var(--font-mono); font-size: 10px; font-weight: 700; padding: 3px 6px; border-radius: 5px; text-align: center; }
    .sev-tag.crit { background: rgba(255, 180, 171, 0.16); color: #FFB4AB; }
    .sev-tag.high { background: rgba(249, 115, 22, 0.18); color: #FFB690; }
    .sev-tag.med { background: rgba(251, 191, 36, 0.18); color: #FBBF24; }
    .sev-tag.low { background: rgba(124, 58, 237, 0.22); color: #D2BBFF; }
    .sev-track { height: 5px; border-radius: 999px; background: #252033; overflow: hidden; }
    .sev-fill { height: 100%; border-radius: 999px; transition: width 300ms ease; }
    .sev-fill.crit { background: #FFB4AB; }
    .sev-fill.high { background: #F97316; }
    .sev-fill.med { background: #FBBF24; }
    .sev-fill.low { background: #D2BBFF; }
    .sev-num { font-family: var(--font-mono); font-size: 12px; color: #E7DFF0; text-align: right; }
    .mitre-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 10px; }
    .mitre-box { padding: 12px; border-radius: 10px; background: #0A0A0F; border: 1px solid rgba(161, 161, 170, 0.2); transition: border-color 140ms ease, background 140ms ease; }
    .mitre-box:hover { background: #13121C; border-color: rgba(168, 85, 247, 0.6); }
    .mitre-tactic { font-family: var(--font-mono); font-size: 10px; text-transform: uppercase; color: #D2BBFF; letter-spacing: 0.08em; }
    .mitre-tech { font-family: var(--font-display); font-size: 13px; font-weight: 700; color: #E7DFF0; margin: 4px 0; }
    .mitre-note { font-size: 11px; color: #B8AFC7; }
    .table-scroll { overflow-x: auto; }
    .siem-mini-table { width: 100%; border-collapse: collapse; font-size: 12px; }
    .siem-mini-table th { text-align: left; font-family: var(--font-mono); font-size: 10px; color: #B8AFC7; padding: 8px; border-bottom: 1px solid #322B42; }
    .siem-mini-table td { padding: 9px 8px; border-bottom: 1px solid rgba(50, 43, 66, 0.6); color: #E7DFF0; }
    .siem-mini-table tbody tr { cursor: pointer; transition: background 120ms ease; }
    .siem-mini-table tbody tr:hover { background: rgba(124, 58, 237, 0.12); }
    .mono { font-family: var(--font-mono); }
    .muted { color: #B8AFC7; }
    .cyan { color: #D2BBFF; }
    .lvl-pill { font-family: var(--font-mono); font-size: 10px; font-weight: 700; padding: 2px 6px; border-radius: 5px; background: rgba(251, 191, 36, 0.16); color: #FBBF24; }
    .lvl-pill.crit { background: rgba(255, 180, 171, 0.2); color: #FFB4AB; }
    .lvl-pill.high { background: rgba(249, 115, 22, 0.2); color: #FFB690; }
    .agent-pill { font-family: var(--font-mono); font-size: 11px; padding: 2px 7px; border-radius: 6px; background: rgba(124, 58, 237, 0.2); border: 1px solid rgba(210, 187, 255, 0.3); color: #D2BBFF; }
    .empty-row { text-align: center; color: #B8AFC7; padding: 20px !important; }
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
