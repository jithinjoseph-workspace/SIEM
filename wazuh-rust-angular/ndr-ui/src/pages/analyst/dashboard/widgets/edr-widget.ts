import { Injectable, OnDestroy, inject, signal, computed } from '@angular/core';
import { CommonModule } from '@angular/common';
import { Component, input } from '@angular/core';
import { Router } from '@angular/router';
import { catchError, of } from 'rxjs';
import { LucideAngularModule, Laptop, ShieldAlert, FileCheck2, ShieldBan, ArrowUpRight } from 'lucide-angular';
import { SiemService } from '../../../siem-classic/core/services/siem.service';
import { Agent, ActiveResponseRecord, FimSummaryRecord, VulnerabilityDetectionItem } from '../../../siem-classic/core/models/siem.models';

@Injectable({ providedIn: 'root' })
export class EdrOverviewService implements OnDestroy {
  private siem = inject(SiemService);
  private loaded = false;
  private timer?: ReturnType<typeof setInterval>;

  readonly agents = signal<Agent[]>([]);
  readonly vulnerabilities = signal<VulnerabilityDetectionItem[]>([]);
  readonly vulnTotal = signal(0);
  readonly fimRecords = signal<FimSummaryRecord[]>([]);
  readonly fimTotal = signal(0);
  readonly activeResponses = signal<ActiveResponseRecord[]>([]);

  readonly onlineAgents = computed(() =>
    this.agents().filter((a) => (a.status || '').toLowerCase() === 'active').length
  );
  readonly offlineAgents = computed(() =>
    Math.max(0, this.agents().length - this.onlineAgents())
  );
  readonly criticalVulns = computed(() =>
    this.vulnerabilities().filter((v) => (v.severity || '').toLowerCase() === 'critical').length
  );
  readonly highVulns = computed(() =>
    this.vulnerabilities().filter((v) => (v.severity || '').toLowerCase() === 'high').length
  );
  readonly activeBlocks = computed(() =>
    this.activeResponses().filter((r) => (r.status || '').toLowerCase() === 'active' || (r.status || '').toLowerCase() === 'blocked').length
  );

  ensureLoaded(): void {
    if (this.loaded) return;
    this.loaded = true;
    this.refresh();
    this.timer = setInterval(() => this.refresh(), 60_000);
  }

  refresh(): void {
    this.siem.getAgents().pipe(catchError(() => of([]))).subscribe((list) => this.agents.set(list || []));
    this.siem.getVulnerabilities().pipe(catchError(() => of({ total: 0, items: [] } as any))).subscribe((res) => {
      const items = res?.items || res?.vulnerabilities || [];
      this.vulnerabilities.set(items);
      this.vulnTotal.set(res?.total ?? items.length);
    });
    this.siem.getFimSummary().pipe(catchError(() => of({ total: 0, records: [] } as any))).subscribe((res) => {
      const recs = res?.records || res?.items || [];
      this.fimRecords.set(recs);
      this.fimTotal.set(res?.total ?? recs.length);
    });
    this.siem.getActiveResponses().pipe(catchError(() => of({ actions: [] } as any))).subscribe((res) => {
      this.activeResponses.set(res?.actions || res?.items || []);
    });
  }

  ngOnDestroy(): void {
    if (this.timer) clearInterval(this.timer);
  }
}

@Component({
  selector: 'app-edr-widget',
  standalone: true,
  imports: [CommonModule, LucideAngularModule],
  template: `
    @switch (widgetKey()) {
      @case ('edr.endpoint-fleet') {
        <article class="edr-kpi-card edr-accent-purple" role="button" tabindex="0" (click)="go('/analyst/agents')" (keydown.enter)="go('/analyst/agents')">
          <div class="edr-topline">
            <div class="edr-icon"><lucide-icon [name]="LaptopIcon" class="w-5 h-5"></lucide-icon></div>
            <span class="edr-badge">FLEET</span>
          </div>
          <div>
            <h3>Endpoint Fleet</h3>
            <p class="edr-value">{{ edr.onlineAgents() }} / {{ edr.agents().length }}</p>
            <p class="edr-detail">{{ edr.onlineAgents() }} online · {{ edr.offlineAgents() }} offline</p>
          </div>
        </article>
      }
      @case ('edr.vulnerability-summary') {
        <article class="edr-kpi-card edr-accent-rose" role="button" tabindex="0" (click)="go('/analyst/vulnerabilities')" (keydown.enter)="go('/analyst/vulnerabilities')">
          <div class="edr-topline">
            <div class="edr-icon"><lucide-icon [name]="VulnIcon" class="w-5 h-5"></lucide-icon></div>
            <span class="edr-badge danger">{{ edr.criticalVulns() > 0 ? 'Critical CVEs' : 'Monitored' }}</span>
          </div>
          <div>
            <h3>Vulnerabilities</h3>
            <p class="edr-value">{{ edr.vulnTotal() | number }}</p>
            <p class="edr-detail">Critical {{ edr.criticalVulns() }} · High {{ edr.highVulns() }}</p>
          </div>
        </article>
      }
      @case ('edr.fim-events') {
        <article class="edr-kpi-card edr-accent-cyan" role="button" tabindex="0" (click)="go('/analyst/fim')" (keydown.enter)="go('/analyst/fim')">
          <div class="edr-topline">
            <div class="edr-icon"><lucide-icon [name]="FimIcon" class="w-5 h-5"></lucide-icon></div>
            <lucide-icon [name]="ArrowIcon" class="w-4 h-4 edr-arrow"></lucide-icon>
          </div>
          <div>
            <h3>File Integrity (FIM)</h3>
            <p class="edr-value">{{ edr.fimTotal() | number }}</p>
            <p class="edr-detail">Monitored endpoint file changes</p>
          </div>
        </article>
      }
      @case ('edr.active-response-status') {
        <article class="edr-kpi-card edr-accent-emerald" role="button" tabindex="0" (click)="go('/analyst/active-response')" (keydown.enter)="go('/analyst/active-response')">
          <div class="edr-topline">
            <div class="edr-icon"><lucide-icon [name]="ResponseIcon" class="w-5 h-5"></lucide-icon></div>
            <span class="edr-badge">{{ edr.activeBlocks() }} Active</span>
          </div>
          <div>
            <h3>Active Response</h3>
            <p class="edr-value">{{ edr.activeResponses().length | number }}</p>
            <p class="edr-detail">Automated & manual containment actions</p>
          </div>
        </article>
      }
    }
  `,
  styles: [`
    :host { display: block; height: 100%; }
    .edr-kpi-card {
      height: 100%;
      min-height: 168px;
      padding: 20px;
      border-radius: 14px;
      background: linear-gradient(155deg, rgba(15, 23, 42, 0.9), rgba(2, 6, 23, 0.96));
      border: 1px solid rgba(148, 163, 184, 0.16);
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      cursor: pointer;
      transition: transform 160ms ease, border-color 160ms ease, box-shadow 160ms ease;
    }
    .edr-kpi-card:hover { transform: translateY(-2px); border-color: rgba(168, 85, 247, 0.45); box-shadow: 0 12px 28px rgba(0, 0, 0, 0.45); }
    .edr-accent-purple { border-color: rgba(168, 85, 247, 0.25); }
    .edr-accent-rose { border-color: rgba(244, 63, 94, 0.25); }
    .edr-accent-cyan { border-color: rgba(6, 182, 212, 0.25); }
    .edr-accent-emerald { border-color: rgba(16, 185, 129, 0.25); }
    .edr-topline { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
    .edr-icon {
      width: 38px; height: 38px; border-radius: 10px;
      display: grid; place-items: center;
      background: rgba(168, 85, 247, 0.14); color: #d8b4fe;
      border: 1px solid rgba(168, 85, 247, 0.25);
    }
    .edr-accent-rose .edr-icon { background: rgba(244, 63, 94, 0.14); color: #fda4af; border-color: rgba(244, 63, 94, 0.25); }
    .edr-accent-cyan .edr-icon { background: rgba(6, 182, 212, 0.14); color: #67e8f9; border-color: rgba(6, 182, 212, 0.25); }
    .edr-accent-emerald .edr-icon { background: rgba(16, 185, 129, 0.14); color: #6ee7b7; border-color: rgba(16, 185, 129, 0.25); }
    .edr-badge {
      font-family: var(--font-mono); font-size: 11px; font-weight: 700; letter-spacing: 0.08em;
      padding: 4px 8px; border-radius: 6px;
      background: rgba(148, 163, 184, 0.12); color: #cbd5e1; border: 1px solid rgba(148, 163, 184, 0.2);
    }
    .edr-badge.danger { background: rgba(244, 63, 94, 0.15); color: #fda4af; border-color: rgba(244, 63, 94, 0.35); }
    .edr-arrow { color: #64748b; }
    h3 { margin: 10px 0 4px; font-family: var(--font-mono); font-size: 12px; letter-spacing: 0.12em; text-transform: uppercase; color: #94a3b8; }
    .edr-value { margin: 0; font-size: 32px; font-weight: 800; color: #f8fafc; line-height: 1.1; }
    .edr-detail { margin: 6px 0 0; font-size: 12px; color: #7a9aaa; font-family: var(--font-mono); }
  `]
})
export class EdrWidgetComponent {
  readonly widgetKey = input.required<string>();
  protected edr = inject(EdrOverviewService);
  private router = inject(Router);

  LaptopIcon = Laptop;
  VulnIcon = ShieldAlert;
  FimIcon = FileCheck2;
  ResponseIcon = ShieldBan;
  ArrowIcon = ArrowUpRight;

  constructor() {
    this.edr.ensureLoaded();
  }

  go(path: string): void {
    this.router.navigate([path]);
  }
}
