import { Injectable, inject } from '@angular/core';
import { Router } from '@angular/router';
import { driver } from 'driver.js';
import 'driver.js/dist/driver.css';
import { AuthService } from '../auth/auth';

interface TourStepDef {
  route?: string;
  element?: string;
  title: string;
  desc: string;
  badge?: string;
  side?: 'top' | 'bottom' | 'left' | 'right';
  align?: 'start' | 'center' | 'end';
}

@Injectable({
  providedIn: 'root'
})
export class TourService {
  private driverInstance: any;
  private driverLoaded = false;
  private auth = inject(AuthService);

  constructor(private router: Router) { }

  private async loadDriver(): Promise<void> {
    if (this.driverLoaded) return Promise.resolve();

    const style = document.createElement('style');
    style.textContent = `
      @keyframes aiPulse {
        0% { box-shadow: 0 0 0 0 rgba(124, 58, 237, 0.5); }
        70% { box-shadow: 0 0 0 10px rgba(124, 58, 237, 0); }
        100% { box-shadow: 0 0 0 0 rgba(124, 58, 237, 0); }
      }
      @keyframes aiFloat {
        0%, 100% { transform: translateY(0); }
        50% { transform: translateY(-3px); }
      }
      .driver-popover {
        border-radius: 14px !important;
        padding: 18px !important;
        max-width: 400px !important;
        background: linear-gradient(180deg, #0D0D12 0%, #07070A 100%) !important;
        border: 1px solid rgba(161, 161, 170, 0.28) !important;
        color: #E7DFF0 !important;
        box-shadow: 0 24px 48px rgba(0, 0, 0, 0.85), 0 0 28px -6px rgba(124, 58, 237, 0.32) !important;
        font-family: var(--font-sans, 'Ubuntu', sans-serif) !important;
      }
      .driver-popover-arrow-side-left.driver-popover-arrow { border-left-color: #0D0D12 !important; }
      .driver-popover-arrow-side-right.driver-popover-arrow { border-right-color: #0D0D12 !important; }
      .driver-popover-arrow-side-top.driver-popover-arrow { border-top-color: #0D0D12 !important; }
      .driver-popover-arrow-side-bottom.driver-popover-arrow { border-bottom-color: #0D0D12 !important; }
      .driver-popover-title {
        display: none !important;
      }
      .driver-popover-footer {
        border-top: 1px solid rgba(161, 161, 170, 0.18) !important;
        margin-top: 14px !important;
        padding-top: 12px !important;
        align-items: center !important;
      }
      .driver-popover-progress-text {
        color: #B8AFC7 !important;
        font-family: var(--font-mono, 'Space Mono', monospace) !important;
        font-size: 11px !important;
      }
      .driver-popover-navigation-btns {
        gap: 8px !important;
      }
      .driver-popover-next-btn {
        background: linear-gradient(90deg, #7C3AED, #AF09C7) !important;
        color: #F3EBFF !important;
        text-shadow: none !important;
        font-family: var(--font-sans, 'Ubuntu', sans-serif) !important;
        font-size: 12px !important;
        font-weight: 700 !important;
        border: 1px solid rgba(210, 187, 255, 0.4) !important;
        border-radius: 8px !important;
        padding: 6px 14px !important;
        box-shadow: 0 4px 14px rgba(124, 58, 237, 0.35) !important;
      }
      .driver-popover-next-btn:hover {
        filter: brightness(1.08) !important;
      }
      .driver-popover-prev-btn {
        background: #0C0C11 !important;
        color: #E7DFF0 !important;
        text-shadow: none !important;
        font-family: var(--font-sans, 'Ubuntu', sans-serif) !important;
        font-size: 12px !important;
        font-weight: 600 !important;
        border: 1px solid rgba(161, 161, 170, 0.28) !important;
        border-radius: 8px !important;
        padding: 6px 14px !important;
      }
      .driver-popover-prev-btn:hover {
        background: #14141D !important;
        border-color: rgba(168, 85, 247, 0.65) !important;
      }
      .driver-popover-close-btn {
        color: #B8AFC7 !important;
        font-size: 18px !important;
      }
      .driver-popover-close-btn:hover {
        color: #FFFFFF !important;
      }
    `;
    document.head.appendChild(style);
    this.driverLoaded = true;
  }

  private getStepHtml(title: string, desc: string, badge?: string): string {
    const badgeHtml = badge
      ? `<span style="display:inline-block;margin-bottom:6px;padding:2px 8px;border-radius:5px;background:rgba(124,58,237,0.22);border:1px solid rgba(210,187,255,0.35);color:#D2BBFF;font-family:'Space Mono',monospace;font-size:10px;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;">${badge}</span>`
      : '';
    return `
      <div style="display: flex; gap: 14px; align-items: flex-start; font-family: var(--font-sans, 'Ubuntu', sans-serif);">
        <div style="flex-shrink: 0; position: relative; animation: aiFloat 3s ease-in-out infinite;">
          <div style="width: 40px; height: 40px; border-radius: 50%; background: radial-gradient(circle at 30% 30%, #E9D5FF, #7C3AED 52%, #3B0764); border: 2px solid #07070A; animation: aiPulse 2s infinite;"></div>
          <div style="position: absolute; inset: 5px; border-radius: 50%; border: 1px solid rgba(255,255,255,0.65); opacity: 0.45;"></div>
        </div>
        <div style="min-width: 0;">
          ${badgeHtml}
          <h3 style="margin: 0 0 6px 0; font-family: var(--font-display, 'Space Grotesk', sans-serif); font-size: 16px; font-weight: 700; color: #FFFFFF; line-height: 1.25;">${title}</h3>
          <p style="margin: 0; font-size: 13px; color: #B8AFC7; line-height: 1.55; font-weight: 400;">${desc}</p>
        </div>
      </div>
    `;
  }

  private waitForElement(selector?: string, timeoutMs = 1800): Promise<void> {
    if (!selector) return Promise.resolve();
    const start = performance.now();
    return new Promise((resolve) => {
      const check = () => {
        if (document.querySelector(selector) || performance.now() - start >= timeoutMs) {
          resolve();
        } else {
          setTimeout(check, 60);
        }
      };
      check();
    });
  }

  private buildSteps(): TourStepDef[] {
    const hasNdr = this.auth.hasFeature('ndr');
    const hasSiem = this.auth.hasFeature('siem');
    const hasEdr = this.auth.hasFeature('edr');
    const hasThreatIntel = this.auth.hasFeature('threat_intel');
    const hasAi = this.auth.isTenantAiEnabled();
    const has = (p: string) => this.auth.hasPermission(p);

    const canNdrOverview = hasNdr && has('dashboard');
    const canSiemOverview = hasSiem && has('siem-dashboard');
    const canOverview = canNdrOverview || canSiemOverview || hasEdr;
    const overviewRoute = canOverview ? '/analyst/dashboard' : undefined;

    const steps: TourStepDef[] = [
      {
        ...(overviewRoute ? { route: overviewRoute } : {}),
        element: '.sidebar-shell',
        badge: 'NAVIGATION',
        title: 'Welcome to ProVigil AI',
        desc: 'I am ARIA, your AI security guide. Use this left navigation rail to move between your licensed modules and workspace.',
        side: 'right',
        align: 'start',
      },
      {
        element: '.search-wrap',
        badge: 'OMNIBAR',
        title: 'Global Search',
        desc: 'Quickly hunt for IPs, alert rules, logs, or jump directly to any module from anywhere in the console.',
        side: 'bottom',
        align: 'start',
      },
    ];

    if (canOverview) {
      if (canNdrOverview) {
        steps.push({
          route: '/analyst/dashboard',
          element: '.flow-stage-wrap',
          badge: 'NDR OVERVIEW',
          title: 'Telemetry Detection Pipeline',
          desc: 'Track your live 4-stage pipeline from Total Events and Correlation Hits through Critical Alerts and Severity distribution.',
          side: 'bottom',
          align: 'center',
        });
      }

      steps.push({
        route: '/analyst/dashboard',
        element: '.cms-settings-trigger',
        badge: 'OVERVIEW STUDIO',
        title: 'Overview Settings & Customization',
        desc: 'Open Settings to switch service templates, add or reorder sections, build custom queries, or design comparison charts.',
        side: 'bottom',
        align: 'end',
      });

      if (canNdrOverview) {
        steps.push({
          route: '/analyst/dashboard',
          element: '.chart-frame',
          badge: 'LIVE TELEMETRY',
          title: 'Real-Time Event Stream',
          desc: 'This chart streams network detections and sensor activity directly from ProVigil Sentry and Scout.',
          side: 'top',
          align: 'start',
        });
      }

      if (canSiemOverview) {
        steps.push({
          route: '/analyst/dashboard',
          element: 'app-siem-widget',
          badge: 'SIEM OVERVIEW',
          title: 'SIEM Telemetry & Cyber Matrix',
          desc: 'Monitor SIEM log ingestion, triggered rules, active endpoint fleet, 3D threat globe, MITRE ATT&CK mapping, and high-priority alerts.',
          side: 'top',
          align: 'center',
        });
      }
    }

    if (hasNdr && has('alerts')) {
      steps.push(
        {
          route: '/analyst/alerts',
          element: '.alerts-table-wrap',
          badge: 'THREATS',
          title: 'Detection Alerts Console',
          desc: 'Inspect correlated detections, filter by severity or priority, and drill into full alert evidence.',
          side: 'top',
          align: 'start',
        },
        {
          route: '/analyst/triage',
          element: '.triage-page',
          badge: 'TRIAGE',
          title: 'Automated Alert Triage',
          desc: 'Groups similar alerts and highlights likely harmless noise versus suspicious activity that needs analyst review.',
          side: 'bottom',
          align: 'center',
        },
        {
          route: '/analyst/threat-map',
          element: '.tm-map-wrap',
          badge: 'ATTACK MAP',
          title: 'Global Attack Map',
          desc: 'Interactive 3D threat globe visualizing external attack origins, target telemetry, and live country breakdowns.',
          side: 'top',
          align: 'center',
        },
      );
    }

    if (hasNdr && has('intel') && hasThreatIntel) {
      steps.push({
        route: '/analyst/intel',
        element: '.intel-stats-bar',
        badge: 'THREAT INTEL',
        title: 'Threat Intelligence Center',
        desc: 'Real-time IOC feeds from Feodo Tracker, MalwareBazaar, and URLhaus for malicious IPs, hashes, and URLs.',
        side: 'bottom',
        align: 'center',
      });
    }

    if ((hasSiem || hasEdr) && has('siem-agents')) {
      steps.push({
        route: '/analyst/agents',
        element: '.agents-page',
        badge: 'ENDPOINT FLEET',
        title: 'Endpoint Agent Fleet',
        desc: 'Manage enrolled ProVigil agents, monitor online status, review open CVEs, track Sysmon telemetry, and push group agent.conf.',
        side: 'top',
        align: 'center',
      });
    }

    if (hasNdr && has('evidence')) {
      steps.push({
        route: '/analyst/evidence',
        element: '.bundle-list',
        badge: 'FORENSICS',
        title: 'Forensic Evidence Bundles',
        desc: 'Automatically groups related network and host activity into structured forensic incident bundles.',
        side: 'right',
        align: 'start',
      });
    }

    if (hasAi && has('ai-activity')) {
      steps.push({
        route: '/analyst/ai-activity',
        element: '.aria-wrapper',
        badge: 'AI COPILOT',
        title: 'AI Activity & ARIA',
        desc: 'Review autonomous ARIA investigations, threat forecasts, and AI-assisted case explanations.',
        side: 'left',
        align: 'start',
      });
    }

    steps.push(
      {
        route: '/analyst/support',
        element: '.sup-shell',
        badge: 'SUPPORT',
        title: 'Support Center',
        desc: 'Submit support tickets with alert or sensor context and collaborate directly with your administrators.',
        side: 'top',
        align: 'center',
      },
      {
        badge: 'COMPLETE',
        title: 'You are ready!',
        desc: 'You have completed the guided tour of ProVigil AI. Start hunting threats and keeping your environment secure.',
      },
    );

    return steps;
  }

  private async navigateAndStep(targetIndex: number, direction: 'next' | 'prev'): Promise<void> {
    const steps = this.activeSteps;
    const target = steps[targetIndex];
    if (!target) return;

    const currentUrl = this.router.url.split('?')[0];
    if (target.route && currentUrl !== target.route) {
      await this.router.navigate([target.route]);
    }
    await this.waitForElement(target.element);

    // If a specific section element is not present in the DOM (e.g. hidden/removed widget), skip cleanly
    if (target.element && !document.querySelector(target.element)) {
      const nextIdx = direction === 'next' ? targetIndex + 1 : targetIndex - 1;
      if (nextIdx >= 0 && nextIdx < steps.length) {
        if (direction === 'next') {
          this.driverInstance.moveNext();
          void this.navigateAndStep(nextIdx, 'next');
        } else {
          this.driverInstance.movePrevious();
          void this.navigateAndStep(nextIdx, 'prev');
        }
        return;
      }
    }

    if (direction === 'next') {
      this.driverInstance.moveNext();
    } else {
      this.driverInstance.movePrevious();
    }
  }

  private activeSteps: TourStepDef[] = [];

  async startTour() {
    try {
      await this.loadDriver();
    } catch (e) {
      console.error('Failed to load interactive tour:', e);
      alert('Could not load the interactive tour. Please check your connection or ad-blocker.');
      return;
    }

    this.activeSteps = this.buildSteps();

    // Ensure starting on Overview if not already there
    const startRoute = this.activeSteps[0]?.route;
    if (startRoute && this.router.url.split('?')[0] !== startRoute) {
      await this.router.navigate([startRoute]);
      await this.waitForElement(this.activeSteps[0]?.element);
    }

    this.driverInstance = driver({
      showProgress: true,
      animate: true,
      allowClose: true,
      doneBtnText: 'Finish',
      nextBtnText: 'Next',
      prevBtnText: 'Back',
      onDestroyed: () => {
        window.scrollTo(0, 0);
        document.body.scrollTop = 0;
        document.documentElement.scrollTop = 0;
        document.querySelectorAll('.overflow-auto, .overflow-hidden, main, .flex-1, .analyst-content').forEach(el => {
          (el as HTMLElement).scrollTop = 0;
        });
      },
      onNextClick: (_elem: any, _step: any, options: any) => {
        const i = options.state.activeIndex ?? 0;
        if (i + 1 < this.activeSteps.length) {
          void this.navigateAndStep(i + 1, 'next');
        } else {
          this.driverInstance.destroy();
        }
      },
      onPrevClick: (_elem: any, _step: any, options: any) => {
        const i = options.state.activeIndex ?? 0;
        if (i - 1 >= 0) {
          void this.navigateAndStep(i - 1, 'prev');
        }
      },
      steps: this.activeSteps.map((s) => ({
        element: s.element,
        popover: {
          description: this.getStepHtml(s.title, s.desc, s.badge),
          ...(s.side ? { side: s.side } : {}),
          ...(s.align ? { align: s.align } : {}),
        },
      })),
    });

    this.driverInstance.drive();
  }
}
