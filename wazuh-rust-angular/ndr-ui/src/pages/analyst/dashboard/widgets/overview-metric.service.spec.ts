import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { EMPTY, of } from 'rxjs';
import { AuthService } from '../../../../services/auth/auth';
import { Api } from '../../../../services/api/api';
import { ChartDataService } from '../../../../services/chart-data/chart-data';
import { SiemOverviewService } from './siem-widget';
import { EdrOverviewService } from './edr-widget';
import { OverviewMetricService } from './overview-metric.service';
import { CustomChartWidgetComponent } from './custom-chart-widget';

describe('OverviewMetricService & CustomChartWidgetComponent', () => {
  let service: OverviewMetricService;

  beforeEach(() => {
    TestBed.configureTestingModule({
      imports: [CustomChartWidgetComponent],
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        {
          provide: AuthService,
          useValue: {
            hasFeature: (f: string) => f === 'ndr' || f === 'siem' || f === 'edr',
          },
        },
        {
          provide: Api,
          useValue: {
            getNdrSeverity: () => of({ critical: 4, high: 8, medium: 12, low: 2 }),
          },
        },
        {
          provide: ChartDataService,
          useValue: {
            start: () => {},
            retry: () => {},
            stats$: of({
              events_total: 1000,
              hits_total: 25,
              events_1h: 120,
              hits_1h: 3,
              agent_z_events: 700,
              agent_s_events: 300,
            }),
            chart$: of({
              labels: ['10:00', '10:05', '10:10'],
              data: [100, 150, 200],
              critical: [1, 2, 4],
              high: [2, 3, 4],
              medium: [5, 6, 7],
              low: [1, 1, 2],
            }),
          },
        },
        {
          provide: SiemOverviewService,
          useValue: {
            ensureLoaded: () => {},
            refresh: () => {},
            stats: () => ({
              total_events: 5000,
              total_alerts: 50,
              critical_alerts: 5,
              high_alerts: 15,
              medium_alerts: 20,
              low_alerts: 10,
              active_agents: 12,
              total_agents: 14,
            }),
            rules: () => new Array(120),
          },
        },
        {
          provide: EdrOverviewService,
          useValue: {
            ensureLoaded: () => {},
            refresh: () => {},
            agents: () => [{}, {}, {}],
            onlineAgents: () => 2,
            vulnTotal: () => 40,
            criticalVulns: () => 6,
            fimTotal: () => 18,
            activeResponses: () => [{}, {}],
          },
        },
      ],
    });
    service = TestBed.inject(OverviewMetricService);
    service.ensureLoaded();
  });

  it('exposes metrics across NDR, SIEM, and EDR and resolves live values', () => {
    const services = new Set(service.availableMetrics().map((m) => m.service));
    expect(services.has('siem')).toBe(true);
    expect(services.has('ndr')).toBe(true);
    expect(services.has('edr')).toBe(true);

    expect(service.getMetricValue('siem.total_events')).toBe(5000);
    expect(service.getMetricValue('siem.total_alerts')).toBe(50);
    expect(service.getMetricValue('ndr.sentry_events')).toBe(700);
    expect(service.getMetricValue('ndr.scout_events')).toBe(300);
    expect(service.getMetricValue('edr.critical_vulns')).toBe(6);
  });

  it('renders Bar, Pie (with ratio), and Line charts in CustomChartWidgetComponent', () => {
    const fixture = TestBed.createComponent(CustomChartWidgetComponent);

    // Pie subset mode: 50 alerts / 5000 events = 1.00% ratio
    fixture.componentRef.setInput('config', {
      title: 'Alerts vs Log Events',
      chartType: 'pie',
      primaryMetric: 'siem.total_events',
      secondaryMetric: 'siem.total_alerts',
      pieMode: 'subset',
      showRatioBadge: true,
    });
    fixture.detectChanges();
    const el: HTMLElement = fixture.nativeElement;
    expect(el.querySelector('.cc-ratio-pill')?.textContent).toContain('1.00%');
    expect(el.querySelector('svg')).toBeTruthy();

    // Bar mode
    fixture.componentRef.setInput('config', {
      title: 'Sentry vs Scout',
      chartType: 'bar',
      primaryMetric: 'ndr.sentry_events',
      secondaryMetric: 'ndr.scout_events',
      showRatioBadge: true,
    });
    fixture.detectChanges();
    expect(el.querySelectorAll('rect').length).toBe(2);

    // Line mode
    fixture.componentRef.setInput('config', {
      title: 'Events vs Critical',
      chartType: 'line',
      primaryMetric: 'ndr.total_events',
      secondaryMetric: 'ndr.critical_alerts',
      showRatioBadge: false,
    });
    fixture.detectChanges();
    expect(el.querySelectorAll('path').length).toBeGreaterThanOrEqual(2);
  });
});
