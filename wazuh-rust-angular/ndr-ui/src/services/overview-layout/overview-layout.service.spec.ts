import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { AuthService } from '../auth/auth';
import {
  OVERVIEW_TEMPLATES,
  OverviewLayoutService,
  createTemplateLayout,
} from './overview-layout.service';

class MockAuthService {
  features = new Set<string>(['ndr', 'siem', 'edr']);
  permissions = new Set<string>(['dashboard', 'siem-dashboard']);
  user: any = { username: 'analyst1', tenant_id: 'tenant-alpha' };

  hasFeature(f: string): boolean {
    return this.features.has(f);
  }
  hasPermission(p: string): boolean {
    return this.permissions.has(p);
  }
  getUser(): any {
    return this.user;
  }
}

describe('OverviewLayoutService', () => {
  let service: OverviewLayoutService;
  let authMock: MockAuthService;

  beforeEach(() => {
    localStorage.clear();
    authMock = new MockAuthService();
    TestBed.configureTestingModule({
      providers: [
        OverviewLayoutService,
        { provide: AuthService, useValue: authMock },
      ],
    });
    service = TestBed.inject(OverviewLayoutService);
  });

  it('recommends ndr-siem-edr when all 3 services are licensed', () => {
    expect(service.getRecommendedTemplateId()).toBe('ndr-siem-edr');
    expect(service.layout().sections.map((s) => s.service)).toEqual(['ndr', 'siem', 'edr']);
  });

  it('recommends single-service template accurately for NDR-only, SIEM-only, and EDR-only', () => {
    authMock.features = new Set(['ndr']);
    expect(service.getRecommendedTemplateId()).toBe('ndr-only');

    authMock.features = new Set(['siem']);
    expect(service.getRecommendedTemplateId()).toBe('siem-only');

    authMock.features = new Set(['edr']);
    expect(service.getRecommendedTemplateId()).toBe('edr-only');
  });

  it('supports all 7 single and combined templates', () => {
    expect(OVERVIEW_TEMPLATES.filter((t) => t.category === 'single').length).toBe(3);
    expect(OVERVIEW_TEMPLATES.filter((t) => t.category === 'combined').length).toBe(4);
    const ndrSiem = createTemplateLayout('ndr-siem');
    expect(ndrSiem.sections.map((s) => s.service)).toEqual(['ndr', 'siem']);
  });

  it('keeps edits in draft until saveDraft() is called, then persists immediately', () => {
    const initialCount = service.layout().sections[0].widgets.length;
    service.enterEditMode();
    expect(service.isEditMode()).toBe(true);

    const firstWidget = service.activeLayout().sections[0].widgets[0];
    service.removeWidget(service.activeLayout().sections[0].id, firstWidget.instanceId);

    // Draft updated, saved layout untouched
    expect(service.activeLayout().sections[0].widgets.length).toBe(initialCount - 1);
    expect(service.layout().sections[0].widgets.length).toBe(initialCount);

    service.saveDraft();
    expect(service.isEditMode()).toBe(false);
    expect(service.layout().sections[0].widgets.length).toBe(initialCount - 1);

    // Persisted in localStorage
    service.reloadForCurrentUser();
    expect(service.layout().sections[0].widgets.length).toBe(initialCount - 1);
  });

  it('discards draft edits cleanly without mutating saved layout', () => {
    const secId = service.layout().sections[0].id;
    service.enterEditMode();
    service.removeSection(secId);
    expect(service.activeLayout().sections[0].visible).toBe(false);

    service.discardDraft();
    expect(service.isEditMode()).toBe(false);
    expect(service.layout().sections[0].visible).toBe(true);
  });

  it('clamps widget colSpan and rowSpan to registry constraints on resize', () => {
    const sec = service.layout().sections[0];
    const kpi = sec.widgets.find((w) => w.widgetKey === 'ndr.kpi-total-events')!;
    service.enterEditMode();
    service.resizeWidget(sec.id, kpi.instanceId, 12, 3);
    const updated = service.activeLayout().sections[0].widgets.find((w) => w.instanceId === kpi.instanceId)!;
    expect(updated.colSpan).toBe(6); // maxColSpan for KPI is 6
    expect(updated.rowSpan).toBe(3);
  });

  it('adds custom query widgets and reorders widgets inside a section', () => {
    const sec = service.layout().sections[0];
    service.enterEditMode();
    const beforeLen = sec.widgets.length;

    service.addWidget(sec.id, 'custom.query', {
      title: 'Top Blocked IPs',
      kind: 'top',
      source: 'alerts',
      field: 'src_ip',
      hours: 24,
      filter_field: '',
      filter_value: '',
      min_level: 7,
    });
    const afterAdd = service.activeLayout().sections[0].widgets;
    expect(afterAdd.length).toBe(beforeLen + 1);
    const added = afterAdd[afterAdd.length - 1];
    expect(added.widgetKey).toBe('custom.query');
    expect(added.customQueryConfig?.title).toBe('Top Blocked IPs');

    service.reorderWidgets(sec.id, afterAdd.length - 1, 0);
    expect(service.activeLayout().sections[0].widgets[0].instanceId).toBe(added.instanceId);
  });

  it('adds and persists custom comparison charts (custom.chart)', () => {
    const sec = service.layout().sections[0];
    service.enterEditMode();
    service.addWidget(sec.id, 'custom.chart', undefined, {
      title: 'Triggered Alerts vs Log Events',
      chartType: 'pie',
      primaryMetric: 'siem.total_events',
      secondaryMetric: 'siem.total_alerts',
      pieMode: 'subset',
      showRatioBadge: true,
    });
    service.saveDraft();

    const saved = service.layout().sections[0].widgets.find((w) => w.widgetKey === 'custom.chart');
    expect(saved).toBeTruthy();
    expect(saved?.chartConfig?.chartType).toBe('pie');
    expect(saved?.chartConfig?.primaryMetric).toBe('siem.total_events');
    expect(saved?.chartConfig?.secondaryMetric).toBe('siem.total_alerts');
  });

  it('syncs layout with /api/v1/overview-layout for SIEM/EDR and /api/ndr/overview-layout for NDR-only', () => {
    TestBed.resetTestingModule();
    localStorage.clear();
    const mockAuth = new MockAuthService();
    TestBed.configureTestingModule({
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        OverviewLayoutService,
        { provide: AuthService, useValue: mockAuth },
      ],
    });

    const httpMock = TestBed.inject(HttpTestingController);
    const svc = TestBed.inject(OverviewLayoutService);

    const getReq = httpMock.expectOne('/api/v1/overview-layout');
    expect(getReq.request.method).toBe('GET');
    const serverLayout = createTemplateLayout('ndr-siem');
    serverLayout.sections[0].title = 'Cloud Synced NDR';
    getReq.flush({ status: 'ok', layout: serverLayout });
    expect(svc.layout().sections[0].title).toBe('Cloud Synced NDR');

    svc.enterEditMode();
    svc.saveDraft();
    const putReq = httpMock.expectOne('/api/v1/overview-layout');
    expect(putReq.request.method).toBe('PUT');
    putReq.flush({ status: 'ok' });

    // NDR-only tenant uses /api/ndr/overview-layout
    mockAuth.features = new Set(['ndr']);
    svc.reloadForCurrentUser();
    const ndrGet = httpMock.expectOne('/api/ndr/overview-layout');
    expect(ndrGet.request.method).toBe('GET');
    ndrGet.flush({ status: 'ok', layout: null });

    httpMock.verify();
  });
});
