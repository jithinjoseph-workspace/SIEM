import { Component, input, output } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { of, EMPTY } from 'rxjs';
import { Dashboard } from './dashboard';
import { SiemWidgetComponent } from './widgets/siem-widget';
import { CyberThreatGlobeComponent } from '../../siem-classic/components/cyber-threat-globe/cyber-threat-globe.component';
import { Api } from '../../../services/api/api';
import { AuthService } from '../../../services/auth/auth';
import { ConfigService } from '../../../services/config/config.service';
import { Websocket } from '../../../services/websocket/websocket';
import { ChartDataService } from '../../../services/chart-data/chart-data';

@Component({
  selector: 'app-cyber-threat-globe',
  standalone: true,
  template: '<div class="mock-globe"></div>',
})
class MockCyberThreatGlobeComponent {
  agents = input<any[]>([]);
  alerts = input<any[]>([]);
  inspectAgent = output<any>();
}

describe('Dashboard (Unified CMS Overview)', () => {
  let component: Dashboard;
  let fixture: ComponentFixture<Dashboard>;

  beforeEach(async () => {
    localStorage.clear();
    await TestBed.configureTestingModule({
      imports: [Dashboard],
      providers: [
        provideRouter([]),
        provideHttpClient(),
        provideHttpClientTesting(),
        {
          provide: Api,
          useValue: {
            getDashboardStats: () => of({}),
            getNdrSeverity: () => of({ critical: 0, high: 0, medium: 0, low: 0 }),
            getNdrTopIps: () => of({ top_src_ips: [], top_dst_ips: [] }),
            getProtocols: () => of({ protocols: [] }),
            getThreatPredictions: () => of([]),
            getPredictionHistory: () => of([]),
            exportReport: () => {},
          },
        },
        {
          provide: AuthService,
          useValue: {
            hasFeature: (f: string) => f === 'ndr' || f === 'siem' || f === 'edr',
            hasPermission: () => true,
            getSensorIds: () => [],
            getUser: () => ({ username: 'analyst', tenant_id: 'default' }),
          },
        },
        {
          provide: ConfigService,
          useValue: {
            hasNdr: () => true,
            hasSiem: () => true,
            isLoaded: () => true,
          },
        },
        {
          provide: Websocket,
          useValue: {
            messages$: EMPTY,
            incidents$: EMPTY,
            alerts$: EMPTY,
            events$: EMPTY,
            telemetry$: EMPTY,
            hits$: EMPTY,
          },
        },
        {
          provide: ChartDataService,
          useValue: {
            start: () => {},
            isLoading$: of(false),
            hasError$: of(false),
            chart$: of({ labels: [], data: [], critical: [], high: [], medium: [], low: [] }),
            stats$: EMPTY,
            refresh: () => {},
          },
        },
      ],
    })
    .overrideComponent(SiemWidgetComponent, {
      remove: { imports: [CyberThreatGlobeComponent] },
      add: { imports: [MockCyberThreatGlobeComponent] },
    })
    .compileComponents();

    fixture = TestBed.createComponent(Dashboard);
    component = fixture.componentInstance;
    fixture.detectChanges();
  });

  it('should create and render CMS Settings button', () => {
    expect(component).toBeTruthy();
    const el: HTMLElement = fixture.nativeElement;
    expect(el.querySelector('.cms-settings-trigger')).toBeTruthy();
  });

  it('opens settings modal without entering edit mode until customize is triggered', () => {
    component.openSettings('templates');
    fixture.detectChanges();
    expect(component.showSettingsModal()).toBe(true);
    expect(component.layoutService.isEditMode()).toBe(false);
  });

  it('resizes widgets and commits changes immediately on saveLayoutChanges()', () => {
    component.layoutService.enterEditMode();
    const sec = component.layoutService.activeLayout().sections[0];
    const kpi = sec.widgets.find((w) => w.widgetKey === 'ndr.kpi-total-events')!;
    component.setQuickSize(sec.id, kpi, 6);
    component.saveLayoutChanges();

    expect(component.layoutService.isEditMode()).toBe(false);
    const savedKpi = component.layoutService.layout().sections[0].widgets.find((w) => w.instanceId === kpi.instanceId)!;
    expect(savedKpi.colSpan).toBe(6);
    expect(component.cmsNotice()).toContain('saved');
  });

  it('reorders widgets via drag-and-drop and step buttons', () => {
    component.layoutService.enterEditMode();
    const sec = component.layoutService.activeLayout().sections[0];
    const firstId = sec.widgets[0].instanceId;
    const secondId = sec.widgets[1].instanceId;

    const dragEv = { preventDefault: () => {}, stopPropagation: () => {}, dataTransfer: { effectAllowed: '', setData: () => {} } } as unknown as DragEvent;
    component.onWidgetDragStart(dragEv, sec.id, 0, firstId);
    component.onWidgetDropOnItem(dragEv, sec.id, 1);

    const afterDrop = component.layoutService.activeLayout().sections[0].widgets;
    expect(afterDrop[0].instanceId).toBe(secondId);
    expect(afterDrop[1].instanceId).toBe(firstId);

    component.moveWidgetStep(sec.id, 1, -1);
    const afterStep = component.layoutService.activeLayout().sections[0].widgets;
    expect(afterStep[0].instanceId).toBe(firstId);
  });

  it('renders border-edge resize handles in edit mode and resizes via pointer drag', () => {
    component.layoutService.enterEditMode();
    fixture.detectChanges();
    const el: HTMLElement = fixture.nativeElement;
    expect(el.querySelector('.cms-edge-resize.edge-right')).toBeTruthy();
    expect(el.querySelector('.cms-edge-resize.edge-bottom')).toBeTruthy();

    const sec = component.layoutService.activeLayout().sections[0];
    const kpi = sec.widgets.find((w) => w.widgetKey === 'ndr.kpi-total-events')!;
    const mockGrid = { getBoundingClientRect: () => ({ width: 1200 }) } as HTMLElement;
    const downEv = { preventDefault: () => {}, stopPropagation: () => {}, clientX: 0, clientY: 0 } as unknown as PointerEvent;

    component.startResize(downEv, sec.id, kpi, mockGrid, 'right');
    window.dispatchEvent(new MouseEvent('pointermove', { clientX: 300, clientY: 0 }));
    window.dispatchEvent(new MouseEvent('pointerup'));

    const resized = component.layoutService.activeLayout().sections[0].widgets.find((w) => w.instanceId === kpi.instanceId)!;
    expect(resized.colSpan).toBe(6);
  });
});
