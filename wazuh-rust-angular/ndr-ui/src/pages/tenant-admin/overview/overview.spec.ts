import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { provideRouter, Router } from '@angular/router';
import { of, EMPTY } from 'rxjs';
import { TenantOverview } from './overview';
import { Api } from '../../../services/api/api';
import { AuthService } from '../../../services/auth/auth';
import { TenantStatusService } from '../../../services/tenant-status/tenant-status';

describe('TenantOverview', () => {
  let component: TenantOverview;
  let fixture: ComponentFixture<TenantOverview>;
  let router: Router;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [TenantOverview],
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([]),
        {
          provide: Api,
          useValue: {
            getUsers: () => of({
              users: [
                { id: 'u1', username: 'alice', role: 'analyst', tenant_id: 't1', active: true, permissions: ['dashboard', 'alerts'] },
                { id: 'u2', username: 'bob', role: 'senior_analyst', tenant_id: 't1', active: false, permissions: ['siem-alerts'] },
              ],
            }),
            getStats: () => of({ total_events: 1000 }),
            getIngest: () => of({ siem: Array(60).fill(60), edr: Array(60).fill(120), alerts_1h: 10 }),
            getNdrStats: () => of({ events_total: 200, events_1h: 3600, hits_1h: 2 }),
            getNdrStatsTimeline: () => of(Array(60).fill(60)),
            getSeverity: () => of({ critical: 0, high: 1, medium: 2, low: 3 }),
            getNdrHitsTimeline: () => of({ buckets: [{ critical: 0, high: 0, medium: 3, low: 0 }, { critical: 0, high: 0, medium: 1, low: 0 }] }),
            getSensorEventCounts: () => of({ s1: 300 }),
            getSensorRecentIps: () => of({ s1: '10.0.0.5' }),
            getSensorAssignments: () => of({ assignments: [] }),
            getActiveSessions: () => of({ sessions: [] }),
          },
        },
        {
          provide: AuthService,
          useValue: {
            getUser: () => ({ username: 'admin', tenant_id: 't1' }),
            getTenantFeatures: () => ['ndr', 'siem', 'edr'],
          },
        },
        {
          provide: TenantStatusService,
          useValue: {
            sensorKeys: () => [
              { id: 'k1', name: 'ProVigil Scout', key_prefix: 's1', tenant_id: 't1', active: true },
            ],
            sensorKeysLoaded: () => true,
            startPolling: () => {},
            status$: EMPTY,
          },
        },
      ],
    }).compileComponents();

    router = TestBed.inject(Router);
    fixture = TestBed.createComponent(TenantOverview);
    component = fixture.componentInstance;
    component.tenantFeatures = ['ndr', 'siem', 'edr'];
    fixture.detectChanges();
  });

  it('computes real tenant posture, counts, and telemetry metrics', () => {
    expect(component.users().length).toBe(2);
    expect(component.activeUsers()).toBe(1);
    expect(component.suspendedUsers()).toBe(1);
    expect(component.onlineSensorCount()).toBe(1);
    expect(component.ingestEventsTotal()).toBe(1200);
    expect(component.ingestHits1h()).toBe(12);
    expect(component.zeroTrustStatus()).toBe('DEGRADED'); // 1/2 active = 50% (< 60%)
  });

  it('counts the network alerts with the SIEM ones', () => {
    fixture.componentInstance.loadIngestStats();
    expect(fixture.componentInstance.mediumThreats()).toBe(6);
  });

  it('adds up the event rate of the assigned modules only', () => {
    expect(component.currentThroughputEps()).toBe('4.0 EPS');
    expect(component.ingestRates()).toEqual([{ name: 'NDR', eps: '1.0 EPS' }, { name: 'SIEM', eps: '1.0 EPS' }, { name: 'EDR', eps: '2.0 EPS' }]);
    expect(component.streamStatus()).toBe('INGESTING');

    component.tenantFeatures = ['ndr'];
    component.loadIngestStats();
    expect(component.currentThroughputEps()).toBe('1.0 EPS');
    expect(component.ingestRates()).toEqual([{ name: 'NDR', eps: '1.0 EPS' }]);
    expect(component.ingestEventsTotal()).toBe(200);

    component.ingestPerMinute.set({ ndr: null });
    expect(component.ingestRates()[0].eps).toBe('No data');
    expect(component.streamStatus()).toBe('PARTLY UNAVAILABLE');
  });

  it('navigates to Users & Sensors page for Add User and Manage Sensors actions', () => {
    const navSpy = vi.spyOn(router, 'navigate').mockResolvedValue(true);

    component.openAddUser();
    expect(navSpy).toHaveBeenCalledWith(['/tenant-admin/users'], { queryParams: { action: 'create' } });

    component.openManageSensors();
    expect(navSpy).toHaveBeenCalledWith(['/tenant-admin/users'], { queryParams: { tab: 'sensors' } });
  });
});
