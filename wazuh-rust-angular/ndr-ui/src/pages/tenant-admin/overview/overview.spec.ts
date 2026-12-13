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
            getStats: () => of({ events_total: 1200, events_1h: 360, hits_1h: 12 }),
            getSeverity: () => of({ critical: 0, high: 1, medium: 2, low: 3 }),
            getSensorEventCounts: () => of({ s1: 300 }),
            getSensorRecentIps: () => of({ s1: '10.0.0.5' }),
            getStatsTimeline: () => of([10, 20, 30, 40]),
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
    expect(component.ingestEvents1h()).toBe(360);
    expect(component.zeroTrustStatus()).toBe('DEGRADED'); // 1/2 active = 50% (< 60%)
  });

  it('navigates to Users & Sensors page for Add User and Manage Sensors actions', () => {
    const navSpy = vi.spyOn(router, 'navigate').mockResolvedValue(true);

    component.openAddUser();
    expect(navSpy).toHaveBeenCalledWith(['/tenant-admin/users'], { queryParams: { action: 'create' } });

    component.openManageSensors();
    expect(navSpy).toHaveBeenCalledWith(['/tenant-admin/users'], { queryParams: { tab: 'sensors' } });
  });
});
