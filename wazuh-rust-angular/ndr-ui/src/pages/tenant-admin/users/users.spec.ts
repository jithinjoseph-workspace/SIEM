import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { of, EMPTY } from 'rxjs';
import { UsersSection } from './users';
import { Api } from '../../../services/api/api';
import { AuthService } from '../../../services/auth/auth';
import { TenantStatusService } from '../../../services/tenant-status/tenant-status';

describe('UsersSection (Identity & Access Studio)', () => {
  let component: UsersSection;
  let fixture: ComponentFixture<UsersSection>;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [UsersSection],
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        {
          provide: Api,
          useValue: {
            getUsers: () => of({
              users: [
                { id: 'u1', username: 'alice', role: 'analyst', tenant_id: 't1', permissions: ['dashboard', 'siem-alerts'] },
              ],
            }),
            getStats: () => of({}),
            getSeverity: () => of({}),
            getSensorEventCounts: () => of({}),
            getSensorRecentIps: () => of({}),
            getStatsTimeline: () => of([]),
            getSensorAssignments: () => of([]),
            getActiveSessions: () => of([]),
            checkUsernameAvailability: () => of({ available: true }),
          },
        },
        {
          provide: AuthService,
          useValue: {
            getUser: () => ({ username: 'admin', tenant_id: 't1' }),
            getTenantFeatures: () => ['ndr', 'siem', 'edr', 'ai', 'soar', 'threat_intel'],
            hasFeature: () => true,
            hasPermission: () => true,
          },
        },
        {
          provide: TenantStatusService,
          useValue: {
            sensorKeys: () => [],
            sensorKeysLoaded: () => true,
            startPolling: () => {},
            status$: EMPTY,
          },
        },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(UsersSection);
    component = fixture.componentInstance;
    component.tenantFeatures = ['ndr', 'siem', 'edr', 'ai', 'soar', 'threat_intel'];
    fixture.detectChanges();
  });

  it('positions ai-activity in OVERVIEW & SHARED and omits setup / siem-sources / SIEM agents', () => {
    const cats = component.permissionCategories();
    const shared = cats.find(c => c.id === 'shared')!;
    const ndr = cats.find(c => c.id === 'ndr')!;
    const siem = cats.find(c => c.id === 'siem')!;
    const edr = cats.find(c => c.id === 'edr')!;

    expect(shared.options.map(o => o.key)).toContain('ai-activity');
    expect(ndr.options.map(o => o.key)).not.toContain('setup');
    expect(siem.options.map(o => o.key)).not.toContain('siem-sources');
    expect(siem.options.map(o => o.key)).toContain('siem-collectors');
    expect(edr.options.map(o => o.key)).not.toContain('siem-collectors');
    expect(siem.options.map(o => o.key)).not.toContain('siem-agents');
    expect(siem.options.map(o => o.key)).not.toContain('siem-agent-deploy');

    // EDR labels must use EDR terminology, never "SIEM"
    expect(edr.options.every(o => !o.label.toLowerCase().includes('siem'))).toBe(true);
  });

  it('filters permission cards by sub-page name such as Risk Fabric', () => {
    component.permSearch.set('Risk Fabric');
    const filtered = component.filteredPermissionCategories();
    expect(filtered.length).toBe(1);
    expect(filtered[0].id).toBe('edr');
    expect(filtered[0].options[0].key).toBe('siem-agents');
  });

  it('toggles XDR access, suite master switches, and clones permissions from user', () => {
    component.openCreateForm();
    component.clearAllPermissions();
    expect(component.visibleEnabledCount()).toBe(0);
    expect(component.isXdrUnlocked()).toBe(false);

    component.toggleXdrAccess();
    expect(component.isXdrUnlocked()).toBe(true);

    component.togglePermission('edr');
    expect(component.isUnlockedBySuite('edr', 'siem-vulnerabilities')).toBe(true);

    component.clonePermissionsFromUser('u1');
    expect(component.hasPermission('dashboard')).toBe(true);
    expect(component.hasPermission('siem-alerts')).toBe(true);
  });

  it('generates a password with every kind of character, from secure random numbers', () => {
    const spy = vi.spyOn(Math, 'random');
    component.generateTempPassword();
    const a = component.userForm.password;
    expect(a.length).toBe(14);
    for (const kind of [/[A-Z]/, /[a-z]/, /[0-9]/, /[!@#$%^&*]/]) expect(a).toMatch(kind);
    component.generateTempPassword();
    expect(component.userForm.password).not.toBe(a);
    expect(spy).not.toHaveBeenCalled();
    spy.mockRestore();
  });

  it('enforces strict username and email validation', () => {
    component.openCreateForm();

    // Valid email & valid username
    component.userForm.username = 'analyst.john@company.com';
    expect(component.usernameError).toBe('');

    component.userForm.username = 'analyst_john';
    expect(component.usernameError).toBe('');

    // Rejects weak/garbage 4-char inputs, numbers-only, trailing punctuation, consecutive dots, bad emails
    for (const invalid of ['abc', '1234', '....', 'a123', 'john.', 'john..doe', 'john doe', 'bad@', 'bad@domain']) {
      component.userForm.username = invalid;
      expect(component.usernameError).not.toBe('');
    }
  });
});
