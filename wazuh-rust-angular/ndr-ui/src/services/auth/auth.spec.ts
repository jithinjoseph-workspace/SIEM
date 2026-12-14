import { TestBed } from '@angular/core/testing';

import { AuthService, EDR_PERMISSIONS } from './auth';
import { levelOf, parsePermissions } from './permissions';

describe('AuthService', () => {
  let service: AuthService;

  beforeEach(() => {
    TestBed.configureTestingModule({});
    service = TestBed.inject(AuthService);
  });

  it('should be created', () => {
    expect(service).toBeTruthy();
  });

  it('opens nothing for a client without modules', () => {
    for (const features of [[], undefined]) {
      vi.spyOn(service, 'getUser').mockReturnValue({ role: 'tenant_admin', permissions: ['all'], features } as any);
      for (const m of ['ndr', 'siem', 'edr', 'soar', 'threat_intel', 'ueba', 'ai']) expect(service.hasFeature(m), m).toBe(false);
      expect(service.getTenantFeatures()).toEqual([]);
    }
  });

  it('keeps SIEM and EDR pages apart', () => {
    const as = (permissions: string[], features: string[]) =>
      vi.spyOn(service, 'getUser').mockReturnValue({ role: 'analyst', permissions, features } as any);
    as(['siem'], ['siem', 'edr']);
    expect(service.hasPermission('siem-collectors')).toBe(true);
    for (const p of EDR_PERMISSIONS) expect(service.hasPermission(p), p).toBe(false);
    as(['edr'], ['siem', 'edr']);
    expect(service.hasPermission('siem-agents')).toBe(true);
    expect(service.hasPermission('siem-agent-deploy'), 'granted on its own').toBe(false);
    for (const p of ['siem-collectors', 'siem-alerts', 'siem-logs']) expect(service.hasPermission(p), p).toBe(false);
    // given by name, but the client has no EDR licence
    as(['siem-agents', 'siem-collectors'], ['siem']);
    expect(service.canOpen('/analyst/agents')).toBe(false);
    expect(service.canOpen('/analyst/siem-collectors')).toBe(true);
    expect(service.getDefaultRoute()).toBe('/analyst/siem-collectors');
    // UEBA is its own module: not in the SIEM suite, and needs its licence
    as(['siem'], ['siem', 'ueba']);
    expect(service.hasPermission('ueba')).toBe(false);
    as(['ueba'], ['soar']);
    expect(service.canOpen('/analyst/siem-identity')).toBe(false);
    expect(service.getDefaultRoute(), 'nothing to open').toBe('/analyst/settings');
    as(['ueba'], ['ueba']);
    expect(service.canOpen('/analyst/siem-identity?user=x')).toBe(true);
    expect(service.getDefaultRoute(), 'UEBA alone opens its own page').toBe('/analyst/siem-identity');
  });

  it('follows the level of a permission, as the servers do', () => {
    const as = (role: string, permissions: string[]) =>
      vi.spyOn(service, 'getUser').mockReturnValue({ role, permissions, features: ['ndr', 'siem', 'soar'] } as any);
    as('analyst', ['siem-alerts:work', 'siem-mitre:view', 'soar']);
    expect(service.hasPermission('siem-alerts', 'work')).toBe(true);
    expect(service.hasPermission('siem-alerts', 'full')).toBe(false);
    expect(service.hasPermission('siem-alerts|soar', 'full'), 'the higher of the two').toBe(true);
    expect(service.level('soar'), 'a user from before levels keeps everything').toBe('full');
    expect(service.pageLevel('/analyst/mitre')).toBe('view');
    expect(service.canOpen('/analyst/mitre')).toBe(true);
    expect(service.canOpen('/analyst/redswarm'), 'a page that only changes things').toBe(false);
    expect(service.canOpen('/analyst/siem-investigate')).toBe(true);
    as('viewer', ['siem-alerts', 'soar', 'all']);
    expect(service.level('soar'), 'a viewer only looks').toBe('view');
    expect(service.canOpen('/analyst/siem-investigate')).toBe(false);
    as('tenant_admin', []);
    expect(service.hasPermission('rules', 'full')).toBe(true);
    expect(levelOf(['alerts:fulll'], 'alerts')).toBe('view');
    expect(parsePermissions('network:view, alerts ,')).toEqual(['network-map:view', 'alerts']);
  });
});
