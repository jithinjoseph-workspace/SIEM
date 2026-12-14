import { TestBed } from '@angular/core/testing';

import { AuthService, EDR_PERMISSIONS } from './auth';

describe('AuthService', () => {
  let service: AuthService;

  beforeEach(() => {
    TestBed.configureTestingModule({});
    service = TestBed.inject(AuthService);
  });

  it('should be created', () => {
    expect(service).toBeTruthy();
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
});
