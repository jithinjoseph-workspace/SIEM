import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { of } from 'rxjs';
import { Sessions } from './sessions';
import { Api } from '../../../services/api/api';
import { AuthService } from '../../../services/auth/auth';

describe('Active Sessions', () => {
  const session = (over: object) => ({
    username: 'ann', role: 'analyst', email: 'ann@example.com', device: 'Chrome / Windows', browser: 'Chrome 142', system: 'Windows 10 or 11',
    login_time: '1797000000', last_seen: 1797000300, expires_in: 11100, sign_ins_from_ip: 3, sign_ins_30d: 5, failed_30d: 1, last_failed: 1796990000,
    changes_30d: 2, last_change: null, location: null, computer: null, user_agent: 'Mozilla/5.0', ...over,
  });
  const ended: string[] = [];
  const saved: object[] = [];

  beforeEach(() => vi.stubGlobal('ResizeObserver', class { observe() {} disconnect() {} }));
  afterEach(() => vi.unstubAllGlobals());

  function page() {
    TestBed.configureTestingModule({
      imports: [Sessions],
      providers: [
        provideHttpClient(), provideHttpClientTesting(),
        { provide: AuthService, useValue: { getUser: () => ({ tenant_id: 't1' }) } },
        {
          provide: Api,
          useValue: {
            getActiveSessions: () => of({ sessions: [
              session({ jti: 'j1', current: true, ip: '192.168.1.20', sign_in_ip: '192.168.1.20', ip_kind: 'private', computer: 'PC-ANN' }),
              session({ jti: 'j2', ip: '8.8.8.8', sign_in_ip: '192.168.1.20', ip_kind: 'public',
                location: { country: 'United States', country_code: 'US', city: null, lat: 37.7, lon: -97.8, asn: 15169, org: 'Google LLC' } }),
            ] }),
            saveSiteLocation: (site: object) => { saved.push(site); return of({ site }); },
            forceLogoutSession: (_: string, jti: string) => { ended.push(jti); return of({ sessions_terminated: 1 }); },
          },
        },
      ],
    });
    const f = TestBed.createComponent(Sessions);
    f.detectChanges();
    return f;
  }

  it('shows every session with its details at once, and places only public addresses', () => {
    const f = page();
    const text = (f.nativeElement as HTMLElement).textContent!;
    for (const t of ['192.168.1.20 (local network)', 'PC-ANN', '8.8.8.8 (internet)', 'United States', 'Google LLC (AS15169)', 'Chrome 142 on Windows 10 or 11', 'ann@example.com', '3 h 5 min', 'This is you']) {
      expect(text).toContain(t);
    }
    expect(f.componentInstance.sessionPins().map(p => p.ip)).toEqual(['8.8.8.8']);
    f.destroy();
  });

  it('places local sessions by the time zone of a browser on the same network, without any setting', () => {
    const f = page();
    const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
    TestBed.inject(HttpTestingController).expectOne('/assets/timezones.json').flush({ [zone]: [25.3, 55.3, 'AE'] });
    const c = f.componentInstance;
    expect(c.sessionPins().map(p => [p.ip, p.lat, p.city])).toEqual([
      ['192.168.1.20', 25.3, 'United Arab Emirates (approximate, by time zone)'], ['8.8.8.8', 37.7, 'United States']]);
    (c as any).placeSessions([...c.activeSessions(), { ...c.activeSessions()[0], jti: 'j3', ip: '192.168.1.21' }]);
    expect(c.places().map(p => [p.label, p.count])).toEqual([['United Arab Emirates', 2], ['United States', 1]]);
    // an admin looking from the internet says nothing about where the local network is
    (c as any).placeSessions(c.activeSessions().map(s => ({ ...s, current: s.jti === 'j2' })));
    expect(c.sessionPins().map(p => p.ip)).toEqual(['8.8.8.8']);
    f.destroy();
  });

  it('places local sessions at the site once the admin has set it', () => {
    const f = page();
    const c = f.componentInstance;
    const el = f.nativeElement as HTMLElement;
    el.querySelector<HTMLButtonElement>('.soc-site-btn')!.click();
    c.saveSite(); // no name and no place yet
    expect(saved).toEqual([]);
    // the globe is 700 x 520 here: its centre is the point turned to the viewer
    (c as any).globeRot = [-55.3, -25.2, 0];
    const canvas = el.querySelector('canvas')!;
    const click = (x: number, y: number) => {
      canvas.dispatchEvent(new MouseEvent('mousedown', { clientX: x, clientY: y }));
      canvas.dispatchEvent(new MouseEvent('click', { clientX: x, clientY: y }));
    };
    click(5, 5); // beside the globe
    expect(c.siteDraft()).toBeNull();
    click(350, 260);
    expect(c.siteDraft()).toEqual({ lat: 25.2, lon: 55.3 });
    c.siteName.set('Dubai office');
    c.saveSite();
    expect(saved).toEqual([{ name: 'Dubai office', lat: 25.2, lon: 55.3 }]);
    expect(c.sessionPins().map(p => [p.ip, p.city])).toEqual([['192.168.1.20', 'Dubai office'], ['8.8.8.8', 'United States']]);
    f.destroy();
  });

  it('signs out one session after a confirmation, never the own one by this button', () => {
    const f = page();
    const el = f.nativeElement as HTMLElement;
    const buttons = el.querySelectorAll<HTMLButtonElement>('.soc-btn-signout-dev');
    expect(buttons.length).toBe(1);
    buttons[0].click();
    f.detectChanges();
    expect(ended).toEqual([]);
    el.querySelector<HTMLButtonElement>('.soc-btn-danger-sm')!.click();
    expect(ended).toEqual(['j2']);
    f.destroy();
  });
});
