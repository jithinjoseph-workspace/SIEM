import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { of } from 'rxjs';
import { Api } from '../../../services/api/api';
import { ThreatLandscape } from './threat-landscape';

describe('ThreatLandscape', () => {
  const make = (countries: object[], allTenants = false) => {
    vi.stubGlobal('ResizeObserver', class { observe() {} disconnect() {} });
    const api = {
      getThreatIntelMap: vi.fn((q = ''): any => of(q ? { q, total: 0, countries: [] } : { countries })),
      getThreatIntelAllTenants: vi.fn(() => of({ total_malicious_ips: 900 })),
      getThreatMapAllTenants: vi.fn(() => of({ countries: [] })),
    };
    TestBed.configureTestingModule({ imports: [ThreatLandscape], providers: [provideHttpClient(), provideHttpClientTesting(), { provide: Api, useValue: api }] });
    const f = TestBed.createComponent(ThreatLandscape);
    f.componentRef.setInput('allTenants', allTenants);
    if (allTenants) f.componentRef.setInput('orgs', []);
    f.detectChanges();
    return { api, f, p: f.componentInstance, text: () => f.nativeElement.textContent as string };
  };
  const RU = { country: 'Russia', code: 'RU', lat: 60, lon: 100, hit_count: 4, ip_count: 2, ips: ['45.1.1.1', '45.1.1.2'], ip_tags: ['AbuseIPDB', 'CINS Army'] };
  const US = { country: 'United States', code: 'US', lat: 38, lon: -97, hit_count: 1, ip_count: 1, ips: ['8.8.8.8'] };
  afterEach(() => vi.unstubAllGlobals());

  it('a tenant sees the feeds, and the figures of all tenants are never asked for', () => {
    const { api, f, p, text } = make([RU, US]);
    expect(text()).toContain('45.1.1.1');
    expect(p.totalThreatIps).toBe(3);
    expect(p.threatIntelItems.filter(i => i.country === 'Russia').map(i => [i.ip, i.feed])).toEqual([['45.1.1.1', 'AbuseIPDB'], ['45.1.1.2', 'CINS Army']]);
    expect(text()).not.toContain('Top Organizations');
    expect(f.nativeElement.querySelector('.ov-side-tab-toggle')).toBeNull();
    p.filterByCountry('Russia');
    expect(p.filteredThreatIntelItems.length).toBe(2);
    TestBed.resetTestingModule();
    const empty = make([]);
    expect(empty.text()).toContain('No threat intelligence feed has any IPs yet');
    for (const a of [api, empty.api]) {
      expect(a.getThreatIntelAllTenants).not.toHaveBeenCalled();
      expect(a.getThreatMapAllTenants).not.toHaveBeenCalled();
    }
  });
  it('a search looks through every listed IP, and Oman is not Romania', () => {
    vi.useFakeTimers();
    try {
      const RO = { country: 'Romania', code: 'RO', lat: 46, lon: 25, hit_count: 300, ip_count: 300, ips: ['5.2.1.1'], attacks: [{ tag: 'threatfox', count: 300 }] };
      const { api, f, p, text } = make([RO]);
      expect(text()).toContain('1 of 300 IPs');
      expect(p.relayHubs[0].attackCount).toBe(300);
      p.filterByCountry('Oman');
      expect(p.filteredThreatIntelItems).toEqual([]);
      vi.advanceTimersByTime(300);
      expect(text()).toContain('None of the 300 listed IPs matches "Oman"');
      api.getThreatIntelMap.mockImplementation((q = '') => of({ q, total: 900, countries: [{ ...RO, ips: ['5.2.9.9'] }] }));
      p.filterByIp('5.2.9.9');
      vi.advanceTimersByTime(300);
      expect(p.filteredThreatIntelItems.map(i => [i.ip, i.feed])).toEqual([['5.2.9.9', 'ThreatFox']]);
      expect(text()).toContain('1 of 900 IPs');
      f.destroy();
    } finally { vi.useRealTimers(); }
  });
  it('an open page takes over what the feeds changed', () => {
    vi.useFakeTimers();
    try {
      const { api, f, p } = make([RU]);
      const before = p.threatIntelItems;
      vi.advanceTimersByTime(5 * 60_000);
      expect(p.threatIntelItems).toBe(before);
      api.getThreatIntelMap.mockImplementation(() => of({ countries: [RU, US] }));
      vi.advanceTimersByTime(5 * 60_000);
      expect(p.listedTotal).toBe(3);
      f.destroy();
    } finally { vi.useRealTimers(); }
  });
  it('the lines end where the signed-in person is, and nowhere when that is unknown', () => {
    const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
    for (const [zones, home, turn] of [
      [{ [zone]: [24, 58, 'OM'] }, [58, 24], [-58, -18, 0]],
      [{}, null, [-20, -15, 0]],
    ] as const) {
      TestBed.resetTestingModule();
      const p = make([RU]).p as any;
      TestBed.inject(HttpTestingController).expectOne('/assets/timezones.json').flush(zones);
      expect(p.home).toEqual(home);
      expect(p.homeRotation()).toEqual(turn);
    }
  });
  it('the super admin has the platform figures and the tenants tab', () => {
    const { api, f, p } = make([], true);
    expect(p.totalThreatIps).toBe(900);
    expect(api.getThreatMapAllTenants).toHaveBeenCalled();
    expect(f.nativeElement.querySelector('.ov-side-tab-toggle')).not.toBeNull();
  });
});
