import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { Api } from './api';
import { AuthService } from '../auth/auth';

describe('Blocks and isolations of both servers', () => {
  let http: HttpTestingController;
  const api = (features: string[]) => {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting(),
        { provide: AuthService, useValue: { hasFeature: (f: string) => features.includes(f), hasPermission: () => true } }],
    });
    http = TestBed.inject(HttpTestingController);
    return TestBed.inject(Api);
  };

  it('joins the lists, marks who holds each item, and keeps one list when the other server fails', () => {
    const a = api(['ndr', 'soar']);
    let got: any;
    a.listIsolations().subscribe(r => (got = r));
    http.expectOne('/api/isolations').flush({ data: [{ id: 's', created_at: '2026-12-14T10:00:00Z' }] });
    http.expectOne('/api/ndr/isolations').flush({ data: [{ id: 'n', created_at: '2026-12-14T11:00:00Z' }] });
    expect(got.data.map((i: any) => [i.id, i.server])).toEqual([['n', 'ndr'], ['s', 'siem']]);
    expect(got.failed).toBe(false);

    a.listIsolations().subscribe(r => (got = r));
    http.expectOne('/api/isolations').flush({ data: [{ id: 's', created_at: '' }] });
    http.expectOne('/api/ndr/isolations').flush('', { status: 502, statusText: 'x' });
    expect(got.data.length).toBe(1);
    expect(got.failed).toBe(true);
  });

  it('asks only the NDR engine for an NDR client, and lifts where the item is held', () => {
    const a = api(['ndr']);
    a.listIsolations().subscribe();
    http.expectOne('/api/ndr/isolations').flush({ data: [] });
    a.isolateDevice({ target_ip: '10.0.0.5', enforcement: 'arp' }).subscribe();
    http.expectOne('/api/ndr/isolate');
    a.isolateDevice({ target_ip: '10.0.0.5', enforcement: 'unifi' }).subscribe();
    http.expectOne('/api/isolate');
    a.unisolateDevice({ id: 'n', server: 'ndr' }).subscribe();
    http.expectOne('/api/ndr/unisolate');
    a.unisolateDevice({ id: 's', server: 'siem' }).subscribe();
    http.expectOne('/api/unisolate');
    http.verify();
  });
});
