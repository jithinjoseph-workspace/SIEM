import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { provideRouter } from '@angular/router';
import { Compliance } from './compliance';

describe('Compliance: an empty list is good news only when the data says so', () => {
  const start = () => {
    TestBed.configureTestingModule({ imports: [Compliance], providers: [provideRouter([]), provideHttpClient(), provideHttpClientTesting()] });
    const f = TestBed.createComponent(Compliance);
    f.detectChanges();
    const req = TestBed.inject(HttpTestingController).expectOne(r => r.url.endsWith('/api/v1/compliance'));
    return { req, text: () => { f.detectChanges(); return f.nativeElement.textContent as string; } };
  };
  const GOOD = 'No active remediations';
  const answer = (score_percent: number | null) => ({ frameworks: [{ name: 'PCI DSS', score_percent, requirements: [] }], remediations: [], evidence: [] });

  it('loading, then nothing to fix', () => {
    const { req, text } = start();
    expect(text()).toContain('Loading…');
    expect(text()).not.toContain(GOOD);
    req.flush(answer(100));
    expect(text()).toContain(GOOD);
  });

  it('the server does not answer', () => {
    const { req, text } = start();
    req.flush('', { status: 500, statusText: 'x' });
    expect(text()).toContain('could not be loaded');
    expect(text()).not.toContain(GOOD);
  });

  it('no agent checked yet', () => {
    const { req, text } = start();
    req.flush(answer(null));
    expect(text()).toContain('Not checked yet');
    expect(text()).not.toContain(GOOD);
  });
});
