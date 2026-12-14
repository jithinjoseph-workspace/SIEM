import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { provideHttpClient } from '@angular/common/http';
import { BehaviorSubject, of, Subject } from 'rxjs';
import { vi } from 'vitest';
import { SiemConsole } from './siem-console';
import { SiemService } from './core/services/siem.service';
import { Alert } from './core/models/siem.models';

const alert = (id: string, level = 8, partial = true): Alert => ({
  id, timestamp: '2026-12-14T06:47:27Z', location: 'x', full_log: 'start', partial, decoded: {},
  agent: { id: '1', name: 'PC', ip: '' }, rule: { id: 1, level, description: id, groups: [] },
}) as unknown as Alert;

describe('SiemConsole: what it asks the server for', () => {
  let asked: string[];
  let live: Subject<Alert>;
  let details: Subject<Alert>;
  let online: BehaviorSubject<boolean>;

  const open = async (tab: string) => {
    asked = []; live = new Subject(); details = new Subject(); online = new BehaviorSubject(true);
    const ask = <T>(name: string, v: T) => { asked.push(name); return of(v); };
    const siem = {
      getStats: () => ask('stats', {}), getAgents: () => ask('agents', []), getRules: () => ask('rules', []), getRawEvents: () => ask('events', []),
      getAlerts: (_: number, min: number, max: number, q: string) => ask(`alerts ${min}-${max} ${q}`.trim(), [alert('a')]),
      getAlert: (a: Alert) => { asked.push(`alert ${a.id}`); return details; },
      analyzeEvent: (r: { message: string }) => ask(`ai ${r.message}`, {}),
      getAlertStream: () => live, getConnectionStatus: () => online,
    };
    TestBed.configureTestingModule({ imports: [SiemConsole], providers: [provideRouter([]), provideHttpClient(), provideHttpClientTesting(), { provide: SiemService, useValue: siem }] });
    await TestBed.compileComponents();
    vi.useFakeTimers();
    const f = TestBed.createComponent(SiemConsole);
    f.componentRef.setInput('tab', tab);
    f.detectChanges();
    return f;
  };
  const since = () => asked.splice(0);

  afterEach(() => { vi.useRealTimers(); });

  it('reads only what the open tab shows', async () => {
    await open('alerts');
    expect(since()).toEqual(['alerts 5-255', 'agents']);
    live.next(alert('b'));
    vi.advanceTimersByTime(59_000);
    expect(since()).toEqual([]);
    vi.advanceTimersByTime(2_000);
    expect(since()).toEqual(['alerts 5-255', 'agents']);
  });

  it('reads the raw events only on their tab, and not while paused', async () => {
    const p = (await open('telemetry')).componentInstance;
    expect(since()).toEqual(['events']);
    vi.advanceTimersByTime(8_500);
    expect(since()).toEqual(['events', 'events']);
    p.autoRefreshTelemetry.set(false);
    vi.advanceTimersByTime(120_000);
    expect(since()).toEqual([]);
  });

  it('searches on the server once the typing stops, within the chosen severity', async () => {
    const p = (await open('alerts')).componentInstance;
    p.setSeverity('high');
    since();
    p.searchAlerts('va');
    p.searchAlerts('vault');
    expect(since()).toEqual([]);
    vi.advanceTimersByTime(400);
    expect(since()).toEqual(['alerts 8-11 vault']);
    live.next(alert('live'));
    expect(p.alerts().map((a) => a.id)).toEqual(['a']);
  });

  it('reads the whole alert when it is opened, once, also for the analysis', async () => {
    const p = (await open('alerts')).componentInstance;
    since();
    p.triggerAiAnalyzeForAlert(alert('a'));
    expect(since()).toEqual(['alert a']);
    expect(p.detailsState()).toBe('loading');
    details.next({ ...alert('a', 8, false), full_log: 'the whole log' });
    expect(p.selectedAlert()!.full_log).toBe('the whole log');
    expect(since()).toEqual(['ai the whole log']);
    expect(p.detailsState()).toBe('idle');
  });

  it('a late answer does not replace the alert opened since', async () => {
    const p = (await open('alerts')).componentInstance;
    p.openAlertDetails(alert('a'));
    const first = details;
    details = new Subject();
    p.openAlertDetails(alert('b'));
    first.next(alert('a', 8, false));
    expect(p.selectedAlert()!.id).toBe('b');
  });

  it('reads the alerts missed while the live connection was down', async () => {
    await open('alerts');
    since();
    online.next(false);
    online.next(true);
    expect(since()).toEqual(['alerts 5-255']);
  });
});
