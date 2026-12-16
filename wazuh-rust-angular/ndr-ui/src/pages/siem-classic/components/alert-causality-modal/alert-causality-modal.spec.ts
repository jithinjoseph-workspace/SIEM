import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { AlertCausalityModalComponent } from './alert-causality-modal';

describe('AlertCausalityModal', () => {
  it('shows the loading picture until the alert and its tree are read, then the graph', () => {
    TestBed.configureTestingModule({ imports: [AlertCausalityModalComponent], providers: [provideRouter([])] });
    const f = TestBed.createComponent(AlertCausalityModalComponent);
    const el: HTMLElement = f.nativeElement;
    const show = (details: string, tree: string) => {
      f.componentRef.setInput('detailsState', details);
      f.componentRef.setInput('processTreeState', tree);
      f.detectChanges();
      return { loading: !!el.querySelector('.graph-loading'), nodes: el.querySelectorAll('.causality-node').length, text: el.textContent! };
    };
    f.componentRef.setInput('alert', {
      id: 'a', timestamp: '2026-12-14T06:47:27Z', location: 'x', full_log: 'l', decoded: {}, agent: { id: '1', name: 'PC', ip: '' }, rule: { id: 1, level: 5, description: 'd', groups: [] },
    });
    expect(show('loading', 'loading')).toMatchObject({ loading: true, nodes: 0 });
    expect(show('idle', 'loading').text).toContain('Building the process tree');
    expect(show('idle', 'idle')).toMatchObject({ loading: false, nodes: 2 });
    expect(show('error', 'error')).toMatchObject({ loading: false, nodes: 2 });
  });
  it('keeps the divider within the popup, and where it was put', () => {
    localStorage.clear();
    TestBed.configureTestingModule({ imports: [AlertCausalityModalComponent], providers: [provideRouter([])] });
    const p = TestBed.createComponent(AlertCausalityModalComponent).componentInstance;
    expect(p.split()).toBe(50);
    p.setSplit(95);
    expect(p.split()).toBe(80);
    p.setSplit(33.4);
    expect(TestBed.createComponent(AlertCausalityModalComponent).componentInstance.split()).toBe(33);
    p.resetSplit();
    expect(p.split()).toBe(50);
  });
  it('follows the pointer while it is held, not after', () => {
    localStorage.clear();
    TestBed.configureTestingModule({ imports: [AlertCausalityModalComponent], providers: [provideRouter([])] });
    const p = TestBed.createComponent(AlertCausalityModalComponent).componentInstance;
    let held = false;
    const bar = { setPointerCapture: () => { held = true; }, hasPointerCapture: () => held };
    const move = (type: string, clientY: number) =>
      p.dragSplit({ type, clientY, pointerId: 1, currentTarget: bar, preventDefault: () => {} } as unknown as PointerEvent,
        { getBoundingClientRect: () => ({ top: 60 }) } as HTMLElement, { clientHeight: 800 } as HTMLElement);
    move('pointermove', 600);
    expect(p.split()).toBe(50);
    move('pointerdown', 460);
    move('pointermove', 620);
    expect(p.split()).toBe(70);
    held = false;
    move('pointermove', 300);
    expect(p.split()).toBe(70);
  });

  describe('a person decides', () => {
    const IMAGE = 'C:\\\\Windows\\\\System32\\\\backgroundTaskHost.exe';
    const make = (level: number, eventdata: Record<string, string>, incident?: object) => {
      TestBed.configureTestingModule({ imports: [AlertCausalityModalComponent], providers: [provideRouter([])] });
      const f = TestBed.createComponent(AlertCausalityModalComponent);
      f.componentRef.setInput('alert', {
        id: 'a', timestamp: '2026-12-14T06:47:27Z', location: 'x', full_log: 'l', decoded: {}, agent: { id: 'fwd-1-pc', name: 'PC', ip: '' },
        rule: { id: 92153, level, description: 'd', groups: [] }, data: { win: { system: {}, eventdata }, incident },
      });
      f.detectChanges();
      const p = f.componentInstance, sent: any[] = [];
      p.addException.subscribe((x) => sent.push(['exception', x]));
      p.openCase.subscribe((x) => sent.push(['case', x]));
      p.newCase.subscribe(() => sent.push(['new case']));
      return { f, p, sent };
    };
    const inc = { id: 'c1', number: 'INC-1', status: 'New' };

    it('no threat: hides this rule for this program as it is stored, then the case is closed', () => {
      const { p, sent } = make(10, { image: IMAGE }, inc);
      p.decide('False Positive');
      expect(p.canSave()).toBe(false); // a reason is needed
      p.reason.set('daily Windows work');
      p.saveDecision();
      expect(sent).toMatchObject([['exception', { field: { path: 'data.win.eventdata.image', contains: IMAGE }, then: { id: 'c1', propose: { dialog: 'resolve', disposition: 'False Positive' } } }]]);
    });
    it('a real threat is never hidden and its case stays open', () => {
      const { p, sent } = make(10, { image: IMAGE }, inc);
      p.decide('True Positive', 'stolen passwords');
      p.saveDecision();
      expect(sent).toEqual([['case', { id: 'c1', propose: { dialog: 'disposition', disposition: 'True Positive', text: 'stolen passwords' } }]]);
    });
    it('level 12 and up cannot be hidden', () => {
      const { p, sent } = make(12, { image: IMAGE }, inc);
      p.decide('Benign', 'x');
      p.saveDecision();
      expect(sent.map((s) => s[0])).toEqual(['case']);
      TestBed.resetTestingModule();
      const alone = make(12, { image: IMAGE });
      alone.p.decide('Benign', 'x');
      expect(alone.p.canSave()).toBe(false);
    });
    it('terminates the process clicked in the chain, the parent too, only after asking', () => {
      const guid = '{fadbea11-e454-6b22-ba59-010000004d01}';
      const { f, p } = make(10, { image: IMAGE, processId: '42516', processGuid: '{fadbea11-e657-6b22-4d60-010000004d01}', parentImage: 'C:\\\\x\\\\powershell.exe', parentProcessId: '19808', parentProcessGuid: guid });
      const got: any[] = [];
      p.activeResponse.subscribe((x) => got.push(x));
      p.selectNode(p.causalityGraph().nodes.find((n) => n.pid === 19808)!);
      f.detectChanges();
      const button: HTMLButtonElement = f.nativeElement.querySelector('.terminate-selected');
      expect(button.textContent).toContain('powershell.exe (PID 19808)');
      const ask = vi.spyOn(window, 'confirm').mockReturnValue(false);
      button.click();
      expect(got).toEqual([]);
      ask.mockReturnValue(true);
      button.click();
      expect(got).toMatchObject([{ action: 'kill_process', target: '19808', extra: { pid: 19808, guid } }]);
      ask.mockRestore();
      f.componentRef.setInput('noResponse', 'No agent runs on it');
      f.detectChanges();
      expect(f.nativeElement.querySelector('.terminate-selected')).toBeNull();
    });
    it('offers no action on a computer without an agent, and shows why the AI decided', () => {
      const { f } = make(10, { image: IMAGE }, inc);
      f.componentRef.setInput('noResponse', 'No agent runs on it');
      f.componentRef.setInput('currentAiAnalysis', { verdict: 'False Positive', verdict_reason: 'Signed by Microsoft', confidence_score: 90, classification: 'Benign', severity: 'low', summary: 's', indicators: [], impact: '', remediation_commands: [], explanation: '', model_used: 'm' });
      f.componentInstance.activeTab.set('remediation');
      f.detectChanges();
      const text = f.nativeElement.textContent;
      expect(f.nativeElement.querySelector('.actions-dropdown-wrap')).toBeNull();
      expect(text).toContain('No agent runs on it');
      expect(text).toContain('Signed by Microsoft');
      f.componentInstance.decideAs(f.componentInstance.currentAiAnalysis()!);
      expect(f.componentInstance.reason()).toContain('Signed by Microsoft');
    });
  });
});
