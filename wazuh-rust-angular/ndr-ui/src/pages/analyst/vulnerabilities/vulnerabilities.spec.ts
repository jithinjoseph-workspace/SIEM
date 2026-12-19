import { TestBed } from '@angular/core/testing';
import { of } from 'rxjs';
import { Vulnerabilities } from './vulnerabilities';
import { SiemService } from '../../../services/siem/siem.service';

describe('Vulnerabilities: which PCs the scan button scans', () => {
  it('all, the ticked ones, or the open one', () => {
    const asked: unknown[] = [];
    let ready = true;
    const siem = {
      getVulnScanStatus: () => of({ agents: {}, database_ready: ready }), getGroups: () => of([]), getSegments: () => of({ agents: {}, names: [], editable: false }),
      getAgents: () => of([{ id: '1', name: 'A', os: '' }, { id: '2', name: 'B', os: '' }, { id: '3', name: 'C', os: '' }]),
      getSoftwareLists: () => of({ agents: {} }),
      getVulnerabilities: () => of({ vulnerabilities: [], total: 0, critical_count: 0, high_count: 0, medium_count: 0, low_count: 0 }),
      triggerVulnScan: (ids?: string[]) => { asked.push(ids); return of({ message: 'ok' }); },
    };
    TestBed.configureTestingModule({ imports: [Vulnerabilities], providers: [{ provide: SiemService, useValue: siem }] });
    const f = TestBed.createComponent(Vulnerabilities);
    const p = f.componentInstance;
    const button = () => { f.detectChanges(); return f.nativeElement.textContent as string; };
    expect(button()).toContain('Re-scan all');
    p.triggerScanNow();
    p.ticked.set(new Set(['1', '3']));
    expect(button()).toContain('Re-scan selected (2)');
    p.triggerScanNow();
    p.openAgent('2');
    expect(button()).toContain('Re-scan this PC');
    p.triggerScanNow();
    expect(asked).toEqual([undefined, ['1', '3'], ['2']]);

    p.showTab('agents');
    p.tickAll();
    expect([...p.ticked()].sort()).toEqual(['1', '2', '3']);
    p.tickAll();
    expect(p.ticked().size).toBe(0);
    expect(button()).not.toContain('Preparing the vulnerability database');
    ready = false;
    p.ngOnInit();
    expect(button()).toContain('Preparing the vulnerability database');
    f.destroy();
  });
});
