import { TestBed } from '@angular/core/testing';
import { of } from 'rxjs';
import { vi } from 'vitest';
import { SiemService } from '../../services/siem/siem.service';
import { DeployAgreement } from './deploy-agreement';

const offered = { ok: false, problem: 'Not accepted yet.', may_accept: true, version: '1.0', customer: 'ACME', sha256: 'ab', text: 'TERMS', accepted: null };

function make(...answers: any[]) {
  const siem = { agreement: vi.fn(), acceptAgreement: vi.fn(() => of({ status: 'ok' })) };
  answers.forEach(a => siem.agreement.mockReturnValueOnce(of(a)));
  TestBed.configureTestingModule({ imports: [DeployAgreement], providers: [{ provide: SiemService, useValue: siem }] });
  const f = TestBed.createComponent(DeployAgreement);
  const covered: boolean[] = [];
  f.componentInstance.covered.subscribe(v => covered.push(v));
  f.detectChanges();
  return { f, c: f.componentInstance, siem, covered, el: f.nativeElement as HTMLElement };
}

describe('DeployAgreement', () => {
  it('accepts only with a name, a position and both statements, for the text shown', () => {
    const { f, c, siem, covered, el } = make(offered, { ...offered, ok: true, accepted: { version: '1.0', name: 'Sara', title: 'IT manager', at: 1, max_computers: 5, text: 'SIGNED' } });
    expect(covered).toEqual([false]);
    expect(el.textContent).toContain('TERMS');
    c.form = { name: 'Sara A', title: 'IT manager', authorised: true, users_informed: false };
    c.accept();
    expect(siem.acceptAgreement).not.toHaveBeenCalled();
    c.form.users_informed = true;
    c.accept();
    expect(siem.acceptAgreement).toHaveBeenCalledWith(expect.objectContaining({ sha256: 'ab', name: 'Sara A' }));
    expect(covered).toEqual([false, true]);
    f.detectChanges();
    expect(el.textContent).toContain('accepted');
  });

  it('shows no form to someone who may not accept', () => {
    const { el, covered } = make({ ...offered, may_accept: false });
    expect(el.querySelector('form')).toBeNull();
    expect(el.textContent).toContain('Only the administrator of ACME');
    expect(covered).toEqual([false]);
  });
});
