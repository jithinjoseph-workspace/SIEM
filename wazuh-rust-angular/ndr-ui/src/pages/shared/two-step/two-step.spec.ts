import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TwoStep } from './two-step';

describe('TwoStep', () => {
  const start = (enabled: boolean) => {
    TestBed.configureTestingModule({ imports: [TwoStep], providers: [provideHttpClient(), provideHttpClientTesting()] });
    const f = TestBed.createComponent(TwoStep);
    const http = TestBed.inject(HttpTestingController);
    f.detectChanges();
    http.expectOne('/api/auth/mfa/status').flush({ enabled, backup_left: 3 });
    f.detectChanges();
    return { f, http, c: f.componentInstance, text: () => f.nativeElement.textContent as string };
  };

  it('password, QR code, first code, then the backup codes once', () => {
    const { f, http, c, text } = start(false);
    c.password = 'pw';
    c.start();
    const setup = http.expectOne('/api/auth/mfa/setup');
    expect(setup.request.body).toEqual({ password: 'pw' });
    setup.flush({ secret: 'KEY234', qr: 'iVBORw0KGgo=' });
    f.detectChanges();
    expect(text()).toContain('KEY234');
    expect(f.nativeElement.querySelector('img').src).toBe('data:image/png;base64,iVBORw0KGgo=');

    c.code = '000000';
    c.enable();
    http.expectOne('/api/auth/mfa/enable').flush({ message: 'Wrong code.' }, { status: 400, statusText: 'x' });
    f.detectChanges();
    expect(text()).toContain('Wrong code.');
    expect(text()).toContain('KEY234');

    c.code = '123456';
    c.enable();
    http.expectOne('/api/auth/mfa/enable').flush({ backup_codes: ['AAAAA-BBBBB', 'CCCCC-DDDDD'] });
    f.detectChanges();
    expect(text()).toContain('AAAAA-BBBBB');
    c.codesSaved();
    http.expectOne('/api/auth/mfa/status').flush({ enabled: true, backup_left: 10 });
    f.detectChanges();
    expect(text()).toContain('10 backup codes left');
    expect(text()).not.toContain('AAAAA-BBBBB');
  });

  it('an old QR code goes back to the password', () => {
    const { f, http, c, text } = start(false);
    c.setup.set({ secret: 'KEY234', qr: '' });
    c.enable();
    http.expectOne('/api/auth/mfa/enable').flush({ message: 'The setup took too long.' }, { status: 410, statusText: 'x' });
    f.detectChanges();
    expect(text()).toContain('The setup took too long.');
    expect(text()).toContain('Your password');
  });

  it('turning it off sends password and code', () => {
    const { http, c, text } = start(true);
    expect(text()).toContain('3 backup codes left');
    c.password = 'pw';
    c.code = '123456';
    c.disable();
    expect(http.expectOne('/api/auth/mfa/disable').request.body).toEqual({ password: 'pw', code: '123456' });
  });
});
