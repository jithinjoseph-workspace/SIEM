import { TestBed } from '@angular/core/testing';
import { provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { provideRouter, Router } from '@angular/router';
import { authInterceptor } from '../../services/auth/auth-interceptor';
import { Login } from './login';

describe('Login', () => {
  const start = () => {
    localStorage.clear();
    TestBed.configureTestingModule({
      imports: [Login],
      providers: [provideRouter([]), provideHttpClient(withInterceptors([authInterceptor])), provideHttpClientTesting()],
    });
    const f = TestBed.createComponent(Login);
    f.detectChanges();
    const http = TestBed.inject(HttpTestingController);
    const go = vi.spyOn(TestBed.inject(Router), 'navigate').mockResolvedValue(false);
    const c = f.componentInstance;
    c.username = 'ann';
    c.password = 'pw';
    return { f, c, http, go, field: () => f.nativeElement.querySelector('#login-mfa-code') };
  };
  const user = { username: 'ann', role: 'tenant_admin', tenant_id: 'acm', token: 't', expires_at: Date.now() / 1000 + 3600 };

  it('signs in with the password alone when two-step sign-in is off', () => {
    const { c, http, go, field } = start();
    c.login();
    http.expectOne('/api/auth/login').flush({ status: 'ok', user });
    expect(go).toHaveBeenCalledWith(['/tenant-admin']);
    expect(field()).toBeNull();
  });

  it('asks for the code, and is signed in only after it', () => {
    const { c, http, go, field } = start();
    c.login();
    http.expectOne('/api/auth/login').flush({ status: 'mfa_required', mfa_session: 's1' }, { status: 202, statusText: 'Accepted' });
    expect(field()).not.toBeNull();
    expect(go).not.toHaveBeenCalled();
    expect(localStorage.getItem('ndr_user')).toBeNull();

    c.mfaCode = '111111';
    c.verifyMfa();
    http.expectOne('/api/auth/mfa/verify').flush({ message: 'Wrong code.' }, { status: 400, statusText: 'x' });
    expect(c.error).toBe('Wrong code.');
    expect(field()).not.toBeNull();

    c.mfaCode = '123456';
    c.verifyMfa();
    const r = http.expectOne('/api/auth/mfa/verify');
    expect(r.request.body).toEqual({ mfa_session: 's1', code: '123456' });
    r.flush({ status: 'ok', user });
    expect(go).toHaveBeenCalledWith(['/tenant-admin']);
    expect(JSON.parse(localStorage.getItem('ndr_user')!).username).toBe('ann');
  });

  it('too late with the code: back to the password', () => {
    const { c, http, field } = start();
    c.mfaSession = 's1';
    c.mfaCode = '123456';
    c.verifyMfa();
    http.expectOne('/api/auth/mfa/verify').flush({ message: 'This sign-in took too long.' }, { status: 410, statusText: 'x' });
    expect(field()).toBeNull();
    expect(c.error).toBe('This sign-in took too long.');
  });
});
