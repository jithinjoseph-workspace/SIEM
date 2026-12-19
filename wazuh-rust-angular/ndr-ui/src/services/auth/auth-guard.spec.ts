import { TestBed } from '@angular/core/testing';
import { Router } from '@angular/router';
import { firstValueFrom, isObservable, throwError } from 'rxjs';
import { vi } from 'vitest';

import { AuthService } from './auth';
import { authGuard } from './auth-guard';

describe('authGuard when the server does not confirm the session', () => {
  async function open(status: number, canOpen: boolean) {
    const auth = {
      isLoggedIn: () => true, isTenantAdmin: () => false, isAdmin: () => false, isUserDataFresh: () => false,
      canOpen: () => canOpen, getDefaultRoute: () => '/overview', logout: vi.fn(),
      refreshUser: () => throwError(() => ({ status })),
    };
    const router = { navigate: vi.fn() };
    TestBed.configureTestingModule({ providers: [{ provide: AuthService, useValue: auth }, { provide: Router, useValue: router }] });
    const r = TestBed.runInInjectionContext(() => authGuard({ data: {} } as any, { url: '/siem-alerts' } as any));
    return { ok: isObservable(r) ? await firstValueFrom(r) : r, auth, router };
  }

  it('stays on the page when the server is busy or restarting', async () => {
    for (const status of [0, 429, 502]) {
      const { ok, auth, router } = await open(status, true);
      expect(ok).toBe(true);
      expect(auth.logout).not.toHaveBeenCalled();
      expect(router.navigate).not.toHaveBeenCalled();
      TestBed.resetTestingModule();
    }
  });

  it('still keeps the user off a page they may not open', async () => {
    const { ok, router } = await open(502, false);
    expect(ok).toBe(false);
    expect(router.navigate).toHaveBeenCalledWith(['/overview']);
  });

  it('signs out when the session is refused', async () => {
    const { ok, auth } = await open(401, true);
    expect(ok).toBe(false);
    expect(auth.logout).toHaveBeenCalled();
  });
});
