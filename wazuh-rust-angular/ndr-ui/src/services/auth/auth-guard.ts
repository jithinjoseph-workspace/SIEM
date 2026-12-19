import { CanActivateFn, ActivatedRouteSnapshot, RouterStateSnapshot } from '@angular/router';
import { inject } from '@angular/core';
import { Router } from '@angular/router';
import { AuthService } from './auth';
import { catchError, map, of } from 'rxjs';

/** The console the route belongs to (admin, client admin or analyst), then the page itself: its module is in the
 *  client's licence and the user has its permission (app/pages.ts). */
function allowed(auth: AuthService, route: ActivatedRouteSnapshot, url: string): boolean {
  const role = route.data?.['role'];
  if (role === 'admin' && !auth.isAdmin()) return false;
  if (role === 'analyst' && auth.isAdmin()) return false;
  if (url.startsWith('/tenant-admin') && !auth.isAdmin() && !auth.isTenantAdmin()) return false;
  return auth.canOpen(url);
}

export const authGuard: CanActivateFn = (route: ActivatedRouteSnapshot, state: RouterStateSnapshot) => {
  const auth = inject(AuthService);
  const router = inject(Router);

  if (!auth.isLoggedIn()) {
    router.navigate(['/login'], { replaceUrl: true });
    return false;
  }

  // tenant_admin is confined to /tenant-admin/* — block all other routes
  if (auth.isTenantAdmin() && !state.url.startsWith('/tenant-admin')) {
    router.navigate(['/tenant-admin'], { replaceUrl: true });
    return false;
  }

  // Skip the /api/auth/me round-trip when we just set fresh user data (e.g. right
  // after login). The login response already returned up-to-date user/permissions.
  if (auth.isUserDataFresh()) {
    if (!allowed(auth, route, state.url)) {
      router.navigate([auth.getDefaultRoute()]);
      return false;
    }
    return true;
  }

  return auth.refreshUser().pipe(
    map((res: any) => {
      if (res.status !== 'ok') {
        auth.logout();
        return false;
      }

      if (!allowed(auth, route, state.url)) {
        router.navigate([auth.getDefaultRoute()]);
        return false;
      }
      return true;
    }),
    catchError((err) => {
      // Only logout on explicit auth failures — network errors / 5xx should not wipe the session.
      if (err?.status === 401 || err?.status === 403) {
        auth.logout();
        return of(false);
      }
      // the server did not answer (restarting, busy): stay on the page. Sign-in would send a signed-in
      // user on to the Overview; every request is still checked by the servers.
      if (!allowed(auth, route, state.url)) {
        router.navigate([auth.getDefaultRoute()]);
        return of(false);
      }
      return of(true);
    })
  );
};
