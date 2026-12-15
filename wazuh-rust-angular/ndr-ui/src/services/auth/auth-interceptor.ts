import { HttpInterceptorFn, HttpErrorResponse } from '@angular/common/http';
import { inject } from '@angular/core';
import { AuthService } from './auth';
import { Router } from '@angular/router';
import { catchError, throwError } from 'rxjs';

export const authInterceptor: HttpInterceptorFn = (req, next) => {
  const auth = inject(AuthService);
  const router = inject(Router);

  // used without (or before) a session; else the check below would stop them in the browser
  const isAuthEndpoint = ['/auth/login', '/auth/logout', '/auth/mfa/verify', '/auth/forgot/'].some(p => req.url.includes(p));

  // Block outgoing API requests immediately after logout — prevents in-flight
  // requests from hitting the wire and appearing as 401s in the Network tab.
  if (!isAuthEndpoint && !auth.isLoggedIn()) {
    return throwError(() => new HttpErrorResponse({ status: 401, statusText: 'Unauthorized' }));
  }

  // Send both the httpOnly cookie (for auth-service) and a Bearer token header
  // (for siem-engine, which reads Authorization: Bearer rather than the cookie).
  const token = auth.getUser()?.token;
  const headers = token
    ? req.headers.set('Authorization', `Bearer ${token}`)
    : req.headers;
  const authReq = req.clone({ withCredentials: true, headers });

  return next(authReq).pipe(
    catchError(err => {
      if (err.status === 401 && !isAuthEndpoint && auth.isLoggedIn()) {
        auth.logout();
      }

      // Account disabled by Tenant Admin while session was live.
      // Backend returns HTTP 403 with { code: "USER_DISABLED" }.
      // Force-logout immediately so the user is evicted from their current page.
      if (err.status === 403 && err.error?.code === 'USER_DISABLED') {
        auth.logout();
      }

      // a change the user's level does not cover: every page shows the server's reason in one place
      if (err.status === 403 && err.error?.code === 'PERMISSION_DENIED' && req.method !== 'GET') {
        auth.refused.set(err.error.message);
      }

      return throwError(() => err);
    })
  );
};