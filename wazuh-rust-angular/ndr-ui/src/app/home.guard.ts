import { inject } from '@angular/core';
import { CanActivateFn, Router } from '@angular/router';
import { AuthService } from '../services/auth/auth';

export const homeGuard: CanActivateFn = () => {
  const auth   = inject(AuthService);
  const router = inject(Router);

  if (!auth.isLoggedIn()) {
    return router.createUrlTree(['/login']);
  }

  // Admins → admin console regardless of product mode
  if (auth.isAdmin()) {
    return router.createUrlTree(['/admin']);
  }

  if (auth.isTenantAdmin()) {
    return router.createUrlTree(['/tenant-admin']);
  }

  // NDR clients: the combined dashboard; SIEM-only clients: their first SIEM page
  return router.createUrlTree([auth.analystHomeRoute()]);
};

/** XDR incidents (a host alert and an NDR detection together) are for clients with both modules. */
export const xdrGuard: CanActivateFn = () => {
  const auth = inject(AuthService);
  const router = inject(Router);
  // the correlation engine works on host alerts (SIEM or EDR) alone too; network detections join when NDR is on
  if (auth.hasFeature('siem') || auth.hasFeature('edr')) return true;
  return router.createUrlTree([auth.analystHomeRoute()]);
};

/** The unified CMS Overview is available whenever NDR, SIEM, or EDR is licensed. */
export const siemHomeRedirect: CanActivateFn = () => {
  const auth = inject(AuthService);
  const router = inject(Router);
  if (auth.hasFeature('ndr') || auth.hasFeature('siem') || auth.hasFeature('edr')) return true;
  return router.createUrlTree([auth.siemHomeRoute()]);
};
