import { TestBed } from '@angular/core/testing';
import { Routes } from '@angular/router';
import { routes } from './app.routes';
import { menuGroups, pageLicensed, PAGES, pagesAt } from './pages';
import { AuthService } from '../services/auth/auth';
import { buildPermissionCategories } from '../pages/tenant-admin/tenant-permissions';

/** Addresses that show a page (not a layout, not a redirect). */
function addresses(list: Routes, base = ''): string[] {
  return list.flatMap(r => {
    const path = r.path ? `${base}/${r.path}` : base;
    return r.children ? addresses(r.children, path) : r.loadComponent ? [path] : [];
  });
}
const CONSOLES = ['/analyst/', '/xdr/', '/tenant-admin/'];
const shown = addresses(routes).filter(a => CONSOLES.some(c => a.startsWith(c))).map(a => a.replace('/:id', ''));

describe('the page list', () => {
  it('has every page of the analyst and client admin consoles, and no other', () => {
    expect(shown.length).toBeGreaterThan(60);
    for (const a of shown) expect(PAGES.some(p => p.route === a), `${a} is not in pages.ts`).toBe(true);
    for (const p of PAGES) expect(shown, `${p.route} has no route`).toContain(p.route);
  });

  it('matches whole address parts, the longest first', () => {
    expect(pagesAt('/analyst/cases/7?x=1').map(p => p.label)).toEqual(['Case details']);
    expect(pagesAt('/analyst/alertsx')).toEqual([]);
    expect(pagesAt('/analyst/siem-classic/console/alerts')[0].permission).toBe('siem-alerts');
  });

  it('gives each module alone only its own pages', () => {
    const own = (m: string) => PAGES.filter(p => p.route.startsWith('/analyst') && p.module && pageLicensed(p, x => x === m)).map(p => p.module);
    for (const m of ['ndr', 'siem', 'edr', 'soar', 'threat_intel', 'ueba'])
      expect(new Set(own(m).filter(x => x !== 'ndr|siem|edr')), m).toEqual(new Set([m]));
    expect(own('ai'), 'AI is an add-on').toEqual([]);
  });

  it('keeps section names unique: they key the collapsed groups', () => {
    const names = menuGroups(PAGES.filter(p => !p.route.startsWith('/tenant-admin'))).map(g => g.section);
    expect(new Set(names).size).toBe(names.length);
  });

  it('shows the menus of the licence only, whatever the user was given', () => {
    const auth = TestBed.inject(AuthService);
    const menus = (features: string[]) => {
      vi.spyOn(auth, 'getUser').mockReturnValue({ role: 'analyst', permissions: ['all'], features } as any);
      return [...new Set(menuGroups(PAGES.filter(p => !p.route.startsWith('/tenant-admin') && auth.mayOpen(p))).map(g => g.product).filter(Boolean))];
    };
    expect(menus(['ndr', 'soar'])).toEqual(['NDR', 'SOAR']);
    expect(menus(['edr', 'soar'])).toEqual(['EDR', 'SOAR']);
    expect(menus(['threat_intel'])).toEqual(['THREAT INTELLIGENCE']);
    expect(auth.canOpen('/analyst/intel'), 'the NDR engine answers it').toBe(false);
    expect(menus(['ndr', 'siem', 'edr', 'soar', 'threat_intel', 'ueba', 'ai'])).toEqual(['NDR', 'SIEM', 'EDR', 'SOAR', 'THREAT INTELLIGENCE', 'UEBA']);
    expect(auth.canOpen('/analyst/siem-copilot')).toBe(true);
    menus(['siem']);
    expect(auth.canOpen('/analyst/siem-copilot'), 'AI is not licensed').toBe(false);
  });

  it('offers each page permission to a client that can use it', () => {
    const all = ['ndr', 'siem', 'edr', 'soar', 'threat_intel', 'ueba', 'ai'];
    const keys = (feats: string[]) => buildPermissionCategories(feats).flatMap(c => c.options.map(o => o.key));
    // 'setup' and 'siem-console' are the platform's own (default client)
    const used = new Set(PAGES.flatMap(p => p.permission?.split('|') ?? []).filter(k => !['setup', 'siem-console'].includes(k)));
    for (const k of used) expect(keys(all), k).toContain(k);
    expect(keys(['edr', 'soar'])).toContain('soar');
    expect(keys(['threat_intel'])).toEqual(['dashboard', 'executive', 'intel']);
    expect(keys(['edr'])).toContain('siem-agent-deploy');
    expect(keys(['ndr', 'ai'])).toContain('ai-report');
    expect(keys(['siem', 'ai'])).not.toContain('ai-report');
  });
});
