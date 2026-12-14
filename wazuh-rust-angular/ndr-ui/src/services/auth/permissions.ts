/**
 * Page permissions and their level, as every server checks them (provigil-common access.rs; keep
 * the two the same). Stored as 'alerts:view', 'alerts:work' or plain 'alerts', which is Full.
 */

/** view: look; work: handle alerts, cases and responses; full: also the setup of the page. */
export type Level = 'view' | 'work' | 'full';
export const LEVELS: Level[] = ['view', 'work', 'full'];

/** The EDR pages' permissions: `siem-` names kept from when EDR was part of SIEM; granted by the
 *  'edr' suite, not by 'siem'. SIEM has collectors ('siem-collectors'), not agents on the PCs. */
export const EDR_PERMISSIONS = ['siem-agents', 'siem-agent-deploy', 'siem-vulnerabilities', 'siem-compliance', 'siem-fim', 'siem-active-response'];

export function atLeast(have: Level | null, need: Level): boolean {
  return have !== null && LEVELS.indexOf(have) >= LEVELS.indexOf(need);
}

/** How a permission at a level is stored. */
export function withLevel(key: string, level: Level): string {
  return level === 'full' ? key : `${key}:${level}`;
}

export function splitLevel(permission: string): [key: string, level: Level] {
  const [key, level] = permission.split(':');
  // an unknown level never gives more than looking
  return [key, level === undefined ? 'full' : level === 'work' ? 'work' : 'view'];
}

/** The suite whose permission gives a page too. Deploying agents is granted on its own. */
function suiteOf(key: string): string | null {
  if (key === 'siem-agent-deploy') return null;
  return EDR_PERMISSIONS.includes(key) ? 'edr' : key.startsWith('siem') ? 'siem' : null;
}

/** The level a list of permissions gives for `key`; null: not the page. A viewer only looks. */
export function levelOf(permissions: string[], key: string, role = ''): Level | null {
  let best: Level | null = null;
  for (const p of permissions) {
    const [name, level] = splitLevel(p);
    if (name !== key && name !== 'all' && name !== suiteOf(key)) continue;
    if (!best || atLeast(level, best)) best = level;
  }
  return best && role === 'viewer' ? 'view' : best;
}

/** The stored list, from an array or 'a,b:view'. */
export function parsePermissions(value: unknown): string[] {
  const raw = Array.isArray(value) ? value : typeof value === 'string' ? value.split(',') : [];
  return Array.from(new Set(raw.map(p => String(p).trim()).filter(Boolean).map(p => p.replace(/^network(?=:|$)/, 'network-map'))));
}
