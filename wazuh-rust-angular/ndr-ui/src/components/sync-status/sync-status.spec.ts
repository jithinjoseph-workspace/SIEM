import { Sync, SyncStatus } from './sync-status';

const now = 1_800_000_000;
const base: Sync = { source: 'urlhaus', last_try: now - 60, last_ok: now - 60, every: 21600, items: 500, added: 12, updated: 0, error: '', needs_key: false };
const show = (s: Partial<Sync> | null) => {
  const c = new SyncStatus();
  c.now = now;
  c.sync = s && { ...base, ...s };
  return { text: c.text(), cls: c.cls() };
};

describe('SyncStatus', () => {
  it('says whether a source is fresh, late, failed or off', () => {
    expect(show({}).text).toContain('12 new');
    expect(show({}).cls).toContain('emerald');
    expect(show({ last_try: now - 86400, last_ok: now - 86400 }).text).toMatch(/^Late/);
    const failed = show({ error: 'HTTP 410', last_ok: 0 });
    expect(failed.text).toContain('HTTP 410');
    expect(failed.text).toContain('never');
    expect(failed.cls).toContain('rose');
    expect(show({ needs_key: true, error: 'Needs a key', last_ok: 0 }).text).toBe('Off: Needs a key');
    expect(show(null).text).toBe('Not updated yet');
  });
});
