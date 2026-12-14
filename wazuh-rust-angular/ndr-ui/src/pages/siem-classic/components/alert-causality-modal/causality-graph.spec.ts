import { Alert, ProcessNode } from '../../core/models/siem.models';
import { buildCausality, MAX_CHILDREN } from './causality-graph';

const SHA = 'A'.repeat(64);
let next = 0;
const alert = (eventID: string, eventdata: Record<string, string>, level: number, agent = '8088'): Alert => ({
  id: `a${next++}`, timestamp: '2026-12-14T06:47:27Z', location: 'EventChannel', full_log: '', decoded: {},
  agent: { id: agent, name: 'win-node', ip: '192.168.1.17' },
  rule: { id: '92153', level, description: 'Vault library loaded', groups: ['attack.credential-access', 'attack.t1555'] },
  data: { win: { system: { eventID }, eventdata } },
}) as unknown as Alert;
const proc = (guid: string, parent: string, image: string, depth: number, role: ProcessNode['role'], user = 'EVOFOX\\josep'): ProcessNode => ({
  guid, parent_guid: parent, pid: 100 + depth, image, command_line: image, user, hashes: `MD5=00,SHA256=${SHA}`, started: Date.parse('2026-12-14T06:47:20Z'), ended: null, role, depth, known: true,
  activity: { counts: { dns: 7, image_load: 2 }, samples: [] },
});

describe('buildCausality', () => {
  const tree = [
    proc('{P}', '', 'C:\\Windows\\cmd.exe', 0, 'ancestor', ''),
    proc('{F}', '{P}', 'C:\\Python\\python.exe', 1, 'focal'),
    ...[1, 2, 3, 4, 5, 6].map((i) => proc(`{C${i}}`, '{F}', `C:\\app\\child${i}.exe`, 2, 'descendant')),
  ];
  const open = alert('1', { processGuid: '{f}', image: 'C:\\\\Python\\\\python.exe' }, 8);
  const module = alert('7', { processGuid: '{F}', imageLoaded: 'C:\\\\Windows\\\\vaultcli.dll' }, 6);
  const onChild = alert('1', { processGuid: '{C6}', image: 'C:\\\\app\\\\child6.exe' }, 13);
  const otherPc = alert('1', { processGuid: '{P}' }, 15, '9999');
  const g = buildCausality(open, tree, [open, module, onChild, otherPc]);
  const node = (label: string) => g.nodes.find((n) => n.label === label);

  it('puts each alert on its own process, and never one of another PC', () => {
    expect(node('python.exe')!.isFocal).toBe(true);
    expect(node('python.exe')!.severityTag).toBe('! (2)');
    expect(node('child6.exe')!.severityTag).toBe('C (L13)');
    expect(node('cmd.exe')!.alerts).toEqual([]);
  });
  it('draws what an alert names as its own node', () => {
    expect(node('vaultcli.dll')).toMatchObject({ kind: 'artifact', sublabel: 'Rule #92153 · T1555', alerts: [module] });
    expect(g.edges.some((e) => e.id.startsWith('{F}>{F}|'))).toBe(true);
  });
  it('holds the rest back behind "+N more", those with alerts first', () => {
    const children = 6 + 1;
    expect(node(`+${children - MAX_CHILDREN} more`)).toBeTruthy();
    expect(node('child5.exe')).toBeUndefined();
    expect(buildCausality(open, tree, [], new Set(['{F}'])).nodes.filter((n) => n.label.startsWith('child')).length).toBe(6);
  });
  it('says only what the events say', () => {
    expect(node('cmd.exe')!.user).toBe('');
    expect(node('python.exe')!.sha256).toBe(SHA);
    expect(node('python.exe')!.runningTime).toContain('end not recorded');
    expect(g.totals.find((t) => t.kind === 'dns')!.count).toBe(tree.length * 7);
  });
  it('shows the endpoint when the alert has no process', () => {
    expect(buildCausality(alert('4625', {}, 5), null, []).nodes.map((n) => n.kind)).toEqual(['endpoint', 'artifact']);
  });
});
