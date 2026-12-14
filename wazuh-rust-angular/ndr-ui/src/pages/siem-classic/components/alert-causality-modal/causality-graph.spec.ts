import { Alert, ProcessNode } from '../../core/models/siem.models';
import { buildCausality } from './causality-graph';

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
    const alerted = 2; // child6.exe and vaultcli.dll
    expect(node(`+${children - alerted} more`)).toBeTruthy();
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
  it('makes one node of many files from one rule, with all their alerts', () => {
    const files = [1, 2, 3, 4].map((i) => alert('11', { processGuid: '{F}', targetFilename: `C:\\\\t\\\\s${i}.js` }, 6));
    const many = buildCausality(open, tree.slice(0, 2), files);
    expect(many.nodes.map((n) => n.label)).toEqual(['cmd.exe', 'python.exe', '4 files']);
    expect(many.nodes[2].alerts.length).toBe(4);
    expect(many.nodes[2].path).toContain('C:\\t\\s3.js');
  });
  it('counts the alerts of nodes that are not drawn, and opens and closes them', () => {
    const hidden = [1, 2, 3, 4, 5, 6].map((i) => alert('1', { processGuid: `{C${i}}` }, 5));
    const closed = buildCausality(open, tree, hidden);
    expect(closed.alerts.length).toBe(7);
    expect(buildCausality(open, tree, hidden, new Set(['{F}'])).nodes.at(-1)!.label).toBe('show less');
  });
  it('moves every dot at the same speed', () => {
    const [a, b] = [...g.edges].sort((x, y) => x.seconds - y.seconds).filter((_, i, l) => i === 0 || i === l.length - 1);
    expect(b.seconds).toBeGreaterThan(a.seconds);
  });
  it('draws the parent and the process of a computer without Sysmon (event 4688)', () => {
    const made = alert('4688', { newProcessName: 'C:\\\\Windows\\\\sdbinst.exe', newProcessId: '0x77a8', parentProcessName: 'C:\\\\Windows\\\\svchost.exe', processId: '0x10', subjectDomainName: 'LAB', subjectUserName: 'mani' }, 8);
    const c = buildCausality(made, null, []);
    expect(c.nodes.map((n) => [n.label, n.pid])).toEqual([['svchost.exe', 16], ['sdbinst.exe', 0x77a8]]);
    expect(c.nodes[1]).toMatchObject({ isFocal: true, user: 'LAB\\mani' });
    expect(c.edges.length).toBe(1);
  });
});
