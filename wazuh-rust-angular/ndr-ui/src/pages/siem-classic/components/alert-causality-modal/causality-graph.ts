import { Alert, ProcessNode } from '../../core/models/siem.models';

export type IconKind = 'terminal' | 'process' | 'code' | 'key' | 'file' | 'registry' | 'network' | 'shield' | 'endpoint' | 'more';
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'none';

export interface CausalityGraphNode {
  key: string;
  kind: 'process' | 'artifact' | 'endpoint' | 'more';
  label: string;
  sublabel: string;
  /** '' when the event does not say who ran it */
  user: string;
  x: number;
  y: number;
  isFocal: boolean;
  isRoot: boolean;
  eventCount: number;
  /** the alerts raised on this process (or on this file, module, ... it touched), highest first */
  alerts: Alert[];
  severityTag: string | null;
  severityKind: Severity;
  iconKind: IconKind;
  path: string;
  runningTime: string;
  sha256: string;
  pidText: string;
  pid: number | null;
  tags: string;
  mitre: string;
  cmd: string;
  activitySamples: { ts: number; kind: string; detail: string }[];
}

export interface CausalityEdge {
  id: string;
  d: string;
  /** how long a dot takes along it: the same speed on every line, short or long */
  seconds: number;
  isThreat: boolean;
}

export interface CausalityGraph {
  nodes: CausalityGraphNode[];
  edges: CausalityEdge[];
  width: number;
  height: number;
  totals: { kind: string; count: number; alerted: boolean }[];
  /** every alert of the chain, also those of nodes behind "+N more" */
  alerts: Alert[];
}

const COL = 172;
const ROW = 106;
const RADIUS = 22;
const LEFT = 85;
const TOP = 50;
const DOT_SPEED = 60; // px a second
/** Children drawn per node, those on an alert first, and only one when none of the rest is on one;
 *  the others wait behind "+N more". */
const MAX_CHILDREN = 3;
/** This many things of one kind found by one rule are one node ("12 files"). */
const GROUP_FROM = 3;

/** The event data's kinds (process_tree.rs `kind`) as shown. */
const KIND_NAMES: Record<string, string> = { image_load: 'module', remote_thread: 'thread', process_access: 'access', tampering: 'tamper' };
const kindName = (k: string) => KIND_NAMES[k] ?? k;
const MANY: Record<string, string> = {
  file: 'files', registry: 'registry values', network: 'connections', dns: 'DNS names', pipe: 'pipes', image_load: 'modules', remote_thread: 'threads', process_access: 'processes opened',
};

/** Event data of a Windows alert, and its backslashes as Windows writes them. */
export const eventData = (a: Alert): Record<string, any> => a.data?.['win']?.['eventdata'] ?? {};
const plain = (v: unknown) => String(v ?? '').replace(/\\\\/g, '\\');
export const baseName = (path: string) => (path || '').split(/[\\/]/).pop() || path || '';

/** The process an alert is about: its event's ProcessGuid, else the source process's. */
export const alertGuid = (a: Alert): string => String(eventData(a)['processGuid'] || eventData(a)['sourceProcessGuid'] || '').toLowerCase();

export function severityOf(level: number): Severity {
  return level >= 12 ? 'critical' : level >= 8 ? 'high' : level >= 4 ? 'medium' : 'low';
}

/** "T1059 · Command and Scripting Interpreter"; Sigma rules name the tactic only, or only in their groups. */
export function mitreText(a: Alert): string {
  const title = (s: string) => s.replace(/[-_]/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
  const m = a.rule.mitre;
  const tags = (a.rule.groups ?? []).filter((g) => g.startsWith('attack.')).map((g) => g.slice(7));
  const id = m?.id || (tags.find((t) => /^t\d{4}/.test(t)) ?? '').toUpperCase();
  const name = m?.technique || title(m?.tactic || tags.find((t) => !/^[tsg]\d{4}/.test(t)) || '');
  return [id, name].filter(Boolean).join(' · ');
}

/** SHA256 out of Sysmon's "MD5=..,SHA256=..,IMPHASH=.."; a plain SHA256 as it is. */
export function sha256Of(hashes: string): string {
  return /SHA256=([0-9a-f]{64})/i.exec(hashes)?.[1] ?? (/^[0-9a-f]{64}$/i.test(hashes) ? hashes : '');
}

/** What an alert's process touched (the module loaded, the file written, ...), for its own node. */
function artifactOf(a: Alert): { kind: string; path: string; icon: IconKind } | null {
  const ed = eventData(a);
  const of = (kind: string, path: unknown, icon: IconKind) => (path ? { kind, path: plain(path), icon } : null);
  switch (String(a.data?.['win']?.['system']?.['eventID'] ?? '')) {
    case '3': return of('network', ed['destinationIp'] && `${ed['destinationIp']}:${ed['destinationPort'] ?? ''}`, 'network');
    case '7': return of('image_load', ed['imageLoaded'], 'key');
    case '8': return of('remote_thread', ed['targetImage'], 'process');
    case '10': return of('process_access', ed['targetImage'], 'process');
    case '2': case '11': case '15': case '23': case '26': case '29': return of('file', ed['targetFilename'], 'file');
    case '12': case '13': case '14': return of('registry', ed['targetObject'], 'registry');
    case '17': case '18': return of('pipe', ed['pipeName'], 'file');
    case '22': return of('dns', ed['queryName'], 'network');
    default: return null;
  }
}

/** The name of what an alert's process touched, '' when it names nothing. */
export const touchedName = (a: Alert): string => {
  const t = artifactOf(a);
  return t ? artifactLabel(t) : '';
};
const artifactLabel = (t: { kind: string; path: string }) => (t.kind === 'registry' ? t.path.split('\\').slice(-2).join('\\') : baseName(t.path));

/** Windows' own "a process was created" event, for computers without Sysmon: other names for the same facts. */
const isCreated = (a: Alert) => String(a.data?.['win']?.['system']?.['eventID'] ?? '') === '4688';

/** The program an alert is about. */
export function processPath(a: Alert): string {
  const ed = eventData(a);
  return plain(ed['image'] || ed['sourceImage'] || (isCreated(a) ? ed['newProcessName'] : ''));
}

/** The process and its parent as the alert's own event names them: shown until the tree is read,
 *  and when it cannot be. */
export function treeFromAlert(a: Alert): ProcessNode[] {
  const ed = eventData(a);
  const image = processPath(a);
  if (!image) return [];
  if (isCreated(a) && !ed['image']) {
    const parent = plain(ed['parentProcessName']);
    const node = { hashes: '', ended: null };
    const own: ProcessNode = {
      ...node, guid: 'alert-process', pid: Number(ed['newProcessId']) || null, image, command_line: plain(ed['commandLine']),
      user: [ed['subjectDomainName'], ed['subjectUserName']].filter((s) => s && s !== '-').join('\\'), started: Date.parse(a.timestamp), role: 'focal', depth: parent ? 1 : 0, known: true,
    };
    // the event's processId is the creator's
    return parent ? [{ ...node, guid: 'alert-parent', pid: Number(ed['processId']) || null, image: parent, command_line: '', user: '', started: null, role: 'ancestor', depth: 0, known: false }, own] : [own];
  }
  const guid = alertGuid(a) || 'alert-process';
  const parent = plain(ed['parentImage']);
  const own: ProcessNode = {
    guid, pid: Number(ed['processId'] || ed['sourceProcessId']) || null, image, command_line: plain(ed['commandLine']), user: plain(ed['user'] || ed['sourceUser']),
    hashes: String(ed['hashes'] ?? ''), started: ed['parentImage'] ? Date.parse(a.timestamp) : null, ended: null, role: 'focal', depth: parent ? 1 : 0, known: !!parent,
  };
  if (!parent) return [own];
  return [{
    guid: String(ed['parentProcessGuid'] || 'alert-parent'), pid: Number(ed['parentProcessId']) || null, image: parent, command_line: plain(ed['parentCommandLine']),
    user: plain(ed['parentUser']), hashes: '', started: null, ended: null, role: 'ancestor', depth: 0, known: false,
  }, own];
}

function dateText(ms: number): string {
  return new Date(ms).toLocaleString('en-US', { month: 'short', day: 'numeric', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
}

/** When it ran. A process without an end event is not called active: many systems record no ends. */
function runText(n: ProcessNode): string {
  if (!n.started) return n.ended ? `Ended ${dateText(n.ended)}` : 'Started before the recorded events';
  return `${dateText(n.started)} – ${n.ended ? dateText(n.ended) : 'end not recorded'}`;
}

function processIcon(name: string, root: boolean): IconKind {
  const n = name.toLowerCase();
  if (/^(python|node|ruby|perl|wscript|cscript|java)/.test(n)) return 'code';
  if (/^(cmd|powershell|pwsh|bash|sh|wsl|conhost|windowsterminal)\b/.test(n)) return 'terminal';
  return root ? 'terminal' : 'process';
}

function tagOf(alerts: Alert[], focal: boolean): { severityTag: string | null; severityKind: Severity } {
  if (!alerts.length) return { severityTag: null, severityKind: 'none' };
  const kind = severityOf(alerts[0].rule.level);
  const count = alerts.length > 1 ? `(${alerts.length})` : `(L${alerts[0].rule.level})`;
  return { severityTag: focal ? `! (${alerts.length})` : `${kind[0].toUpperCase()} ${count}`, severityKind: kind };
}

interface Item { node: CausalityGraphNode; children: Item[] }

/**
 * The chain of an alert, left to right: the processes that led to it, its own (`isFocal`), what
 * that started, and as their own nodes the files, modules, registry keys ... other alerts name.
 * `related`: alerts of the same endpoint; those on a process of the chain are put on it.
 * `expanded`: keys of the nodes whose children are all shown.
 */
export function buildCausality(alert: Alert, tree: ProcessNode[] | null, related: Alert[], expanded: ReadonlySet<string> = new Set()): CausalityGraph {
  const procs = tree?.length ? tree : treeFromAlert(alert);
  if (!procs.length) return endpointGraph(alert);

  const byGuid = new Map<string, Alert[]>();
  const seen = new Set<string>();
  for (const a of [alert, ...related]) {
    // a process GUID is unique on one PC only
    if (a.agent.id !== alert.agent.id || seen.has(a.id)) continue;
    seen.add(a.id);
    // the open alert belongs to the chain's focal process, also when its event has no GUID
    const g = a.id === alert.id ? (procs.find((p) => p.role === 'focal')?.guid ?? '').toLowerCase() : alertGuid(a);
    if (g) byGuid.set(g, [...(byGuid.get(g) ?? []), a]);
  }
  const high = (l: Alert[]) => [...l].sort((a, b) => b.rule.level - a.rule.level);

  const alertedKinds = new Set<string>();
  const counts = new Map<string, number>();
  const items: Item[] = procs.map((n, idx) => {
    const isFocal = n.role === 'focal';
    const mine = high(byGuid.get(n.guid.toLowerCase()) ?? []);
    const activity = n.activity?.counts ?? {};
    for (const [k, v] of Object.entries(activity)) counts.set(k, (counts.get(k) ?? 0) + v);
    const kinds = Object.entries(activity).sort((a, b) => b[1] - a[1]).map(([k, v]) => `${kindName(k)} ${v}`);
    const label = baseName(n.image) || (n.pid ? `PID ${n.pid}` : 'unknown process');

    // one node per thing touched
    const artifacts = new Map<string, { path: string; icon: IconKind; kind: string; alerts: Alert[]; label?: string }>();
    for (const a of mine) {
      const t = artifactOf(a);
      if (!t) continue;
      alertedKinds.add(t.kind);
      const k = `${t.kind}|${t.path.toLowerCase()}`;
      const e = artifacts.get(k) ?? { ...t, alerts: [] };
      e.alerts.push(a);
      artifacts.set(k, e);
    }
    const onProcess = mine.filter((a) => !artifactOf(a));
    // the focal process counts the open alert, whatever it names
    const own = isFocal ? mine : onProcess;
    const top = own[0];
    const pidText = n.pid ? `PID ${n.pid}` : 'PID not recorded';
    const node: CausalityGraphNode = {
      key: n.guid || `node-${idx}`,
      kind: 'process',
      label,
      sublabel: top && !isFocal ? ruleLine(top) : [n.pid ? pidText : '', kinds[0]].filter(Boolean).join(' · ') || 'Process',
      user: n.user,
      x: 0, y: 0,
      isFocal,
      isRoot: idx === 0,
      eventCount: Object.values(activity).reduce((s, v) => s + v, 0),
      alerts: own,
      ...tagOf(own, isFocal),
      iconKind: processIcon(label, idx === 0),
      path: n.image,
      runningTime: runText(n),
      sha256: sha256Of(n.hashes),
      pidText,
      pid: n.pid,
      tags: kinds.slice(0, 3).join(' · '),
      mitre: own.map(mitreText).find(Boolean) ?? '',
      cmd: n.command_line,
      activitySamples: n.activity?.samples ?? [],
    };
    // many of one kind from one rule (a build writing scripts) would only repeat each other
    const byRule = new Map<string, string[]>();
    for (const [k, t] of artifacts) {
      const g = `${t.kind}|rule ${t.alerts[0].rule.id}`;
      byRule.set(g, [...(byRule.get(g) ?? []), k]);
    }
    for (const [g, keys] of byRule) {
      if (keys.length < GROUP_FROM) continue;
      const all = keys.map((k) => artifacts.get(k)!);
      keys.forEach((k) => artifacts.delete(k));
      artifacts.set(g, { ...all[0], label: `${all.length} ${MANY[all[0].kind] ?? all[0].kind}`, path: all.map((t) => t.path).join('\n'), alerts: high(all.flatMap((t) => t.alerts)) });
    }
    const children = [...artifacts.entries()].map(([k, t]): Item => ({
      children: [],
      node: {
        ...node,
        key: `${node.key}|${k}`,
        kind: 'artifact',
        label: t.label ?? artifactLabel(t),
        sublabel: ruleLine(t.alerts[0]),
        isFocal: false,
        isRoot: false,
        eventCount: t.alerts.length,
        alerts: t.alerts,
        ...tagOf(t.alerts, false),
        iconKind: t.icon,
        path: t.path,
        runningTime: dateText(Date.parse(t.alerts[0].timestamp)),
        sha256: t.kind === 'image_load' && !t.label ? sha256Of(String(eventData(t.alerts[0])['hashes'] ?? '')) : '',
        pidText: `${kindName(t.kind)} of ${label}${n.pid ? ` (PID ${n.pid})` : ''}`,
        pid: null,
        tags: `${kindName(t.kind)}`,
        mitre: t.alerts.map(mitreText).find(Boolean) ?? '',
        activitySamples: [],
      },
    }));
    return { node, children };
  });

  // each process under its parent: by GUID, else the nearest one before it a level up
  const index = new Map(procs.map((p, i) => [p.guid, i]));
  const roots: Item[] = [];
  procs.forEach((p, i) => {
    let up = p.parent_guid ? index.get(p.parent_guid) : undefined;
    for (let j = i - 1; up === undefined && j >= 0; j--) if (procs[j].depth < p.depth) up = j;
    if (up === undefined || up === i) roots.push(items[i]);
    else items[up].children.push(items[i]);
  });

  // an alert's own event counts, also when the tree's numbers do not have it
  for (const k of alertedKinds) counts.set(k, Math.max(1, counts.get(k) ?? 0));
  const order = [...counts.keys()];
  const shown = ['dns', 'network', 'registry', 'pipe', 'file'];
  const other = order.filter((k) => !shown.includes(k));
  const totals = shown.map((k) => ({ kind: k, count: counts.get(k) ?? 0, alerted: alertedKinds.has(k) }));
  totals.push({ kind: 'other', count: other.reduce((s, k) => s + (counts.get(k) ?? 0), 0), alerted: other.some((k) => alertedKinds.has(k)) });
  return { ...place(roots, alert, expanded), totals, alerts: [...byGuid.values()].flat() };
}

const ruleLine = (a: Alert) => [`Rule #${a.rule.id}`, mitreText(a).split(' · ')[0]].filter(Boolean).join(' · ');

/** Places the nodes: a column per step, a row per branch, parents in the middle of their children. */
function place(roots: Item[], alert: Alert, expanded: ReadonlySet<string>): Omit<CausalityGraph, 'totals' | 'alerts'> {
  const nodes: CausalityGraphNode[] = [];
  const edges: CausalityEdge[] = [];
  let row = 0;
  let depth = 0;
  // the open alert's branch first, then branches with alerts by their highest level
  const weight = new Map<Item, number>();
  const weigh = (i: Item): number => {
    const w = Math.max(i.node.isFocal || i.node.alerts.some((a) => a.id === alert.id) ? 100 : 0, i.node.alerts[0]?.rule.level ?? 0, ...i.children.map(weigh));
    weight.set(i, w);
    return w;
  };
  roots.forEach(weigh);

  const put = (item: Item, col: number): CausalityGraphNode => {
    const n = item.node;
    depth = Math.max(depth, col);
    n.x = LEFT + col * COL;
    nodes.push(n);
    let kids = [...item.children].sort((a, b) => weight.get(b)! - weight.get(a)!);
    const alerted = kids.filter((k) => weight.get(k)! > 0).length;
    const drawn = Math.min(MAX_CHILDREN, Math.max(1, alerted));
    const hidden = kids.length - drawn;
    // "+1 more" would take the place of the one it hides
    if (hidden > 1) {
      const open = expanded.has(n.key);
      if (!open) kids = kids.slice(0, drawn);
      kids.push({ children: [], node: { ...n, key: `${n.key}|more`, kind: 'more', label: open ? 'show less' : `+${hidden} more`, sublabel: open ? '' : 'click to show', user: '', isFocal: false, isRoot: false, eventCount: 0, alerts: [], severityTag: null, severityKind: 'none', iconKind: 'more' } });
    }
    if (!kids.length) {
      n.y = TOP + row++ * ROW;
      return n;
    }
    const placed = kids.map((k) => put(k, col + 1));
    n.y = Math.round((placed[0].y + placed[placed.length - 1].y) / 2);
    for (const to of placed) edges.push(edge(n, to, to.isFocal || (to.kind === 'artifact' && to.alerts.some((a) => a.id === alert.id))));
    return n;
  };
  roots.forEach((r) => put(r, 0));
  return { nodes, edges, width: 2 * LEFT + depth * COL, height: Math.max(1, row) * ROW + 9 };
}

/** A line with rounded corners. */
function edge(from: CausalityGraphNode, to: CausalityGraphNode, isThreat: boolean): CausalityEdge {
  const [x1, x2, y1, y2] = [from.x + RADIUS, to.x - RADIUS, from.y, to.y];
  const mid = Math.round(x1 + (x2 - x1) * 0.45);
  const r = Math.min(10, Math.abs(y2 - y1) / 2);
  const s = y2 > y1 ? 1 : -1;
  const d = Math.abs(y1 - y2) < 2
    ? `M ${x1} ${y1} L ${x2} ${y2}`
    : `M ${x1} ${y1} H ${mid - r} Q ${mid} ${y1} ${mid} ${y1 + s * r} V ${y2 - s * r} Q ${mid} ${y2} ${mid + r} ${y2} H ${x2}`;
  return { id: `${from.key}>${to.key}`, d, seconds: Math.round(((x2 - x1 + Math.abs(y2 - y1)) / DOT_SPEED) * 10) / 10, isThreat };
}

/** An alert without a process (a log line, a changed file or registry value): the endpoint and what it names. */
function endpointGraph(a: Alert): CausalityGraph {
  const eventId = a.data?.['win']?.['system']?.['eventID'];
  const path = a.decoded?.file_path || a.data?.['syscheck']?.['path'] || '';
  const base = {
    user: a.decoded?.user || '', eventCount: 0, sha256: a.data?.['syscheck']?.['sha256_after'] ?? '', pid: null, tags: '', activitySamples: [], runningTime: dateText(Date.parse(a.timestamp)),
  };
  const root: CausalityGraphNode = {
    ...base, key: 'endpoint', kind: 'endpoint', label: a.agent.name, sublabel: a.agent.ip, x: LEFT, y: TOP, isFocal: false, isRoot: true, alerts: [], severityTag: null, severityKind: 'none',
    iconKind: 'endpoint', path: a.location, pidText: `Agent ${a.agent.id}`, mitre: '', cmd: '', sha256: '',
  };
  const focal: CausalityGraphNode = {
    ...base, key: 'alert', kind: 'artifact', label: path ? baseName(path) : a.decoded?.program_name || (eventId ? `Event ${eventId}` : 'Log event'), sublabel: ruleLine(a), x: LEFT + 2 * COL, y: TOP, isFocal: true, isRoot: false,
    alerts: [a], ...tagOf([a], true), iconKind: path ? 'file' : 'shield', path: path || a.location, pidText: 'No process in this event', mitre: mitreText(a), cmd: a.full_log,
  };
  return { nodes: [root, focal], edges: [edge(root, focal, true)], width: 2 * LEFT + 2 * COL, height: ROW + 9, totals: [], alerts: [a] };
}
