// From the seed outwards: each round gathers everything a link connects to the incident (processes,
// and the accounts, hosts, addresses and domains of logs without processes), asks Jev about each one
// (one candidate per request by default, in parallel), and adds the ones Jev links. Requests contain
// only canonical fields with request-local labels, so the same incident in different telemetry, or
// the same input run twice, produces the same requests.
import type {EntityType, Event, Link, LinkType, ProcessNode} from './model.ts';
import {isInternal} from './entities.ts';
import type {Graph} from './links.ts';
import {identicalMembers, variable, withoutPowerShellNames} from './repeats.ts';
import {compareLinks, conclusiveInjection, describe, EXECUTABLE, injectionCapable, PERSISTENCE_KEY, UNDIRECTED} from './links.ts';
import type {JevClient, JevResponse} from './jev.ts';
import {sha256} from './jev.ts';

export interface InvestigateOptions {
  description: string;
  model: string;
  threshold: number;
  /** The threshold for an account, host, address or domain that nothing outside the incident ever touched
   * (default 0.5, or `threshold` if that is lower). Jev scores such exclusive attacker infrastructure well
   * below processes (0.55-0.77 for WS-02's C2) yet far above common infrastructure (0.05-0.20).
   * It also applies to a relaunch: a process running a file the incident wrote, started by persistence
   * the incident registered (0.76 for WS-03's agent.exe relaunched by its Run key). */
  entityThreshold?: number;
  /** Other members the analyst already confirmed (node keys): they start in the incident beside the seed,
   * from their own start, so one investigation covers them all. */
  confirmed?: string[];
  /** Decisions this close to the threshold are flagged for review: Jev's answer to the identical
   * request varies by a few hundredths, so a fresh run could put them on the other side. */
  margin?: number;
  /** Candidates per request. 1 (the default) makes each decision depend only on that candidate's
   * own evidence; larger batches cost fewer tokens but other candidates in the request sway Jev. */
  batchSize: number;
  maxRounds: number;
  /** Stop asking (and report it) when one round would ask about more processes than this. */
  maxCandidatesPerRound: number;
  /** Ask once for candidates Jev would see as identical apart from PID and start time (default true). */
  group?: boolean;
  /** Called before each round's requests with its candidate groups and a builder for the exact
   * request any batch of them would send (used by bench/jev-batching.ts). */
  onRound?: (round: number, groups: Group[], build: (batch: Group[]) => {body: string; labels: string[]}) => void;
}

/** Clock difference tolerated between sources when ordering an action after a process joined. */
export const SKEW = 2_000_000;

export interface Decision {
  key: string;
  round: number;
  /** How many identical candidates this one answer decided (1 unless grouped). */
  group_size: number;
  probability: number;
  related: boolean;
  /** The threshold this decision used: `entityThreshold` for exclusive infrastructure, else `threshold`. */
  threshold: number;
  /** Within `margin` of the threshold. */
  review: boolean;
  links: Link[];
  request: string;  // SHA-256 of the request body that decided it ('' when no question was asked)
  /** Joined without a question: an incident process injected into it completely (see conclusiveInjection). */
  basis?: 'injection';
}

export interface Investigation {
  incident: string[];        // node keys in the order they joined (seed first)
  /** When each incident process became part of the incident (µs; null when unknown). */
  since: Map<string, number | null>;
  decisions: Map<string, Decision>;  // the latest decision per candidate
  history: Decision[];       // every decision, including re-asks
  rounds: number;
  stopped?: string;          // why the expansion stopped early, if it did
}

interface Context { events: Event[]; nodes: Map<string, ProcessNode>; graph: Graph; activity: Map<string, Activity>; seed: ProcessNode; since: Map<string, number | null>;
  /** The links each member joined through (the seed has none). */
  joined: Map<string, Link[]>;
  /** Members the analyst confirmed alongside the seed. */
  confirmed: Set<string>;
  /** Each member's representative among identical members, for the incident at this size (it only grows). */
  identical?: {size: number; same: Map<string, string>} }

/** Ask Jev outward from the seed until no new process is linked. */
export async function investigate(events: Event[], nodes: Map<string, ProcessNode>, graph: Graph, seedKey: string,
  client: JevClient, options: InvestigateOptions): Promise<Investigation> {
  const seed = nodes.get(seedKey)!;
  const confirmed = [...new Set(options.confirmed ?? [])].filter(k => k !== seedKey && nodes.has(k));
  const incident = [seedKey, ...confirmed], members = new Set(incident);
  const since = new Map<string, number | null>([[seedKey, seed.start ?? seed.firstSeen],
    ...confirmed.map(k => [k, nodes.get(k)!.start ?? nodes.get(k)!.firstSeen] as [string, number | null])]);
  const ctx: Context = {events, nodes, graph, seed, since, activity: new Map(), joined: new Map(), confirmed: new Set(confirmed)};
  // Only what happened after a member joined the incident can carry the incident further. A link seen
  // many times (a host's lookups, a beacon) counts if any of it came after.
  const afterJoining = (member: string, link: Link) => {
    const joined = since.get(member) ?? null;
    const act = UNDIRECTED.has(link.type) ? link.last : link.from === member ? link.act : link.t;
    return joined === null || act === null || act >= joined - SKEW;
  };
  const decisions = new Map<string, Decision>(), history: Decision[] = [];
  const asked = new Map<string, string>();  // candidate -> signature of the links it was last asked with
  let round = 0, stopped: string | undefined;
  for (; round < options.maxRounds;) {
    const candidates = new Map<string, Link[]>();
    for (const member of incident) {
      for (const link of graph.touching.get(member) ?? []) {
        const other = link.from === member ? link.to : link.from;
        if (members.has(other) || (link.to !== other && !UNDIRECTED.has(link.type)) || !afterJoining(member, link)) continue;
        const list = candidates.get(other);
        if (list) list.push(link); else candidates.set(other, [link]);
      }
    }
    const pending = [...candidates].filter(([key, links]) => asked.get(key) !== signature(links));
    if (!pending.length) break;
    for (const [, links] of pending) links.sort(compareLinks(nodes));
    pending.sort(([a, la], [b, lb]) => compareLinks(nodes)(la[0]!, lb[0]!) || describe(nodes.get(a)).localeCompare(describe(nodes.get(b))) || a.localeCompare(b));
    // A complete injection by a member (code written into memory it allocated in the target, or run there by a
    // remote thread, an APC or a hijacked thread) carries the incident into the target as surely as starting it
    // would: the target joins from the injection, without a question. What it did before stays out.
    const injectedBy = (links: Link[]) => links.some(l => l.type === 'injected' && members.has(l.from) && conclusiveInjection(l.detail));
    const direct = pending.filter(([, links]) => injectedBy(links));
    const groups = group(ctx, pending.filter(([, links]) => !injectedBy(links)), options.group ?? true);
    if (groups.length > options.maxCandidatesPerRound) {
      stopped = `round ${round + 1} would ask ${groups.length} questions about ${pending.length} candidates (limit ${options.maxCandidatesPerRound})`;
      break;
    }
    round++;
    options.onRound?.(round, groups, batch => request(ctx, batch, incident, options));
    const batches: Group[][] = [];
    for (let i = 0; i < groups.length; i += options.batchSize) batches.push(groups.slice(i, i + options.batchSize));
    const answered = await Promise.all(batches.map(async batch => {
      const {body, labels} = request(ctx, batch, incident, options);
      const response = await client.ask(body, batch.length);
      return {batch, labels, response, digest: sha256(body)};
    }));
    const joined: string[] = [];
    for (const [key, links] of direct) {
      const decision: Decision = {key, round, group_size: 1, probability: 1, related: true, threshold: thresholdFor(ctx, key, options, links),
        review: false, links, request: '', basis: 'injection'};
      decisions.set(key, decision);
      history.push(decision);
      asked.set(key, signature(links));
      joined.push(key);
    }
    for (const {batch, labels, response, digest} of answered) {
      batch.forEach((g, i) => {
        const probability = readAnswer(response, labels[i]!);
        for (const [key, links] of g.members) {
          const threshold = thresholdFor(ctx, key, options, links);
          const decision: Decision = {key, round, group_size: g.members.length, probability, related: probability >= threshold, threshold,
            review: Math.abs(probability - threshold) < (options.margin ?? 0.05), links, request: digest};
          decisions.set(key, decision);
          history.push(decision);
          asked.set(key, signature(links));
          if (decision.related) joined.push(key);
        }
      });
    }
    for (const key of joined) {
      members.add(key);
      incident.push(key);
      // It joined when the link first reached it after the other side was already in the incident.
      const times = decisions.get(key)!.links.map(l => {
        const other = since.get(l.from === key ? l.to : l.from) ?? null;
        return l.t === null || other === null ? l.t : Math.max(l.t, other);
      }).filter((t): t is number => t !== null);
      since.set(key, times.length ? Math.min(...times) : null);
      ctx.joined.set(key, decisions.get(key)!.links);
    }
    if (!joined.length) break;  // Nothing new joined, so no new links can appear.
  }
  if (!stopped && round >= options.maxRounds) stopped = `stopped after ${options.maxRounds} rounds`;
  return {incident, since, decisions, history, rounds: round, ...(stopped ? {stopped} : {})};
}

export interface Group { members: [string, Link[]][] }

/** Nothing outside the incident ever touched this account, host, address or domain. */
function exclusive(ctx: Context, key: string): boolean {
  const n = ctx.nodes.get(key)!;
  // A job a service did is an action, like a process, not infrastructure: it never takes the lower threshold.
  return n.type !== 'process' && n.type !== 'job' && (ctx.graph.touching.get(key) ?? []).every(l => ctx.since.has(l.from === key ? l.to : l.from));
}

/** The incident's own program started again by its own persistence: a member wrote the file this process
 * runs and a member registered what started it. With no parent in the incident, Jev scores it below its first run. */
function relaunched(ctx: Context, key: string, links: Link[]): boolean {
  if (ctx.nodes.get(key)!.type !== 'process') return false;
  const by = (type: Link['type']) => links.some(l => l.type === type && l.to === key && ctx.since.has(l.from));
  return by('dropped_and_ran') && by('persisted_and_ran');
}

function thresholdFor(ctx: Context, key: string, options: InvestigateOptions, links: Link[] = []): number {
  return exclusive(ctx, key) || relaunched(ctx, key, links) ? Math.min(options.threshold, options.entityThreshold ?? 0.5) : options.threshold;
}

/** Candidates that Jev would see identically apart from PID, start time and PowerShell's own generated names share one question. */
function group(ctx: Context, pending: [string, Link[]][], enabled: boolean): Group[] {
  if (!enabled) return pending.map(member => ({members: [member]}));
  const groups = new Map<string, Group>();
  for (const [key, links] of pending) {
    const {pid: _pid, started: _started, ended: _ended, first_seen: _first, last_seen: _last, events: _events, ...what} = summary(ctx, key) as Record<string, unknown>;
    // Jobs a service repeats (an updater's downloads) differ only in generated names: one question for them.
    if (Array.isArray(what.did)) what.did = (what.did as string[]).map(text => variable(text));
    const {since: _since, ...did} = activity(ctx, key, firstLink(links));
    // Every PowerShell start leaves names of its own making; they must not turn each run of a task into a question.
    for (const list of ['wrote', 'pipes'] as const) {
      const names = (did as Partial<Activity>)[list];
      if (Array.isArray(names)) (did as Partial<Activity>)[list] = names.map(withoutPowerShellNames);
    }
    const id = JSON.stringify([what, links.map(l => [l.type, sameAs(ctx, l.from === key ? l.to : l.from), l.detail]), did]);
    const g = groups.get(id);
    if (g) g.members.push([key, links]); else groups.set(id, {members: [[key, links]]});
  }
  return [...groups.values()];
}

/** Who is on the other end of a link, for sharing a question: an address, domain, account or host itself; a
 * process by what it ran, so the children of a loop's runs (one parent process per run) share one question. */
const sameAs = (ctx: Context, key: string): string => {
  const n = ctx.nodes.get(key);
  return n?.type === 'process' ? JSON.stringify(['process', n.name, n.path, n.cmd, n.user, n.sha256, n.host]) : key;
};

/** When the earliest link reached a candidate: what it did from then on is what matters. */
const firstLink = (links: Link[]): number | null => {
  const times = links.map(l => l.t).filter((t): t is number => t !== null);
  return times.length ? Math.min(...times) : null;
};

const signature = (links: Link[]) => links.map(l => `${l.type}|${l.from}|${l.to}`).sort().join(',');

function readAnswer(response: JevResponse, label: string): number {
  const p = response.answers[label]?.noul;
  if (typeof p !== 'number' || !Number.isFinite(p) || p < 0 || p > 1) {
    throw new Error(`Jev returned an unusable answer for ${label}; no decision was assumed`);
  }
  return p;
}

// ---- What Jev sees ---------------------------------------------------------------------------

/** "+1d 02:03:04" from the seed's start, whole seconds, so sub-second clock differences between sources vanish. */
export function relative(t: number | null, origin: number | null): string | null {
  if (t === null || origin === null) return null;
  const total = Math.trunc((t - origin) / 1e6), sign = total < 0 ? '-' : '+', s = Math.abs(total);
  const days = Math.floor(s / 86400), hms = [Math.floor(s / 3600) % 24, Math.floor(s / 60) % 60, s % 60].map(x => String(x).padStart(2, '0')).join(':');
  return `${sign}${days ? `${days}d ` : ''}${hms}`;
}

const clip = (s: string | undefined, n: number) => s === undefined ? undefined : s.length > n ? `${s.slice(0, n)}…` : s;
const compact = <T extends object>(o: T): T => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined && v !== null &&
  !(Array.isArray(v) && !v.length))) as T;

interface Activity {
  since?: string | null;
  children: string[]; child_count: number;
  wrote: string[]; write_count: number;
  network: string[]; dns: string[];
  registry: string[]; injected_into: string[]; opened: string[]; accessed: string[]; pipes: string[];
}
const SAMPLES = 5;
const importantFirst = (items: [boolean, string][]) => [...items.filter(([x]) => x), ...items.filter(([x]) => !x)].map(([, v]) => v);

/**
 * What a process did from `from` on (everything when null), as bounded samples: the items that
 * matter most first (executables and scripts written, persistence keys set), then by time. The
 * same input always gives the same summary.
 */
function activity(ctx: Context, key: string, from: number | null): Activity | EntityActivity {
  const id = `${key}@${from}`;
  const cached = ctx.activity.get(id);
  if (cached) return cached;
  const n = ctx.nodes.get(key)!;
  if (n.type !== 'process') return entityActivity(ctx, n, from, id);
  const after = (t: number | null) => from === null || t === null || t >= from - SKEW;
  const wrote: [boolean, string][] = [], registry: [boolean, string][] = [];
  const a: Activity = {children: [], child_count: 0, wrote: [], write_count: 0, network: [], dns: [], registry: [], injected_into: [], opened: [], accessed: [], pipes: []};
  const add = (list: string[], value: string | undefined, max = SAMPLES) => { if (value && list.length < max && !list.includes(value)) list.push(value); };
  for (const i of n.events) {
    const e = ctx.events[i]!;
    if (!after(e.t)) continue;
    switch (e.kind) {
      case 'file_create': a.write_count++; if (e.file_path) wrote.push([EXECUTABLE.test(e.file_path), e.file_path]); break;
      case 'network': add(a.network, [e.net?.domain ?? e.net?.ip, e.net?.port].filter(x => x !== undefined).join(':')); break;
      case 'dns': add(a.dns, e.net?.domain); break;
      case 'registry_set': if (e.reg?.key) registry.push([PERSISTENCE_KEY.test(e.reg.key), `${e.reg.key} = ${clip(e.reg.value, 160) ?? ''}`]); break;
      case 'pipe_create': case 'pipe_connect': add(a.pipes, e.pipe, 3); break;
      case 'process_access':  // Handles that cannot inject but can read, such as credential access to lsass.exe.
        if (e.access !== undefined && !injectionCapable(e.access)) add(a.accessed, `${e.target?.name ?? e.target?.path ?? 'a process'} (0x${e.access.toString(16)})`);
        break;
    }
  }
  for (const value of importantFirst(wrote)) add(a.wrote, value);
  for (const value of importantFirst(registry)) add(a.registry, value, 3);
  for (const link of ctx.graph.touching.get(key) ?? []) {
    if (link.from !== key || !after(link.act)) continue;
    const other = ctx.nodes.get(link.to)?.name;
    if (link.type === 'spawned') { a.child_count++; add(a.children, other); }
    if (link.type === 'injected') add(a.injected_into, other);
    if (link.type === 'opened_for_injection') add(a.opened, other && `${other} (${link.detail})`);
  }
  if (from !== null) a.since = relative(from, ctx.seed.start ?? ctx.seed.firstSeen);
  ctx.activity.set(id, a);
  return a;
}

// ---- Entities other than processes -------------------------------------------------------------

const TYPE_NAME: Record<EntityType, string> = {process: 'process', host: 'host', user: 'account', ip: 'IP address', domain: 'domain',
  job: 'job a system service carried out for a process'};
const PLURAL: Record<EntityType, string> = {process: 'processes', host: 'hosts', user: 'accounts', ip: 'addresses', domain: 'domains', job: 'jobs'};

/** How a link reads from one of its ends ("contacted by", "logged on to"...). */
const RELATION: Partial<Record<LinkType, [string, string]>> = {  // [as the link's source, as its target]
  contacted: ['contacted', 'contacted by'],
  logged_on: ['logged on to', 'logons by accounts'],
  logon_from: ['logged on to', 'logons from'],
  used_account: ['logged on as', 'logons from'],
  failed_logon: ['failed to log on as', 'failed logons from'],
  requested: ['sent web requests to', 'web requests from'],
  pipe: ['shares a named pipe with', 'shares a named pipe with'],
  requested_job: ['requested', 'requested by'],
  carried_out: ['carried out', 'carried out by'],
  handed_off: ['wrote a file moved on by', 'moved on a file written by'],
  persists: ['runs a program registered by', 'registered a program run by'],
  near_in_time: ['acted seconds before', 'followed, seconds later (timing only), activity by'],
};

interface EntityActivity { since?: string | null; [relation: string]: unknown }

const nodeLabel = (n: ProcessNode | undefined): string =>
  !n ? '?' : n.type === 'process' ? `${n.name ?? '?'} (${n.pid ?? '?'})` : n.name ?? n.key;

/** Who an account, host, address or domain dealt with from `from` on: each relation with a count and examples. */
function entityActivity(ctx: Context, n: ProcessNode, from: number | null, id: string): EntityActivity {
  const by = new Map<string, Set<string>>();
  for (const link of ctx.graph.touching.get(n.key) ?? []) {
    if (from !== null && link.t !== null && link.t < from - SKEW) continue;
    const relation = RELATION[link.type]?.[link.from === n.key ? 0 : 1];
    if (!relation) continue;
    const other = ctx.nodes.get(link.from === n.key ? link.to : link.from);
    const set = by.get(relation) ?? new Set<string>();
    set.add(`${TYPE_NAME[other?.type ?? 'process']} ${nodeLabel(other)}`);
    by.set(relation, set);
  }
  const a: EntityActivity = {};
  for (const [relation, others] of [...by].sort(([x], [y]) => x.localeCompare(y))) a[relation] = {count: others.size, examples: [...others].slice(0, SAMPLES)};
  if (from !== null) a.since = relative(from, ctx.seed.start ?? ctx.seed.firstSeen);
  ctx.activity.set(id, a as never);
  return a;
}

/** An account, host, address or domain as Jev sees it, with its prevalence across the whole input: an
 * address that hundreds of processes and hosts contact is common infrastructure, one only the incident
 * touches is not. */
function entitySummary(ctx: Context, n: ProcessNode) {
  const origin = ctx.seed.start ?? ctx.seed.firstSeen;
  const seen = new Map<EntityType, Set<string>>();
  for (const link of ctx.graph.touching.get(n.key) ?? []) {
    const other = ctx.nodes.get(link.from === n.key ? link.to : link.from);
    if (!other) continue;
    const set = seen.get(other.type) ?? new Set<string>();
    set.add(other.key);
    seen.set(other.type, set);
  }
  let last: number | null = null;
  for (const i of n.events) { const t = ctx.events[i]!.t; if (t !== null && (last === null || t > last)) last = t; }
  // The same counts without the incident's own members: "none" means only the incident ever touched it.
  const outside = [...seen].map(([type, keys]) => [type, [...keys].filter(k => !ctx.since.has(k)).length] as const).filter(([, n]) => n > 0);
  return compact({
    type: TYPE_NAME[n.type], name: n.name,
    scope: n.type === 'ip' ? (isInternal(n.name ?? '') ? 'internal' : 'external') : undefined,
    first_seen: relative(n.firstSeen, origin), last_seen: relative(last, origin), events: n.events.length,
    seen_with: Object.fromEntries([...seen].sort(([a], [b]) => a.localeCompare(b)).map(([type, keys]) => [PLURAL[type], keys.size])),
    seen_outside_incident: outside.length ? Object.fromEntries(outside.sort(([a], [b]) => a.localeCompare(b)).map(([type, n]) => [PLURAL[type], n])) : 'none',
  });
}

/** Any candidate as Jev sees it. */
function summary(ctx: Context, key: string) {
  const n = ctx.nodes.get(key)!;
  if (n.type === 'process') return {type: 'process', ...processSummary(ctx, key)};
  return n.type === 'job' ? {...entitySummary(ctx, n), did: jobActions(ctx, n)} : entitySummary(ctx, n);
}

/** What a job a system service carried out did: the request its log records and the files it wrote. */
function jobActions(ctx: Context, n: ProcessNode): string[] {
  const out: string[] = [];
  const note = (s: string) => { if (out.length < 8 && !out.includes(s)) out.push(s); };
  for (const i of n.events) {
    const e = ctx.events[i]!;
    if (e.kind === 'broker_request' && e.broker) {
      const b = e.broker;
      note(`${b.service} job${b.title ? ` "${b.title}"` : ''} requested by ${e.proc.path ?? e.proc.name ?? 'a process'}${e.proc.pid !== undefined ? ` (${e.proc.pid})` : ''}` +
        `${b.dest ? `: copy ${b.source ?? '?'} to ${b.dest}` : ''}`);
    } else if (e.kind === 'file_create' && e.file_path) note(`wrote ${e.file_path}${e.file_from ? ` (renamed from ${e.file_from})` : ''}`);
    else if (e.kind === 'registry_set' && e.reg?.key) note(`set ${e.reg.key} = ${clip(e.reg.value, 160) ?? ''}`);
  }
  return out;
}

function processSummary(ctx: Context, key: string) {
  const n = ctx.nodes.get(key)!, origin = ctx.seed.start ?? ctx.seed.firstSeen;
  const parent = n.parent ? ctx.nodes.get(n.parent) : undefined;
  return compact({
    name: n.name, path: n.path, command_line: clip(n.cmd, 600), pid: n.pid, user: n.user, sha256: n.sha256,
    host: n.host !== ctx.seed.host ? n.host : undefined,
    started: n.start !== null ? relative(n.start, origin) : `before the logs (first seen ${relative(n.firstSeen, origin) ?? 'unknown'})`,
    ended: relative(n.end, origin), parent: parent?.name,
  });
}

/** What a link says about a candidate, from the candidate's side. Links between processes always
 * point at the candidate; links between other entities can point either way. */
function linkText(type: LinkType, candidateIsTarget: boolean): string {
  switch (type) {
    case 'spawned': return 'started this process';
    case 'injected': return 'injected code into this process';
    case 'opened_for_injection': return 'opened this process with injection-capable access';
    case 'dropped_and_ran': return 'wrote the file this process was started from';
    case 'dropped_and_loaded': return 'wrote a DLL this process loaded';
    case 'pipe': return 'shares a named pipe with this candidate';
    case 'persisted_and_ran': return 'registered persistence that later started this process';
    case 'requested_job': return candidateIsTarget ? 'asked a system service to carry out this job' : 'is a job this process asked a system service to carry out';
    case 'carried_out': return candidateIsTarget ? 'is the shared system service process that carried out this job' : 'is a job this system service process carried out';
    case 'handed_off': return candidateIsTarget ? 'wrote the file this candidate then copied or renamed' : 'copied or renamed a file this candidate wrote';
    case 'persists': return candidateIsTarget ? 'runs (or wrote) the program this candidate registered to start automatically'
      : 'registered this candidate\'s program to start automatically';
    case 'near_in_time': return candidateIsTarget
      ? 'acted seconds before a system service started (or acted) to do this job; nothing records who asked for it (timing only)'
      : 'is a job a system service did seconds after this candidate acted; nothing records who asked for it (timing only)';
    case 'contacted': return candidateIsTarget ? 'contacted this candidate' : 'was contacted by this candidate';
    case 'logged_on': return candidateIsTarget ? 'logged on to this candidate' : 'is a host this account logged on to';
    case 'logon_from': return candidateIsTarget ? 'logged on to this candidate' : 'received a logon from this candidate';
    case 'used_account': return candidateIsTarget ? 'logged on using this account' : 'is an account this candidate logged on as';
    case 'failed_logon': return candidateIsTarget ? 'tried and failed to log on as this account' : 'is an account this candidate failed to log on as';
    case 'requested': return candidateIsTarget ? 'sent web requests to this candidate' : 'received web requests from this candidate';
  }
}

// Only relatedness is asked. How a process is linked is already recorded exactly by its links, and a
// Choice between overlapping bases (a dropped file run as a child is both lineage and artifact)
// changed between identical requests in the live batching check.
const question = (label: string) => ({
  [label]: {type: 'noul', instructions: `Is candidate ${label} part of the same incident as the seed, with the attacker's activity continuing through it?`,
    criteria: {true: 'Same incident: the links and activity show the attacker\'s activity continuing through this candidate (a process, account, host, address, domain, or a job a system service carried out)',
      false: 'Independent, benign or common activity (such as widely used infrastructure), or not enough evidence to link it'}},
});

/** How an incident member joined: the links that brought it in, from the members they came from (at most three). */
function joinedVia(ctx: Context, key: string): {what: string; from: string}[] | undefined {
  if (ctx.confirmed.has(key)) return [{what: 'confirmed by the analyst as part of this incident', from: 'analyst'}];
  const links = ctx.joined.get(key);
  return links?.length ? links.slice(0, 3).map(l => ({what: linkText(l.type, l.to === key), from: nodeLabel(ctx.nodes.get(l.from === key ? l.to : l.from))})) : undefined;
}

/** The exact request body for one batch, and the label of each candidate in it. */
interface ShownLink { from: string | undefined; what: string; t: number | null; last: number | null; count: number; detail: string | undefined }

/** Links that read the same once folded runs share a label (every run's lookup of one domain) are one link,
 * with how many times and when first and last: one per run would grow the request with every run. */
function sameLinks(links: ShownLink[]): ShownLink[] {
  const merged = new Map<string, ShownLink>();
  for (const l of links) {
    const id = JSON.stringify([l.from, l.what, l.detail]), m = merged.get(id);
    if (!m) { merged.set(id, {...l}); continue; }
    m.count += l.count;
    if (l.t !== null && (m.t === null || l.t < m.t)) m.t = l.t;
    if (l.last !== null && (m.last === null || l.last > m.last)) m.last = l.last;
  }
  return [...merged.values()];
}

function request(ctx: Context, batch: Group[], incident: string[], options: InvestigateOptions): {body: string; labels: string[]} {
  const origin = ctx.seed.start ?? ctx.seed.firstSeen;
  // Incident processes this batch's links come from, labelled in the order they joined (seed first). A shared
  // question shows its first member's links, so only their sources: not one per run of a loop.
  const sources = new Set(batch.flatMap(g => { const [key, links] = g.members[0]!; return links.map(l => l.from === key ? l.to : l.from); }));
  const label = new Map<string, string>([[ctx.seed.key, 'seed']]);
  const involved = incident.filter(k => k !== ctx.seed.key && sources.has(k));
  // The same process again (a scheduled task's every run) is one member, as in the report: each repeat would
  // otherwise be its own entry, and a recurring task grows the request past the model's limit within a day.
  // Identity is judged across the whole incident, so a fresh launcher per run still makes its children identical;
  // each entry counts only the runs this question involves, and shows the earliest of them. Identity here is strict
  // (the exact command, a known executable): the model reads each command, and differing ones must each reach it. Only a one-candidate
  // question folds (the default): with several, different runs' children would seem to share one parent run.
  const at = (k: string) => { const n = ctx.nodes.get(k)!; return n.start ?? n.firstSeen ?? Infinity; };
  const byStart = (a: string, b: string) => at(a) - at(b);
  if (batch.length === 1 && ctx.identical?.size !== incident.length)
    ctx.identical = {size: incident.length, same: identicalMembers([...incident].sort(byStart), ctx.nodes, k => ctx.joined.get(k),
      new Set([ctx.seed.key, ...ctx.confirmed]), true)};
  const same = batch.length === 1 ? ctx.identical!.same : new Map<string, string>();
  // Runs fold only when they reach the candidate the same way: one that wrote a file and one that started it stay apart,
  // and so do one that touched the candidate only after it joined the incident and one that did before.
  const reachOf = new Map<string, string[]>();
  if (batch.length === 1) {
    const [asked, toAsked] = batch[0]!.members[0]!;
    for (const l of toAsked) {
      const other = l.from === asked ? l.to : l.from, since = ctx.since.get(other);
      const how = JSON.stringify([l.type, l.to === asked, l.detail ?? null, since != null && l.t !== null && l.t < since]), seen = reachOf.get(other);
      if (seen) seen.push(how); else reachOf.set(other, [how]);
    }
  }
  const reach = (k: string) => (reachOf.get(k) ?? []).sort().join();
  const groups = new Map<string, string[]>();
  for (const k of [...involved].sort(byStart)) {
    const group = JSON.stringify([same.get(k) ?? k, batch.length === 1 ? reach(k) : '']), all = groups.get(group);
    if (all) all.push(k); else groups.set(group, [k]);
  }
  const runs = new Map([...groups.values()].map(all => [all[0]!, all]));
  const heads = involved.filter(k => runs.has(k));
  heads.forEach((k, i) => label.set(k, `I${i + 1}`));
  for (const all of groups.values()) for (const k of all) label.set(k, label.get(all[0]!)!);
  const labels = batch.map((_, i) => `C${i + 1}`);
  const candidates: Record<string, unknown> = {};
  batch.forEach((g, i) => {
    const [key, links] = g.members[0]!;
    const repeats = g.members.length > 1 ? compact({occurrences: g.members.length,
      first_started: relative(ctx.nodes.get(key)!.start, origin), last_started: relative(ctx.nodes.get(g.members.at(-1)![0])!.start, origin)}) : {};
    candidates[labels[i]!] = {
      ...summary(ctx, key), ...repeats,
      links: sameLinks(links.map(l => ({from: label.get(l.from === key ? l.to : l.from), what: linkText(l.type, l.to === key),
        t: l.t, last: l.last, count: l.count, detail: clip(l.detail, 200)}))).map(l => compact({from: l.from, what: l.what,
        at: relative(l.t, origin), ...(l.count > 1 ? {times: l.count, last: relative(l.last, origin)} : {}), detail: l.detail})),
      activity: compact(activity(ctx, key, firstLink(links))),
    };
  });
  const state = {
    analyst_context: options.description,
    seed: {...summary(ctx, ctx.seed.key), activity: compact(activity(ctx, ctx.seed.key, null))},
    incident: Object.fromEntries(heads.map(k => {
      const all = runs.get(k)!;
      const repeats = all.length > 1 ? compact({occurrences: all.length, first_started: relative(ctx.nodes.get(all[0]!)!.start, origin),
        last_started: relative(ctx.nodes.get(all.at(-1)!)!.start, origin)}) : {};
      // The earliest run to start need not be the first to join: the member joined when, and how, its first run to join did.
      const first = all.reduce((a, r) => (ctx.since.get(r) ?? Infinity) < (ctx.since.get(a) ?? Infinity) ? r : a);
      // A folded entry stands for several processes: one run's PID, start and end would not describe the others.
      const {pid: _pid, started: _started, ended: _ended, ...shared} = summary(ctx, k) as Record<string, unknown>;
      return [label.get(k)!, compact({...all.length > 1 ? shared : summary(ctx, k), ...repeats, joined_incident: relative(ctx.since.get(first) ?? null, origin),
        joined_via: joinedVia(ctx, first)})];
    })),
    candidates,
  };
  const questions = Object.assign({}, ...labels.map(question));
  return {body: JSON.stringify({model: options.model, state, questions}), labels};
}

// ---- Direct adjudication: "Is this part of the intrusion?" ----------------------------------------

export interface PathStep { from: string; what: string; to: string; at: string | null; detail?: string }
export interface Determination {
  item: string;
  /** The node the item resolved to (a process, job or other entity), when it resolved to one. */
  node?: string;
  name?: string;
  member: boolean;
  determination: 'part_of_intrusion' | 'not_part' | 'undetermined';
  probability?: number;
  threshold: number;
  /** Up to three shortest routes from the incident to the item, each hop with the evidence that makes it. */
  paths: PathStep[][];
  reason?: string;
  request?: string;
}

const MAX_DEPTH = 4;

const intrusionQuestion = {
  Q: {type: 'noul', instructions: 'Is this item part of the intrusion?',
    criteria: {true: 'Part of the intrusion: attacker activity, or a direct effect of it, carried to this item through the routes shown',
      false: 'Not part of the intrusion: independent, benign, operator or routine system activity, or not enough evidence to tie it to the attacker'}},
};

/**
 * For each item (one or more nodes it resolved to), find how the incident reaches it (lineage, injection, a job a
 * service did for an incident process, a file handed on, a program registered to start, or timing only) and ask
 * Jev the single question "Is this item part of the intrusion?". Items nothing in the incident reaches are
 * undetermined without a question.
 */
export async function adjudicate(events: Event[], nodes: Map<string, ProcessNode>, graph: Graph, seedKey: string, investigation: Investigation,
  items: {item: string; keys: string[]}[], client: JevClient, options: InvestigateOptions): Promise<Determination[]> {
  const seed = nodes.get(seedKey)!, origin = seed.start ?? seed.firstSeen;
  const members = new Set(investigation.incident), since = investigation.since;
  const joined = new Map<string, Link[]>();
  for (const d of investigation.decisions.values()) if (d.related && members.has(d.key)) joined.set(d.key, d.links);
  const ctx: Context = {events, nodes, graph, seed, since, activity: new Map(), joined, confirmed: new Set(options.confirmed ?? [])};
  const afterJoining = (member: string, link: Link) => {
    const at = since.get(member) ?? null;
    const act = UNDIRECTED.has(link.type) ? link.last : link.from === member ? link.act : link.t;
    return at === null || act === null || act >= at - SKEW;
  };
  // Breadth-first from every member at once, through non-members, over the links the investigation follows.
  const prev = new Map<string, {node: string; link: Link} | null>(), depth = new Map<string, number>();
  let frontier = [...members];
  for (const m of members) { prev.set(m, null); depth.set(m, 0); }
  for (let d = 1; d <= MAX_DEPTH && frontier.length; d++) {
    const next: string[] = [];
    for (const x of frontier) {
      for (const link of graph.touching.get(x) ?? []) {
        const other = link.from === x ? link.to : link.from;
        if (prev.has(other) || (link.to !== other && !UNDIRECTED.has(link.type)) || (members.has(x) && !afterJoining(x, link))) continue;
        prev.set(other, {node: x, link}); depth.set(other, d); next.push(other);
      }
    }
    frontier = next;
  }
  // Links into each node (graph.touching indexes directed links only by where they leave from).
  const incoming = new Map<string, Link[]>();
  for (const link of graph.links) for (const end of UNDIRECTED.has(link.type) ? [link.to, link.from] : [link.to]) {
    const list = incoming.get(end); if (list) list.push(link); else incoming.set(end, [link]);
  }
  const labels = new Map<string, string>([[seedKey, 'seed']]);
  const label = (key: string, item: string) => {
    if (key === item) return 'item';
    let l = labels.get(key);
    if (!l) { l = members.has(key) ? `I${[...labels.values()].filter(v => v.startsWith('I')).length + 1}` : `N${[...labels.values()].filter(v => v.startsWith('N')).length + 1}`; labels.set(key, l); }
    return l;
  };
  const step = (link: Link, from: string, to: string, item: string): PathStep => compact({from: label(from, item), to: label(to, item),
    what: linkText(link.type, link.to === to), at: relative(link.t, origin), detail: clip(link.detail, 200)}) as PathStep;
  const route = (end: string, last: {node: string; link: Link}, item: string): PathStep[] => {
    const steps = [step(last.link, last.node, end, item)];
    for (let at = last.node, p = prev.get(at); p; at = p.node, p = prev.get(at)) steps.unshift(step(p.link, p.node, at, item));
    return steps;
  };
  const out: Determination[] = [];
  for (const {item, keys} of items) {
    labels.clear(); labels.set(seedKey, 'seed');
    const key = [...keys].sort((a, b) => (depth.get(a) ?? Infinity) - (depth.get(b) ?? Infinity) || a.localeCompare(b))[0];
    const n = key ? nodes.get(key) : undefined;
    const threshold = key ? thresholdFor(ctx, key, options) : options.threshold;
    if (!key || !n) { out.push({item, member: false, determination: 'undetermined', threshold, paths: [], reason: 'the item matches nothing in the input'}); continue; }
    const member = members.has(key);
    const paths: PathStep[][] = [];
    if (member) {
      for (const l of (joined.get(key) ?? []).slice(0, 3)) { const other: string = l.from === key ? l.to : l.from, before = prev.get(other); paths.push([...(before ? route(other, before, key) : []), step(l, other, key, key)]); }
    } else if (prev.has(key)) {
      // Each distinct last hop into the item from a reached node, shortest first.
      const lasts: {node: string; link: Link}[] = [];
      for (const link of incoming.get(key) ?? []) {
        const other: string = link.from === key ? link.to : link.from;
        if (!prev.has(other) || other === key || (link.to !== key && !UNDIRECTED.has(link.type))) continue;
        if (members.has(other) && !afterJoining(other, link)) continue;
        if ((depth.get(other) ?? Infinity) >= (depth.get(key) ?? 0)) continue;
        lasts.push({node: other, link});
      }
      lasts.sort((a, b) => (depth.get(a.node)! - depth.get(b.node)!) || compareLinks(nodes)(a.link, b.link));
      for (const last of lasts.slice(0, 3)) paths.push(route(key, last, key));
    }
    if (!member && !paths.length) {
      out.push({item, node: key, name: n.name, member, determination: 'undetermined', threshold, paths, reason: 'nothing in the incident links to it'});
      continue;
    }
    const involved = [...labels.entries()].filter(([k]) => k !== key);
    const state = {
      analyst_context: options.description,
      seed: {...summary(ctx, seedKey), activity: compact(activity(ctx, seedKey, null))},
      incident: Object.fromEntries(involved.filter(([k]) => members.has(k) && k !== seedKey).map(([k, l]) =>
        [l, compact({...summary(ctx, k), joined_incident: relative(since.get(k) ?? null, origin), joined_via: joinedVia(ctx, k)})])),
      in_between: Object.fromEntries(involved.filter(([k]) => !members.has(k)).map(([k, l]) => [l, summary(ctx, k)])),
      item: {...summary(ctx, key), activity: compact(activity(ctx, key, null)), ...(member ? {already_in_incident: true} : {})},
      routes: paths,
    };
    const body = JSON.stringify({model: options.model, state, questions: intrusionQuestion});
    const response = await client.ask(body, 1);
    const probability = readAnswer(response, 'Q'), margin = options.margin ?? 0.05;
    const determination = Math.abs(probability - threshold) < margin ? 'undetermined' : probability >= threshold ? 'part_of_intrusion' : 'not_part';
    out.push({item, node: key, name: n.name, member, determination, probability, threshold, paths,
      ...(determination === 'undetermined' ? {reason: `within ±${margin} of the ${threshold} threshold`} : {}), request: sha256(body)});
  }
  return out;
}
