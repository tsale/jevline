// Typed links between processes: every observed way one process can carry an execution chain
// into another. Links are candidates only; Jev decides which belong to the incident.
import type {Event, Link, LinkType, ProcessNode} from './model.ts';
import type {Processes} from './identity.ts';
import {timeOrder} from './identity.ts';
import {addEntities} from './entities.ts';

const PROCESS_CREATE_THREAD = 0x2, PROCESS_VM_OPERATION = 0x8, PROCESS_VM_WRITE = 0x20, PROCESS_CREATE_PROCESS = 0x80;
/** A process started this soon after another opened its parent with create-process rights was started through that handle. */
const THROUGH_HANDLE = 5_000_000;
const ALL_ACCESS = [0x1fffff, 0x1f0fff];
const SKEW = 2_000_000;  // µs of clock difference tolerated between sources
const EVIDENCE = 3;

/** Access rights that allow writing code into another process or starting a thread in it. */
export const injectionCapable = (mask: number): boolean =>
  ALL_ACCESS.some(all => (mask & all) === all) || (mask & PROCESS_CREATE_THREAD) !== 0 ||
  (mask & (PROCESS_VM_WRITE | PROCESS_VM_OPERATION)) === (PROCESS_VM_WRITE | PROCESS_VM_OPERATION);

/** Paths compared case-insensitively, ignoring slash direction and how the volume is written: "C:\\x",
 * "\\\\?\\C:\\x" and an EDR's "\\Device\\HarddiskVolume3\\x" are the same file. */
/** Injection steps that put code in another process (a write or a mapped view) and that run it there (a remote
 * thread, an APC, a hijacked thread context). */
const WRITES = /^(WriteProcessMemory|NtWriteVirtualMemory|NtMapViewOfSection|MapViewOfFile\w*)$/i;
const RUNS = /^(CreateRemoteThread\w*|NtCreateThreadEx|QueueUserAPC\w*|NtQueueApcThread\w*|SetThreadContext|Wow64SetThreadContext|NtSetContextThread)$/i;
/** Techniques an injection's records prove on their own: the target's image replaced by the process that created
 * it, or code the sensor recognised as shellcode written or run in the target. */
const HOLLOWING = 'process hollowing', SHELLCODE = 'shellcode';

/** An injection the records show completely: code run in the target (a remote thread, an APC or a hijacked
 * thread), code written into memory allocated there, process hollowing or shellcode. `detail` is an `injected`
 * link's steps and, in brackets, the techniques they show ("WriteProcessMemory + SetThreadContext (process
 * hollowing)"). A write alone (debuggers and security products write into other processes) is not. */
export const conclusiveInjection = (detail: string | undefined): boolean => {
  const [, how = '', techniques = ''] = /^(.*?)(?: \(([^()]*)\))?$/.exec(detail ?? '') ?? [];
  if (techniques.split(', ').some(t => t === HOLLOWING || t === SHELLCODE)) return true;
  const steps = how.split(' + ');
  return steps.some(s => RUNS.test(s)) || steps.some(s => WRITES.test(s)) && steps.includes('VirtualAllocEx');
};

export const pathKey = (path: string): string => path.trim().replace(/^\\\\\?\\/, '').replace(/\//g, '\\').toLowerCase()
  .replace(/^\\device\\harddiskvolume\d+(?=\\)/, '').replace(/^[a-z]:(?=\\)/, '');

/** A pipe's name, compared case-insensitively, or undefined when the record names no pipe: a source's label for an
 * unnamed one (Sysmon writes "<Anonymous Pipe>"), a dash, or a pipe root with nothing after it. Every process with
 * a redirected handle has such a pipe, so the label says nothing about who shares it. A real name keeps its leading
 * backslash in these sources, so a pipe actually called "\<Anonymous Pipe>" still counts. */
export function pipeKey(pipe: string | undefined): string | undefined {
  const unnamed = !pipe || /^(<[^\\]*>|-|\\*|\\device\\namedpipe\\*|\\\\[.?]\\pipe\\*)$/i.test(pipe.trim());
  return unnamed ? undefined : pipe.toLowerCase();
}

// Launchers that persistence often wraps around the real payload ("cmd.exe /c start payload.exe").
const LAUNCHERS = /\\(cmd|powershell|pwsh|rundll32|regsvr32|wscript|cscript|mshta|conhost|explorer)\.exe$/i;

/** The payload paths a registry value, service image path or task command launches: the
 * executables it names, leaving out launchers like cmd.exe when it names something else too. */
export function launchedPaths(text: string | undefined): string[] {
  if (!text) return [];
  const found = new Set<string>();
  for (const m of text.matchAll(/([a-z]:\\[^"<>|*?\r\n]*?\.(?:exe|dll|com|scr|bat|cmd|ps1|vbs|js|hta))(?=$|[\s",])/gi)) found.add(pathKey(m[1]!));
  const payloads = [...found].filter(p => !LAUNCHERS.test(p));
  return payloads.length ? payloads : [...found];
}

/** Files that can run: programs, libraries and scripts. */
export const EXECUTABLE = /\.(exe|dll|sys|scr|com|ps1|psm1|bat|cmd|vbs|vbe|js|jse|hta|lnk|msi|jar)$/i;

/** Registry locations that make Windows start a program at boot, logon or another trigger. */
export const PERSISTENCE_KEY = new RegExp('\\\\(' + [
  'Run', 'RunOnce', 'RunOnceEx', 'RunServices', 'RunServicesOnce', 'Policies\\\\Explorer\\\\Run',
  'Winlogon\\\\(Userinit|Shell|Notify)', 'Environment\\\\UserInitMprLogonScript', 'Image File Execution Options\\\\[^\\\\]+\\\\Debugger',
  'SilentProcessExit', 'AppInit_DLLs', 'Services\\\\[^\\\\]+\\\\(ImagePath|Parameters\\\\ServiceDll)',
  'Shell Folders\\\\Startup', 'Command Processor\\\\AutoRun', 'Schedule\\\\TaskCache',
].join('|') + ')(\\\\|$)', 'i');

/** Link types followed in both directions (either end may already be in the incident): a C2 address
 * reached from an incident process leads to every later process or host that contacts it, an attacker
 * address to the accounts it used and the hosts it reached, and so on. */
/** Files Windows runs at a user's logon just for being there: the per-user and all-users Startup folders. */
export const STARTUP = /\\start menu\\programs\\startup\\[^\\]+$/i;

/** App-compatibility inventory (written by Windows itself, later) names each shortcut's target. */
const SHORTCUT = /\\InventoryApplicationShortcut\\([^\\]+)\\(ShortcutPath|ShortcutTargetPath)$/i;

/** How long after a job's last request record its service may still write the job's files. */
const JOB_WINDOW = 300_000_000;
/** Timing-only fallback: how long before a service started on demand (or acted) another process's action may be. */
export const TIMING = 10_000_000;

/** Shared Windows processes that act for other programs: a service host (svchost.exe -s <service>), the service
 * control manager, WMI's provider host and COM surrogates. What they do for one request is a job, not theirs. */
export function brokerService(n: ProcessNode | undefined): string | undefined {
  if (n?.type !== 'process') return undefined;
  const name = (n.name ?? (n.path ? n.path.split('\\').pop() : '') ?? '').toLowerCase();
  if (name === 'svchost.exe') return /\s-s\s+(\S+)/i.exec(n.cmd ?? '')?.[1] ?? 'svchost';
  if (name === 'services.exe') return 'Service Control Manager';
  if (name === 'wmiprvse.exe') return 'WMI';
  if (name === 'dllhost.exe') return 'COM surrogate';
  return undefined;
}

export const UNDIRECTED: ReadonlySet<LinkType> = new Set(['pipe', 'contacted', 'logged_on', 'logon_from', 'used_account', 'failed_logon', 'requested']);

export interface Graph {
  links: Link[];
  /** Links by the node they leave from (and, for undirected types, also by the node they reach). */
  touching: Map<string, Link[]>;
}

interface Write { t: number | null; key: string; seq: number }
interface Registration { seq: number; t: number | null; path: string; what: string }

export function buildLinks(events: Event[], processes: Processes): Graph {
  const {nodes, actor, target} = processes;
  const byId = new Map<string, Link>();
  const add = (type: LinkType, from: string, to: string, t: number | null, seq: number | null, detail?: string, act: number | null = t) => {
    if (from === to) return;
    const id = `${type}|${from}|${to}`;
    let link = byId.get(id);
    if (!link) {
      link = {type, from, to, t, act, last: t, count: 0, evidence: []};
      if (detail) link.detail = detail;
      byId.set(id, link);
    } else if (t !== null && (link.t === null || t < link.t)) {
      link.t = t;
      link.act = act;
      if (detail) link.detail = detail;
    }
    link.count++;
    if (t !== null && (link.last === null || t > link.last)) link.last = t;
    if (seq !== null && link.evidence.length < EVIDENCE && !link.evidence.includes(seq)) link.evidence.push(seq);
  };

  for (const n of nodes.values()) {
    if (n.parent && nodes.has(n.parent)) add('spawned', n.parent, n.key, n.start, n.starts[0] ?? null);
    // Parent PID spoofing: the process that really created it is its parent too.
    if (n.realParent && nodes.has(n.realParent)) add('spawned', n.realParent, n.key, n.start, n.starts[0] ?? null,
      `created it posing as a child of ${(n.parent && nodes.get(n.parent)?.name) ?? 'another process'}`);
    // Started through WMI, COM or the Task Scheduler: the broker is its recorded parent, the requester is this.
    if (n.effectiveParent && nodes.has(n.effectiveParent)) add('spawned', n.effectiveParent, n.key, n.start, n.starts[0] ?? null,
      `had it started through ${(n.parent && nodes.get(n.parent)?.name) ?? 'a broker'}`);
  }
  const steps = new Map<string, Set<string>>();  // injected link id -> the injection steps seen
  const techniques = new Map<string, Set<string>>();  // injected link id -> the techniques the steps show
  const injected = (from: string, to: string, t: number | null, seq: number, step: string, technique?: string) => {
    add('injected', from, to, t, seq, step);
    const id = `injected|${from}|${to}`;
    const seen = steps.get(id);
    if (seen) seen.add(step); else steps.set(id, new Set([step]));
    if (!technique) return;
    const shown = techniques.get(id);
    if (shown) shown.add(technique); else techniques.set(id, new Set([technique]));
  };
  // The process that created another (really, when its recorded parent is a spoof).
  const creator = (key: string) => { const n = nodes.get(key); return n?.realParent ?? n?.parent; };
  const createHandles = new Map<string, Write[]>();  // process -> handles others opened to it with create-process rights

  const writes = new Map<string, Write[]>();    // path -> writes in time order
  const hashes = new Map<string, Write[]>();    // sha256 of written file -> writes
  const pipes = new Map<string, Write[]>();     // pipe name -> creations
  const persisted = new Map<string, Write[]>(); // launched path -> registrations
  const registrations: Registration[] = [];    // before their registrant is known (a process, or a job a service did)
  const writeOf = new Map<number, Write[]>();   // file_create seq -> its entries in writes/hashes (re-keyed to a job)
  const creates: number[] = [];                 // file_create seqs, in time order
  const requests: number[] = [];                // broker_request seqs, in time order
  const push = (map: Map<string, Write[]>, k: string, w: Write) => { const list = map.get(k); if (list) list.push(w); else map.set(k, [w]); };
  // The last write before time t. One a little after t (within the clock difference between sources)
  // counts only when nothing was written before: a malware loop that rewrites a file right after
  // starting it must not credit the next writer with this start.
  const lastBefore = (list: Write[] | undefined, t: number | null, exclude: string): Write | undefined => {
    let before: Write | undefined, after: Write | undefined;
    for (const w of list ?? []) {
      if (t !== null && w.t !== null && w.t > t + SKEW) break;
      if (w.key === exclude) continue;
      if (t === null || w.t === null || w.t <= t) before = w; else after ??= w;
    }
    return before ?? after;
  };

  const order = timeOrder(events);
  for (const i of order) {
    const e = events[i]!, from = actor[i]!;
    if (!from) continue;  // No process: only entity links (below) come from this event.
    switch (e.kind) {
      case 'inject': {
        const to = target.get(i);
        if (!to || to === from) break;
        const step = e.api ?? (e.source === 'sysmon:8' ? 'CreateRemoteThread' : e.source);
        // Hollowing: the process that created the target suspended (or that Elastic saw replace its image) writes
        // into it or redirects its thread. Elastic also marks shellcode it saw written or run.
        const hollowed = creator(to) === from && (e.target_suspended || e.behaviors?.includes('hollow_image'));
        const shellcode = e.behaviors?.some(b => b.includes('shellcode'));
        injected(from, to, e.t, i, step, hollowed ? HOLLOWING : shellcode ? SHELLCODE : undefined);
        break;
      }
      case 'tamper': {
        // Sysmon saw the image of this process replaced after it started: its creator hollowed it.
        const by = /replaced/i.test(e.tampering ?? '') ? creator(from) : undefined;
        if (by && by !== from) injected(by, from, e.t, i, 'image replaced', HOLLOWING);
        break;
      }
      case 'process_access': {
        const to = target.get(i);
        if (to && e.access !== undefined && injectionCapable(e.access)) add('opened_for_injection', from, to, e.t, i, `0x${e.access.toString(16)}`);
        if (to && to !== from && e.access !== undefined && (e.access & PROCESS_CREATE_PROCESS)) push(createHandles, to, {t: e.t, key: from, seq: i});
        break;
      }
      case 'file_create': {
        const entries: Write[] = [];
        if (e.file_path) { const w = {t: e.t, key: from, seq: i}; push(writes, pathKey(e.file_path), w); entries.push(w); }
        if (e.file_sha256) { const w = {t: e.t, key: from, seq: i}; push(hashes, e.file_sha256, w); entries.push(w); }
        writeOf.set(i, entries);
        creates.push(i);
        break;
      }
      case 'broker_request':
        requests.push(i);
        break;
      case 'image_load': {
        const w = e.file_path ? lastBefore(writes.get(pathKey(e.file_path)), e.t, from) : undefined;
        if (w) add('dropped_and_loaded', w.key, from, e.t, w.seq, e.file_path, w.t);
        break;
      }
      case 'pipe_create': {
        const name = pipeKey(e.pipe);
        if (name) push(pipes, name, {t: e.t, key: from, seq: i});
        break;
      }
      case 'pipe_connect': {
        const name = pipeKey(e.pipe), w = name ? lastBefore(pipes.get(name), e.t, from) : undefined;
        if (w) add('pipe', w.key, from, e.t, i, e.pipe);
        break;
      }
      case 'registry_set':
        if (e.reg?.key && PERSISTENCE_KEY.test(e.reg.key)) {
          for (const p of launchedPaths(e.reg.value)) registrations.push({seq: i, t: e.t, path: p, what: e.reg.key});
        }
        break;
      case 'service_install': case 'task_create':
        for (const p of launchedPaths(e.launches)) registrations.push({seq: i, t: e.t, path: p, what: e.launches!});
        break;
    }
  }

  // Every step an injection took, in the order first seen: "VirtualAllocEx + WriteProcessMemory".
  for (const [id, seen] of steps) {
    const link = byId.get(id), shown = techniques.get(id);
    if (link) link.detail = [...seen].join(' + ') + (shown ? ` (${[...shown].join(', ')})` : '');
  }

  // A process started through a handle to its recorded parent (parent PID spoofing, as Sysmon shows it): the
  // process that opened the parent with create-process rights just before created it.
  for (const n of nodes.values()) {
    if (!n.parent || n.start === null || n.realParent) continue;
    const parentName = nodes.get(n.parent)?.name ?? 'its parent';
    for (const h of createHandles.get(n.parent) ?? []) {
      if (h.key === n.key || h.t === null || h.t > n.start + SKEW || h.t < n.start - THROUGH_HANDLE) continue;
      add('spawned', h.key, n.key, n.start, h.seq, `created it through a handle to ${parentName}`, h.t);
    }
  }

  // Started from a file another process wrote (by path, or by hash when the file was renamed or copied).
  const startsByPath = new Map<string, ProcessNode[]>();
  for (const n of nodes.values()) {
    if (!n.starts.length) continue;
    const start = n.start;
    const byPath = n.path ? lastBefore(writes.get(pathKey(n.path)), start, n.key) : undefined;
    if (byPath) add('dropped_and_ran', byPath.key, n.key, start, byPath.seq, n.path, byPath.t);
    const byHash = n.sha256 ? lastBefore(hashes.get(n.sha256), start, n.key) : undefined;
    if (byHash && byHash.key !== byPath?.key) add('dropped_and_ran', byHash.key, n.key, start, byHash.seq, `same SHA-256 as ${events[byHash.seq]!.file_path ?? 'a written file'}`, byHash.t);
    if (n.path && n.start !== null) {
      const list = startsByPath.get(pathKey(n.path));
      if (list) list.push(n); else startsByPath.set(pathKey(n.path), [n]);
    }
  }
  // ---- Work carried by an intermediary -----------------------------------------------------------
  // A shared system service (BITS, the Task Scheduler, WMI...) acts for whichever process asks it, so it never
  // joins an incident itself: each job it did becomes its own node, linked to the process that requested it,
  // to the service process that did the work, and through the files the job copied and the program it registers.
  const jobNode = (key: string, host: string, name: string, t: number | null, seq: number): string => {
    let n = nodes.get(key);
    if (!n) { n = {key, type: 'job', host, name, start: null, firstSeen: t, end: null, events: [], starts: []}; nodes.set(key, n); }
    else if (t !== null && (n.firstSeen === null || t < n.firstSeen)) n.firstSeen = t;
    if (!n.events.includes(seq)) n.events.push(seq);
    return key;
  };
  const jobOfWrite = new Map<number, string>();  // file_create seq -> the job it was part of
  const assign = (i: number, job: string) => {
    jobOfWrite.set(i, job);
    jobNode(job, events[i]!.host, nodes.get(job)!.name!, events[i]!.t, i);
    for (const w of writeOf.get(i) ?? []) w.key = job;
  };
  /** A file the same process wrote just before and then renamed to this one (BITS's BIT*.tmp, an installer's temp file). */
  const renamedFrom = (i: number, window: [number, number]) => {
    const e = events[i]!, before = e.file_from ? pathKey(e.file_from) : undefined;
    if (!before) return [];
    return creates.filter(j => j !== i && actor[j] === actor[i] && events[j]!.file_path && pathKey(events[j]!.file_path!) === before &&
      events[j]!.t !== null && events[j]!.t! >= window[0] && events[j]!.t! <= window[1]);
  };

  // Jobs the service's own log describes (BITS-Client: who asked, which file goes where).
  interface Job { key: string; host: string; first: number | null; last: number | null; seqs: number[]; sources: Set<string>; dests: Map<string, string>; title?: string }
  const jobs = new Map<string, Job>();
  for (const i of requests) {
    const e = events[i]!, b = e.broker!;
    const key = `job:${e.host}:${b.service.toLowerCase()}:${b.job}`;
    let job = jobs.get(key);
    if (!job) { job = {key, host: e.host, first: e.t, last: e.t, seqs: [], sources: new Set(), dests: new Map()}; jobs.set(key, job); }
    if (e.t !== null) { job.first = job.first === null ? e.t : Math.min(job.first, e.t); job.last = job.last === null ? e.t : Math.max(job.last, e.t); }
    job.seqs.push(i);
    job.title ??= b.title;
    if (b.source) job.sources.add(b.source);
    if (b.dest) job.dests.set(pathKey(b.dest), b.dest);
  }
  const jobsByDest = new Map<string, Job[]>();
  for (const job of jobs.values()) {
    const name = `${'BITS'} job ${job.title ?? job.key.split(':').pop()}`;
    for (const i of job.seqs) {
      jobNode(job.key, job.host, name, events[i]!.t, i);
      const requester = actor[i];
      if (requester) add('requested_job', requester, job.key, events[i]!.t, i, `${name}${events[i]!.broker?.dest ? `: ${events[i]!.broker!.source ?? '?'} → ${events[i]!.broker!.dest}` : ''}`);
    }
    for (const dest of job.dests.keys()) { const list = jobsByDest.get(dest); if (list) list.push(job); else jobsByDest.set(dest, [job]); }
  }
  for (const i of creates) {
    const e = events[i]!;
    if (!e.file_path || e.t === null) continue;
    const job = jobsByDest.get(pathKey(e.file_path))?.find(j => j.host === e.host && j.first !== null && e.t! >= j.first - SKEW && e.t! <= (j.last ?? j.first) + JOB_WINDOW);
    if (!job) continue;
    const window: [number, number] = [job.first! - SKEW, (job.last ?? job.first!) + JOB_WINDOW];
    for (const j of [...renamedFrom(i, window), i]) assign(j, job.key);
    const by = actor[i];
    if (by && !job.seqs.some(r => actor[r] === by)) add('carried_out', by, job.key, e.t, i, e.file_path);
    // The file the job copied, when a process wrote it (a local source, not a download).
    for (const source of job.sources) {
      if (!/^[a-z]:\\/i.test(source)) continue;
      const w = lastBefore(writes.get(pathKey(source)), job.first, job.key);
      if (w) add('handed_off', w.key, job.key, job.first, w.seq, `${source} → ${e.file_path}`, w.t);
    }
  }

  // Without the service's own log: a service process that writes into a Startup folder (or registers persistence)
  // did it for someone. The write is its own job; processes that acted in the seconds before the service started on
  // demand (or before it acted) are linked to it as timing only, for Jev to judge.
  const timeline = order.filter(i => events[i]!.t !== null);
  const times = timeline.map(i => events[i]!.t!);
  const firstAtOrAfter = (t: number) => { let lo = 0, hi = times.length; while (lo < hi) { const m = (lo + hi) >> 1; if (times[m]! < t) lo = m + 1; else hi = m; } return lo; };
  const ACTIONS = new Set(['process_start', 'file_create', 'registry_set', 'broker_request', 'inject', 'service_install', 'task_create']);
  const unlogged = (i: number, path: string): string => {
    const e = events[i]!, by = actor[i]!, service = brokerService(nodes.get(by))!;
    const key = `job:${e.host}:${service.toLowerCase()}:${by}|${pathKey(path)}`;
    const name = `${service} write of ${path.split('\\').pop()}`;
    if (!nodes.has(key)) {
      jobNode(key, e.host, name, e.t, i);
      add('carried_out', by, key, e.t, i, path);
      const start = nodes.get(by)!.start;
      const onDemand = start !== null && e.t !== null && e.t - start >= 0 && e.t - start <= TIMING;
      const anchor = onDemand ? start : e.t;
      if (anchor !== null) {
        for (let k = firstAtOrAfter(anchor - TIMING); k < timeline.length && times[k]! <= anchor + (onDemand ? 0 : SKEW); k++) {
          const j = timeline[k]!, other = actor[j];
          if (!other || other === by || brokerService(nodes.get(other)) || !ACTIONS.has(events[j]!.kind)) continue;
          const s = ((anchor - times[k]!) / 1e6).toFixed(1);
          add('near_in_time', other, key, e.t, j, `${s} s before ${service} ${onDemand ? 'started on demand and ' : ''}wrote ${path} (timing only: no record of who asked)`, times[k]!);
        }
      }
    }
    jobNode(key, e.host, name, e.t, i);
    return key;
  };
  for (const i of creates) {
    const e = events[i]!, by = actor[i];
    if (jobOfWrite.has(i) || !e.file_path || !by || !STARTUP.test(e.file_path) || !brokerService(nodes.get(by))) continue;
    const key = unlogged(i, e.file_path);
    const window: [number, number] = [(e.t ?? 0) - JOB_WINDOW, e.t ?? 0];
    for (const j of [...renamedFrom(i, window), i]) assign(j, key);
  }
  const registrant = (i: number, path: string): string => jobOfWrite.get(i) ?? (brokerService(nodes.get(actor[i]!)) ? unlogged(i, path) : actor[i]!);

  // A file another process moved on: renamed (or, for a job, copied) after someone else wrote it.
  for (const i of creates) {
    const e = events[i]!;
    if (!e.file_from || !actor[i]) continue;
    // A service renaming its own temporary file for a job is part of that job; outside a job it says nothing.
    if (!jobOfWrite.has(i) && brokerService(nodes.get(actor[i]!))) continue;
    const by = jobOfWrite.get(i) ?? actor[i]!;
    const w = lastBefore(writes.get(pathKey(e.file_from)), e.t, by);
    if (w && w.key !== by && !(jobOfWrite.has(w.seq) && jobOfWrite.get(w.seq) === by)) add('handed_off', w.key, by, e.t, w.seq, `${e.file_from} → ${e.file_path}`, w.t);
  }

  // Startup-folder files are persistence: a program there runs at logon, a shortcut runs its target (named by
  // Windows' app-compatibility inventory when it recorded the shortcut).
  const parts = new Map<string, {lnk?: string; target?: string}>();
  for (const i of order) {
    const e = events[i]!, m = e.kind === 'registry_set' && e.reg?.key ? SHORTCUT.exec(e.reg.key) : null;
    const value = e.reg?.value?.trim().replace(/^\[?'?|'?\]?$/g, '');
    if (!m || !value) continue;
    const id = `${e.host}|${m[1]!.toLowerCase()}`, entry = parts.get(id) ?? {};
    if (m[2]!.toLowerCase() === 'shortcutpath') entry.lnk = value; else entry.target = value;
    parts.set(id, entry);
  }
  const shortcutTarget = new Map<string, string>();
  for (const {lnk, target} of parts.values()) if (lnk && target && /^[a-z]:\\/i.test(target)) shortcutTarget.set(pathKey(lnk), target);
  for (const i of creates) {
    const path = events[i]!.file_path;
    if (!path || !STARTUP.test(path)) continue;
    const target = /\.lnk$/i.test(path) ? shortcutTarget.get(pathKey(path)) : EXECUTABLE.test(path) ? path : undefined;
    if (target) registrations.push({seq: i, t: events[i]!.t, path: pathKey(target), what: path});
  }
  for (const r of registrations) push(persisted, r.path, {t: r.t, key: registrant(r.seq, r.path), seq: r.seq});

  // A registration pointing at a program something already runs (or wrote): whoever registered it, the program's
  // process (and its writer) lead to the registrant. This is how a shortcut or task planted by another process for
  // the incident's program joins the incident.
  for (const [path, regs] of persisted) {
    const runners = (startsByPath.get(path) ?? []).sort((a, b) => a.start! - b.start! || a.key.localeCompare(b.key));
    for (const r of regs) {
      const event = events[r.seq]!, what = registrations.find(x => x.seq === r.seq && x.path === path)?.what ?? event.file_path ?? '';
      const detail = `${what} → ${path}`;
      // Programs already running it when it was registered (a later start is persisted_and_ran's), and its last writer.
      for (const n of runners.filter(n => n.key !== r.key && (r.t === null || n.start! < r.t)).slice(-10)) add('persists', n.key, r.key, r.t, r.seq, detail, n.start);
      const w = lastBefore(writes.get(path), r.t, '');
      if (w && w.key !== r.key) add('persists', w.key, r.key, r.t, r.seq, detail, w.t);
    }
  }
  for (const n of nodes.values()) if (n.type === 'job') n.events.sort((a, b) => (events[a]!.t ?? Infinity) - (events[b]!.t ?? Infinity) || a - b);

  // A Run key, service or task fires at the next logon or service start: each registration is linked
  // to the next start of what it launches, not to every later start of that program.
  for (const [path, registrations] of persisted) {
    const starts = (startsByPath.get(path) ?? []).sort((a, b) => a.start! - b.start! || a.key.localeCompare(b.key));
    for (const r of registrations) {
      const next = starts.find(n => n.key !== r.key && (r.t === null || n.start! >= r.t - SKEW));
      const event = events[r.seq]!;
      if (next) add('persisted_and_ran', r.key, next.key, next.start, r.seq, event.reg?.key ?? event.launches, r.t);
    }
  }

  addEntities(events, nodes, actor, order, add);

  const links = [...byId.values()].sort(compareLinks(nodes));
  const touching = new Map<string, Link[]>();
  const index = (key: string, link: Link) => { const list = touching.get(key); if (list) list.push(link); else touching.set(key, [link]); };
  for (const link of links) {
    index(link.from, link);
    if (UNDIRECTED.has(link.type)) index(link.to, link);
  }
  return {links, touching};
}

/** Time, then type, then names: an order that does not depend on how the source identified processes. */
export const compareLinks = (nodes: Map<string, ProcessNode>) => (a: Link, b: Link): number =>
  (a.t ?? Infinity) - (b.t ?? Infinity) || a.type.localeCompare(b.type) ||
  describe(nodes.get(a.from)).localeCompare(describe(nodes.get(b.from))) ||
  describe(nodes.get(a.to)).localeCompare(describe(nodes.get(b.to))) ||
  a.from.localeCompare(b.from) || a.to.localeCompare(b.to);

export const describe = (n: ProcessNode | undefined): string =>
  n ? `${(n.name ?? '').toLowerCase()}|${n.pid ?? ''}|${n.start ?? n.firstSeen ?? ''}` : '';
