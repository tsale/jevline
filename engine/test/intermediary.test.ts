// Work carried by an intermediary: the loader wrote a
// shortcut to its temp folder and asked BITS to copy it into the user's Startup folder, so the only write there was
// by the shared BITS service host. The loader's link to that write comes from the BITS-Client log, or without it from
// Windows' app-compatibility record of the shortcut's target, or with neither from timing alone. An Edge updater
// job by the same service must stay out, and a job asked for by an injected process counts only after the injection.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {analyze, findSeed, load, unfold} from '../src/analyze.ts';
import {adjudicateItems} from '../src/pipeline.ts';
import {JevClient} from '../src/jev.ts';
import {standIn} from '../src/standin.ts';

const dir = mkdtempSync(join(tmpdir(), 'jevline-intermediary-'));
test.after(() => rmSync(dir, {recursive: true, force: true}));
let files = 0;

const T0 = Date.parse('2026-01-01T10:00:00Z');
const at = (s: number) => new Date(T0 + s * 1000).toISOString();
interface P { id: string; pid: number; exe: string; cmd?: string; parent?: P }
const ref = (p: P) => ({entity_id: p.id, pid: p.pid, executable: p.exe, name: p.exe.split('\\').pop()});
const base = (s: number, dataset: string, category: string, type: string, p: P, extra: object = {}) => ({'@timestamp': at(s),
  host: {name: 'WS-01'}, user: {name: 'alice'}, data_stream: {dataset}, event: {category: [category], type: [type], dataset, module: 'endpoint'},
  process: ref(p), ...extra});
const start = (s: number, p: P) => JSON.stringify(base(s, 'endpoint.events.process', 'process', 'start', p,
  {process: {...ref(p), command_line: p.cmd ?? p.exe, ...(p.parent ? {parent: ref(p.parent)} : {})}}));
const wrote = (s: number, p: P, path: string, id?: string) => JSON.stringify({...(id ? {_id: id} : {}),
  ...base(s, 'endpoint.events.file', 'file', 'creation', p, {file: {path}})});
const renamed = (s: number, p: P, from: string, path: string, id: string) => JSON.stringify({_id: id,
  ...base(s, 'endpoint.events.file', 'file', 'change', p, {file: {path, Ext: {original: {path: from}}}})});
const injected = (s: number, from: P, to: P) => JSON.stringify(base(s, 'endpoint.events.api', 'api', 'change', from,
  {process: {...ref(from), Ext: {api: {name: 'WriteProcessMemory', behaviors: ['execute_shellcode']}}}, Target: {process: ref(to)}}));
const bits = (s: number, code: '3' | '16403', job: string, requester: P, data: Record<string, string>) => JSON.stringify({'@timestamp': at(s),
  host: {name: 'WS-01'}, data_stream: {dataset: 'winlog.bits_client_operational'}, event: {code, provider: 'Microsoft-Windows-Bits-Client'},
  winlog: {channel: 'Microsoft-Windows-Bits-Client/Operational', event_id: code, computer_name: 'WS-01', process: {pid: bitsHost.pid},
    event_data: {jobId: `{${job}}`, processId: String(requester.pid), ...(code === '3' ? {processPath: requester.exe} : {}), ...data}}});
const inventory = (s: number, field: 'ShortcutPath' | 'ShortcutTargetPath', value: string) => JSON.stringify({'@timestamp': at(s),
  host: {name: 'WS-01'}, event: {code: '13'}, winlog: {channel: 'Microsoft-Windows-Sysmon/Operational', event_id: '13', computer_name: 'WS-01',
    event_data: {ProcessGuid: '{00000000-0000-0000-0400-000000000001}', ProcessId: '400', Image: 'C:\\Windows\\System32\\CompatTelRunner.exe',
      TargetObject: `\\REGISTRY\\A\\{00000001}\\Root\\InventoryApplicationShortcut\\updater.lnk|0123456789abcdef\\${field}`, Details: value}}});

const services: P = {id: 'SCM', pid: 8, exe: 'C:\\Windows\\System32\\services.exe'};
const explorer: P = {id: 'EXP', pid: 500, exe: 'C:\\Windows\\explorer.exe'};
const loader: P = {id: 'LDR', pid: 100, exe: 'C:\\ProgramData\\Example\\loader.exe', parent: explorer};
const payload: P = {id: 'PAY', pid: 110, exe: 'C:\\ProgramData\\payload.exe', parent: loader};
const bitsHost: P = {id: 'BITS', pid: 200, exe: 'C:\\Windows\\System32\\svchost.exe', cmd: 'C:\\Windows\\System32\\svchost.exe -k netsvcs -p -s BITS', parent: services};
const edge: P = {id: 'EDGE', pid: 300, exe: 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe', parent: explorer};

const TEMP = 'C:\\Users\\ALICE~1\\AppData\\Local\\Temp\\1A2B3C4.tmp';
const STARTUP = 'C:\\Users\\alice\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup';
const LNK = `${STARTUP}\\Updater.lnk`;
const EDGE_FILE = 'C:\\Users\\alice\\AppData\\Local\\Temp\\msedge_BITS_100\\0000aaaa';

const process = [start(-100, explorer), start(0, loader), start(28, payload), start(33.9, bitsHost), start(10, edge)];
const shortcut = [wrote(33.8, loader, TEMP), wrote(34.6, bitsHost, `${STARTUP}\\BIT1234.tmp`), renamed(34.9, bitsHost, `${STARTUP}\\BIT1234.tmp`, LNK, 'lnk-rename')];
const bitsLog = [
  bits(34.5, '3', '11111111-1111-4111-8111-111111111111', loader, {jobTitle: '1A2B3C4.tmp'}),
  bits(34.55, '16403', '11111111-1111-4111-8111-111111111111', loader, {jobTitle: '1A2B3C4.tmp', RemoteName: TEMP, LocalName: LNK}),
  bits(60, '3', '22222222-2222-4222-8222-222222222222', edge, {jobTitle: 'Edge Component Updater'}),
  bits(60.1, '16403', '22222222-2222-4222-8222-222222222222', edge, {jobTitle: 'Edge Component Updater',
    RemoteName: 'http://msedge.b.tlu.dl.delivery.mp.microsoft.com/filestreamingservice/files/00000000', LocalName: EDGE_FILE}),
];
const edgeWrite = [wrote(61, bitsHost, EDGE_FILE, 'edge-write')];
const compat = [inventory(3 * 3600, 'ShortcutPath', LNK.toLowerCase()), inventory(3 * 3600, 'ShortcutTargetPath', loader.exe)];

/** Analyze from the loader, then ask about each item. `answer` overrides the stand-in for candidates or items by name. */
async function run(lines: string[], items: string[], answer?: (name: string) => number | undefined) {
  const path = join(dir, `${files++}.ndjson`);
  writeFileSync(path, lines.join('\n') + '\n');
  const stand = standIn(), bodies: {name: string; routes?: {what: string}[][]}[] = [];
  const client = new JevClient(async body => {
    const response = await stand(body);
    const state = (JSON.parse(body) as {state: {candidates?: Record<string, {name?: string}>; item?: {name?: string}; routes?: {what: string}[][]}}).state;
    for (const [label, c] of Object.entries(state.candidates ?? {})) {
      bodies.push({name: c.name ?? ''});
      const p = answer?.(c.name ?? '');
      if (p !== undefined) response.answers[label] = {type: 'noul', noul: p};
    }
    if (state.routes) {
      bodies.push({name: state.item?.name ?? '', routes: state.routes});
      const p = answer?.(state.item?.name ?? '');
      if (p !== undefined) response.answers.Q = {type: 'noul', noul: p};
    }
    return response;
  });
  const loaded = await load([{path, format: 'auto' as const}]);
  const seed = findSeed(loaded, 'name:loader.exe').key;
  const options = {description: 'Confirmed loader.', model: 'm', threshold: 0.8, batchSize: 1, maxRounds: 20, maxCandidatesPerRound: 1000, transport: 'test'};
  const {report, investigation} = await analyze(loaded, seed, client, options);
  const determinations = await adjudicateItems(loaded, seed, investigation, items, client, options);
  return {report, determinations, bodies, loaded};
}
const whats = (d: {paths: {what: string}[][]}) => d.paths.flat().map(s => s.what).join(' | ');

test('BITS log: the loader asked for the job that planted the Startup shortcut; Edge\'s updater job stays out', async () => {
  const {report, determinations} = await run([...process, ...shortcut, ...bitsLog, ...edgeWrite], ['lnk-rename', 'edge-write', `file:${LNK}`]);
  const job = unfold(report.incident).find(r => r.name === 'BITS job 1A2B3C4.tmp');
  assert.ok(job, 'the BITS job joined the incident');
  assert.match(JSON.stringify(job.joined), /"link":"requested_job"/);
  assert.ok(!unfold(report.incident).some(r => /svchost/.test(r.name ?? '')), 'the shared BITS service host never joins');
  assert.ok(!unfold(report.incident).some(r => /Edge Component Updater/.test(r.name ?? '')));
  const [planted, edgeJob, byPath] = determinations;
  assert.equal(planted!.determination, 'part_of_intrusion');
  assert.equal(planted!.node, byPath!.node, 'the rename event and the file path resolve to the same job');
  assert.match(whats(planted!), /asked a system service/);
  assert.notEqual(edgeJob!.determination, 'part_of_intrusion');
  assert.equal(edgeJob!.reason, 'nothing in the incident links to it');
  assert.ok(report.timeline.some(r => r.kind === 'broker_request' && /Updater\.lnk/.test(r.detail ?? '')), 'the request is on the timeline');
});

test('no BITS log: the shortcut\'s recorded target (the loader) links the service\'s write to the incident', async () => {
  const {determinations} = await run([...process, ...shortcut, ...compat], ['lnk-rename']);
  const [planted] = determinations;
  assert.equal(planted!.determination, 'part_of_intrusion');
  assert.match(whats(planted!), /registered to start automatically/);
  assert.match(planted!.name ?? '', /BITS write of Updater\.lnk/);
});

test('neither log: timing alone makes it a question for Jev, never a link by itself', async () => {
  const {report, determinations, bodies} = await run([...process, ...shortcut], ['lnk-rename']);
  const [planted] = determinations;
  assert.match(whats(planted!), /timing only/);
  assert.ok(bodies.some(b => b.routes && /timing only/.test(JSON.stringify(b.routes))), 'Jev was asked with the timing-only route');
  assert.equal(planted!.determination, 'not_part', 'the stand-in scores timing alone below the threshold');
  assert.ok(!unfold(report.incident).some(r => /BITS write/.test(r.name ?? '')));
});

test('an injected requester: only the jobs it asked for after the injection count', async () => {
  const before = 'C:\\Users\\alice\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\Before.lnk';
  const after = 'C:\\Users\\alice\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\After.lnk';
  const lines = [...process,
    bits(40, '3', 'AAAAAAAA-0000-0000-0000-000000000001', explorer, {jobTitle: 'before'}),
    bits(40.1, '16403', 'AAAAAAAA-0000-0000-0000-000000000001', explorer, {jobTitle: 'before', RemoteName: TEMP, LocalName: before}),
    wrote(40.5, bitsHost, before, 'before-write'),
    injected(50, payload, explorer),
    bits(70, '3', 'AAAAAAAA-0000-0000-0000-000000000002', explorer, {jobTitle: 'after'}),
    bits(70.1, '16403', 'AAAAAAAA-0000-0000-0000-000000000002', explorer, {jobTitle: 'after', RemoteName: TEMP, LocalName: after}),
    wrote(70.5, bitsHost, after, 'after-write')];
  const {report, determinations} = await run(lines, ['before-write', 'after-write']);
  const members = unfold(report.incident).map(r => r.name);
  assert.ok(members.includes('explorer.exe'), 'explorer joined through the injection');
  assert.ok(members.includes('BITS job after') && !members.includes('BITS job before'));
  const [b, a] = determinations;
  assert.equal(a!.determination, 'part_of_intrusion');
  assert.notEqual(b!.determination, 'part_of_intrusion');
});

test('an injected Edge\'s updater job is asked about, and Jev can say no', async () => {
  const lines = [...process, ...shortcut, ...bitsLog, ...edgeWrite, injected(30, payload, edge)];
  const {report, determinations, bodies} = await run(lines, ['edge-write'], name => /Edge Component Updater/.test(name) ? 0.1 : undefined);
  assert.ok(bodies.some(b => !b.routes && /Edge Component Updater/.test(b.name)), 'the job was a candidate');
  assert.ok(!unfold(report.incident).some(r => /Edge Component Updater/.test(r.name ?? '')));
  assert.equal(determinations[0]!.determination, 'not_part');
});
