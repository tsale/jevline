// Named pipes link the processes that share them; a label for an unnamed pipe does not. Sysmon calls every unnamed
// pipe "<Anonymous Pipe>", so the runs of a program that a scheduled task starts every minute would each look
// connected to the one before, and the investigation would follow them one run per round until it stopped.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {analyze, findSeed, load, unfold} from '../src/analyze.ts';
import {JevClient} from '../src/jev.ts';
import {pipeKey} from '../src/links.ts';
import {standIn} from '../src/standin.ts';
import {csvLines, ecs, seed, T0, type Ev, type Proc} from './incident.ts';

const dir = mkdtempSync(join(tmpdir(), 'jevline-pipes-'));
test.after(() => rmSync(dir, {recursive: true, force: true}));
let files = 0;

const proc = (n: number, image: string, cmd: string, parent?: Proc): Proc =>
  ({guid: `26BBF027-0000-6AB1-${String(n).padStart(4, '0')}-000000005C00`, pid: 7000 + n, image, cmd, ...(parent ? {parent} : {})});
const RUNS = 40, DLL = 'C:\\Users\\alice\\AppData\\Roaming\\example.dll';
const scheduler = proc(200, 'C:\\Windows\\System32\\svchost.exe', 'svchost.exe -k netsvcs -p -s Schedule');
const injector = proc(201, 'C:\\Users\\alice\\AppData\\Local\\Temp\\injector.exe', 'injector.exe', seed);
const broker = proc(202, 'C:\\Windows\\System32\\RuntimeBroker.exe', 'RuntimeBroker.exe -Embedding', scheduler);
// The seed starts the first run itself; the task starts the rest, a minute apart, each gone within seconds.
const runs = Array.from({length: RUNS}, (_, i) => proc(300 + i, 'C:\\Windows\\System32\\regsvr32.exe', `regsvr32.exe /s ${DLL}`, i ? scheduler : seed));
const shells = runs.map((r, i) => proc(400 + i, 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', 'powershell -Command "Get-Date"', r));

const task = (pipe: string): Ev[] => [
  {code: 1, t: -600, p: scheduler}, {code: 1, t: -500, p: broker}, {code: 1, t: 0, p: seed},
  {code: 11, t: 1, p: seed, path: DLL}, {code: 1, t: 5, p: injector}, {code: 8, t: 6, p: injector, target: broker},
  ...runs.flatMap((r, i): Ev[] => { const t = 60 * (i + 1); return [
    {code: 1, t, p: r}, {code: 17, t: t + 1, p: r, pipe}, {code: 18, t: t + 1.1, p: r, pipe}, {code: 1, t: t + 2, p: shells[i]!}, {code: 5, t: t + 5, p: r}]; }),
];
const loads = (p: Proc, t: number) => JSON.stringify({'@timestamp': new Date(T0 + t * 1000).toISOString(), host: {name: 'WS-01', hostname: 'WS-01'}, user: {name: 'alice'},
  event: {code: '7', dataset: 'windows.sysmon_operational', provider: 'Microsoft-Windows-Sysmon'},
  winlog: {channel: 'Microsoft-Windows-Sysmon/Operational', event_id: '7', computer_name: 'WS-01', event_data: {ImageLoaded: DLL}},
  process: {name: 'regsvr32.exe', pid: p.pid, entity_id: `{${p.guid}}`, executable: p.image}, file: {path: DLL, name: 'example.dll'}});

const read = async (lines: string[], extension = 'ndjson') => {
  const path = join(dir, `${files++}.${extension}`);
  writeFileSync(path, lines.join('\n') + '\n');
  return load([{path, format: 'auto' as const}]);
};
const name = (loaded: Awaited<ReturnType<typeof load>>, key: string) => `${loaded.nodes.get(key)?.name} ${loaded.nodes.get(key)?.pid}`;
const linked = (loaded: Awaited<ReturnType<typeof load>>, type: string) =>
  loaded.graph.links.filter(l => l.type === type).map(l => `${name(loaded, l.from)} > ${name(loaded, l.to)}`);

/** A stand-in for Jev that relates a run of the task when a pipe ties it to one already in the incident. */
async function investigateTask(pipe: string) {
  const loaded = await read(ecs(task(pipe))), base = standIn();
  const client = new JevClient(async body => {
    const response = await base(body);
    const {candidates} = (JSON.parse(body) as {state: {candidates: Record<string, {name?: string; links: {what: string}[]}>}}).state;
    for (const [label, c] of Object.entries(candidates)) if (c.name === 'regsvr32.exe' && c.links.some(l => /named pipe/.test(l.what))) response.answers[label] = {type: 'noul', noul: 0.88};
    return response;
  });
  const {report} = await analyze(loaded, findSeed(loaded, 'name:invoice.exe').key, client,
    {description: 'Confirmed malicious.', model: 'm', threshold: 0.8, batchSize: 1, maxRounds: 20, maxCandidatesPerRound: 1000, transport: 'test'});
  return {loaded, report};
}

const UNNAMED = ['<Anonymous Pipe>', '<anonymous pipe>', ' <Anonymous Pipe> ', '<unnamed>', '-', '\\', '\\Device\\NamedPipe\\', '\\\\.\\pipe\\'];

test('a label for an unnamed pipe is not a name', () => {
  for (const pipe of [...UNNAMED, '', undefined]) assert.equal(pipeKey(pipe), undefined, `${pipe}`);
  for (const pipe of ['\\evilpipe', 'evilpipe', '\\<Anonymous Pipe>', '\\Device\\NamedPipe\\evil', '\\\\.\\pipe\\evil', '\\PSHost.1.2.DefaultAppDomain.powershell', '\\srvsvc', '\\-'])
    assert.equal(pipeKey(pipe), pipe.toLowerCase());
});

for (const pipe of UNNAMED) test(`every-minute regsvr32.exe runs with the pipe "${pipe}" do not chain`, async () => {
  const {loaded, report} = await investigateTask(pipe);
  assert.deepEqual(linked(loaded, 'pipe'), []);
  assert.equal(report.jev.stopped, undefined);
  assert.ok(report.jev.rounds <= 4, `${report.jev.rounds} rounds`);
  assert.equal(unfold(report.incident).filter(r => r.name === 'regsvr32.exe').length, 1, 'only the run the seed started');
});

test('the same runs sharing a real named pipe still chain, and a server and its client still link', async () => {
  const {loaded, report} = await investigateTask('\\evilpipe');
  assert.equal(linked(loaded, 'pipe').length, RUNS - 1);
  assert.equal(report.jev.stopped, 'stopped after 20 rounds');
  const server = proc(500, 'C:\\a.exe', 'a.exe', seed), client = proc(501, 'C:\\b.exe', 'b.exe', scheduler);
  const events: Ev[] = [{code: 1, t: 0, p: seed}, {code: 1, t: 1, p: server}, {code: 1, t: 2, p: client},
    {code: 17, t: 3, p: server, pipe: '\\EvilPipe'}, {code: 17, t: 3, p: server, pipe: '<Anonymous Pipe>'},
    {code: 18, t: 4, p: client, pipe: '\\evilpipe'}, {code: 18, t: 4, p: client, pipe: '<Anonymous Pipe>'}];
  for (const loaded of [await read(ecs(events)), await read(csvLines(events), 'csv')]) {
    const links = loaded.graph.links.filter(l => l.type === 'pipe');
    assert.deepEqual(links.map(l => [name(loaded, l.from), name(loaded, l.to), l.detail, l.count]), [['a.exe 7500', 'b.exe 7501', '\\evilpipe', 1]]);
  }
});

test('the task\'s real links stay: its children, the DLL it loads and the injection', async () => {
  const loaded = await read([...ecs(task('<Anonymous Pipe>')), ...runs.map((r, i) => loads(r, 60 * (i + 1) + 1))]);
  const spawned = linked(loaded, 'spawned'), dropped = linked(loaded, 'dropped_and_loaded');
  for (const [i, r] of runs.entries()) {
    assert.ok(spawned.includes(`regsvr32.exe ${r.pid} > powershell.exe ${shells[i]!.pid}`));
    assert.ok(dropped.includes(`invoice.exe ${seed.pid} > regsvr32.exe ${r.pid}`));
  }
  assert.ok(spawned.includes(`invoice.exe ${seed.pid} > injector.exe ${injector.pid}`));
  assert.deepEqual(linked(loaded, 'injected'), [`injector.exe ${injector.pid} > RuntimeBroker.exe ${broker.pid}`]);
  const {report} = await investigateTask('<Anonymous Pipe>');
  const incident = unfold(report.incident).map(r => r.name);
  assert.ok(incident.includes('RuntimeBroker.exe') && incident.includes('injector.exe'));
});
