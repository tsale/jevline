// The incident's own program run again and again (a scheduled task every ten minutes) is one incident member
// in each question, with how often and when it ran: as separate entries, a day of runs grew one request past
// the model's input limit and every later check-in failed (CLA-WS-215 insetup.exe, 94 runs, HTTP 400).
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {analyze, findSeed, load} from '../src/analyze.ts';
import {investigate} from '../src/investigate.ts';
import {JevClient} from '../src/jev.ts';
import {standIn} from '../src/standin.ts';
import {ecs, EVENTS, explorer, updater, type Ev, type Proc} from './incident.ts';

const dir = mkdtempSync(join(tmpdir(), 'jevline-incident-repeats-'));
test.after(() => rmSync(dir, {recursive: true, force: true}));

const RUNS = 12;
const run = (i: number): Proc => ({...updater, guid: `26BBF027-0000-6AB1-${String(2000 + i).padStart(4, '0')}-000000005C00`, pid: 4100 + i, parent: explorer});

const helper = (i: number): Proc => ({guid: `26BBF027-0000-6AB1-${String(3000 + i).padStart(4, '0')}-000000005C00`, pid: 5100 + i,
  image: 'C:\\Users\\alice\\AppData\\Roaming\\helper.exe', cmd: 'helper.exe --beacon', parent: run(i)});

/** Every ten minutes the incident's upd.exe runs again; it looks up its C2 itself, or a fresh helper.exe it starts does. */
function repeats(viaHelper: boolean): Ev[] {
  const events: Ev[] = [];
  for (let i = 0; i < RUNS; i++) {
    const t = 4000 + i * 600;
    events.push({code: 1, t, p: run(i)});
    if (viaHelper) events.push({code: 1, t: t + 1, p: helper(i)}, {code: 22, t: t + 2, p: helper(i), query: 'c2.example'});
    else events.push({code: 22, t: t + 1, p: run(i), query: 'c2.example'});
  }
  return events;
}

type Member = {name?: string; occurrences?: number; first_started?: string; last_started?: string};
type Candidate = {links?: {from?: string; what: string; detail?: string; times?: number}[]};

async function questions(viaHelper: boolean, batchSize = 1, unnamed = false) {
  const path = join(dir, `repeats-${viaHelper}-${batchSize}-${unnamed}.ndjson`);
  const events = repeats(viaHelper).map(e => unnamed && e.p.image.endsWith('helper.exe') ? {...e, p: {...e.p, image: '', cmd: ''}} : e);
  writeFileSync(path, ecs([...EVENTS, ...events]).join('\n') + '\n');
  const base = standIn();
  const asked: {incident: Record<string, Member>; candidates: Record<string, Candidate>}[] = [];
  const counting = async (body: string) => {
    asked.push((JSON.parse(body) as {state: {incident: Record<string, Member>; candidates: Record<string, Candidate>}}).state);
    return base(body);
  };
  const loaded = await load([{path, format: 'auto' as const}]);
  await analyze(loaded, findSeed(loaded, 'name:invoice.exe').key, new JevClient(counting),
    {description: 'Confirmed malicious.', model: 'm', threshold: 0.8, batchSize, maxRounds: 20, maxCandidatesPerRound: 50, transport: 'test'});
  return asked;
}

for (const [viaHelper, name] of [[false, 'upd.exe'], [true, 'helper.exe']] as const) {
  test(`identical runs of an incident program are one member in a question (${name} looks up the C2)`, async () => {
    const asked = await questions(viaHelper);
    const folded = asked.flatMap(a => Object.values(a.incident)).filter(m => m.name === name && m.occurrences === RUNS);
    assert.ok(folded.length > 0, 'a question about what every run did names the runs once, with their count');
    assert.ok(folded.every(m => m.first_started && m.last_started && m.first_started !== m.last_started), 'and when the first and last ran');
    for (const a of asked) {
      assert.ok(Object.values(a.incident).filter(m => m.name === name).length <= 2, 'no question lists the runs one by one');
      for (const c of Object.values(a.candidates)) {
        const shown = (c.links ?? []).map(l => JSON.stringify([l.from, l.what, l.detail]));
        assert.equal(new Set(shown).size, shown.length, 'every run\'s identical link is one link, with how many times');
      }
    }
  });
}

test('a question about several candidates keeps each run separate', async () => {
  // Two identical runs each start a different child; asked together, the children must not seem to share one parent run.
  const child = (i: number, name: string): Proc => ({guid: `26BBF027-0000-6AB1-${String(4000 + i).padStart(4, '0')}-000000005C00`,
    pid: 6100 + i, image: `C:\\Users\\alice\\AppData\\Roaming\\${name}`, cmd: name, parent: run(i)});
  const events: Ev[] = [{code: 1, t: 4000, p: run(0)}, {code: 1, t: 4001, p: child(0, 'a.exe')},
    {code: 1, t: 4600, p: run(1)}, {code: 1, t: 4601, p: child(1, 'b.exe')}];
  const path = join(dir, 'children.ndjson');
  writeFileSync(path, ecs([...EVENTS, ...events]).join('\n') + '\n');
  const base = standIn();
  const asked: {incident: Record<string, Member>; candidates: Record<string, {name?: string}>}[] = [];
  const loaded = await load([{path, format: 'auto' as const}]);
  await analyze(loaded, findSeed(loaded, 'name:invoice.exe').key, new JevClient(async body => {
    asked.push((JSON.parse(body) as {state: (typeof asked)[number]}).state); return base(body);
  }), {description: 'Confirmed malicious.', model: 'm', threshold: 0.8, batchSize: 50, maxRounds: 20, maxCandidatesPerRound: 50, transport: 'test'});
  const together = asked.filter(a => ['a.exe', 'b.exe'].every(n => Object.values(a.candidates).some(c => c.name === n)));
  assert.ok(together.length > 0, 'both children are asked about in one question');
  for (const a of together)
    assert.equal(Object.values(a.incident).filter(m => m.name === 'upd.exe' && m.occurrences === undefined).length, 2, 'each run is its own member');
});

test('runs that reach the candidate differently stay separate', async () => {
  // One run writes x.exe and exits; a later identical run starts it. Each action keeps the run that did it.
  const x: Proc = {guid: '26BBF027-0000-6AB1-5000-000000005C00', pid: 7100, image: 'C:\\Users\\alice\\AppData\\Roaming\\x.exe', cmd: 'x.exe', parent: run(1)};
  const events: Ev[] = [{code: 1, t: 4000, p: run(0)}, {code: 11, t: 4001, p: run(0), path: x.image}, {code: 5, t: 4002, p: run(0)},
    {code: 1, t: 4600, p: run(1)}, {code: 1, t: 4601, p: x}];
  const path = join(dir, 'write-then-start.ndjson');
  writeFileSync(path, ecs([...EVENTS, ...events]).join('\n') + '\n');
  const base = standIn();
  const asked: {incident: Record<string, Member>; candidates: Record<string, {name?: string}>}[] = [];
  const loaded = await load([{path, format: 'auto' as const}]);
  await analyze(loaded, findSeed(loaded, 'name:invoice.exe').key, new JevClient(async body => {
    asked.push((JSON.parse(body) as {state: (typeof asked)[number]}).state); return base(body);
  }), {description: 'Confirmed malicious.', model: 'm', threshold: 0.8, batchSize: 1, maxRounds: 20, maxCandidatesPerRound: 50, transport: 'test'});
  const aboutX = asked.filter(a => Object.values(a.candidates).some(c => c.name === 'x.exe'));
  assert.ok(aboutX.length > 0, 'x.exe is asked about');
  for (const a of aboutX)
    assert.ok(Object.values(a.incident).every(m => m.name !== 'upd.exe' || m.occurrences === undefined), 'the writer and the starter are separate members');
});

test('runs with different command lines stay separate', async () => {
  // identicalMembers() treats digit-bearing words as changing parts; a question still shows each distinct command.
  const variant = (i: number, cmd: string): Proc => ({...run(i), cmd});
  const events: Ev[] = [{code: 1, t: 4000, p: variant(0, 'upd.exe report2024.exe')}, {code: 22, t: 4001, p: variant(0, 'upd.exe report2024.exe'), query: 'c2.example'},
    {code: 1, t: 4600, p: variant(1, 'upd.exe cleanup2025.exe')}, {code: 22, t: 4601, p: variant(1, 'upd.exe cleanup2025.exe'), query: 'c2.example'}];
  const path = join(dir, 'variants.ndjson');
  writeFileSync(path, ecs([...EVENTS, ...events]).join('\n') + '\n');
  const base = standIn();
  const asked: {incident: Record<string, Member & {command_line?: string}>}[] = [];
  const loaded = await load([{path, format: 'auto' as const}]);
  await analyze(loaded, findSeed(loaded, 'name:invoice.exe').key, new JevClient(async body => {
    asked.push((JSON.parse(body) as {state: (typeof asked)[number]}).state); return base(body);
  }), {description: 'Confirmed malicious.', model: 'm', threshold: 0.8, batchSize: 1, maxRounds: 20, maxCandidatesPerRound: 50, transport: 'test'});
  const shown = new Set(asked.flatMap(a => Object.values(a.incident)).map(m => m.command_line).filter(c => c?.includes('20')));
  assert.deepEqual([...shown].sort(), ['upd.exe cleanup2025.exe', 'upd.exe report2024.exe'], 'both commands reach Jev');
});

test('processes the logs name only by PID or GUID are never folded together', async () => {
  // Nothing says two unnamed processes ran the same program, so each stays its own entry.
  const asked = await questions(true, 1, true);
  const members = asked.flatMap(a => Object.values(a.incident));
  assert.ok(members.some(m => !m.name), 'the unnamed helpers reach the questions');
  assert.ok(members.filter(m => !m.name).every(m => !m.occurrences), 'and none of them stands for several processes');
});

// Two small graphs given straight to investigate(): one question per candidate, the domain asked last.
type Node = {key: string; type: string; name: string; path?: string; pid?: number; parent?: string; cmd?: string; start: number | null; firstSeen: number; end?: null; host?: string; events: []; starts?: []};
type Shown = {name?: string; pid?: number; started?: string; ended?: string; command_line?: string; parent?: string; occurrences?: number; joined_incident?: string; joined_via?: {what: string; from: string}[]};

async function domainQuestion(build: (proc: (key: string, name: string, pid: number, start: number, parent?: string, cmd?: string, path?: string) => void,
  link: (type: string, from: string, to: string, t: number, detail?: string, last?: number, count?: number) => void) => void): Promise<Record<string, Shown>> {
  const nodes = new Map<string, Node>(), touching = new Map<string, unknown[]>();
  const proc = (key: string, name: string, pid: number, start: number, parent?: string, cmd = name, path?: string) =>
    nodes.set(key, {key, type: 'process', name, path, pid, parent, cmd, start: start * 1e6, firstSeen: start * 1e6, end: null, host: 'h', events: [], starts: []});
  const link = (type: string, from: string, to: string, t: number, detail?: string, last = t, count = 1) => {
    const l = {type, from, to, t: t * 1e6, last: last * 1e6, act: t * 1e6, count, evidence: [], detail};
    for (const k of type === 'contacted' ? [from, to] : [from]) touching.set(k, [...(touching.get(k) ?? []), l]);
  };
  proc('s', 'seed.exe', 1, 0);
  nodes.set('d', {key: 'd', name: 'example.com', type: 'domain', start: null, firstSeen: 30e6, events: []});
  build(proc, link);
  let shown: Record<string, Shown> = {};
  await investigate([], nodes as never, {touching} as never, 's', {ask: async (body: string) => {
    const {state} = JSON.parse(body) as {state: {incident: Record<string, Shown>; candidates: {C1: {name?: string}}}};
    const domain = state.candidates.C1.name === 'example.com';
    if (domain) shown = state.incident;
    return {answers: {C1: {noul: domain ? 0 : 1}}};
  }} as never, {batchSize: 1, maxRounds: 10, maxCandidatesPerRound: 10, threshold: 0.8} as never);
  return shown;
}

test('children of parents with different commands stay separate', async () => {
  const shown = await domainQuestion((proc, link) => {
    for (const [i, arg] of [[10, 'report2024.exe'], [20, 'cleanup2025.exe']] as const) {
      proc(`p${i}`, 'upd.exe', i, i, 's', `upd.exe ${arg}`); proc(`h${i}`, 'helper.exe', i + 1, i + 1, `p${i}`);
      link('spawned', 's', `p${i}`, i); link('spawned', `p${i}`, `h${i}`, i + 1); link('contacted', `p${i}`, 'd', i + 2); link('contacted', `h${i}`, 'd', i + 3);
    }
  });
  const helpers = Object.values(shown).filter(m => m.name === 'helper.exe');
  assert.equal(helpers.length, 2, 'each upd.exe command\'s helper is its own entry');
  assert.ok(helpers.every(m => !m.occurrences));
});

test('a folded member says how its first run to join joined', async () => {
  // The helpers ran before either launcher; the later-starting one joined first, through the earlier launcher.
  const shown = await domainQuestion((proc, link) => {
    for (const i of [10, 20]) {
      proc(`p${i}`, 'launcher.exe', i, i, 's'); proc(`h${i}`, 'helper.exe', i + 1, -i);
      link('spawned', 's', `p${i}`, i); link('injected', `p${i}`, `h${i}`, i + 1, 'CreateRemoteThread');
      if (i === 20) link('contacted', `p${i}`, 'd', i + 2);
      link('contacted', `h${i}`, 'd', i + 3);
    }
  });
  const helper = Object.values(shown).find(m => m.name === 'helper.exe' && m.occurrences === 2);
  assert.ok(helper, 'the two identical helpers are one entry');
  assert.equal(helper.joined_incident, '+00:00:11');
  assert.deepEqual(helper.joined_via?.map(v => v.from), ['launcher.exe (10)'], 'through the launcher that was running then');
  assert.deepEqual([helper.pid, helper.started, helper.ended], [undefined, undefined, undefined], 'and no one run\'s PID, start or end');
});

test('a run that touched the candidate before it joined stays separate', async () => {
  // Two helpers already running are injected at 11s and 61s; the second's lookups began long before that.
  const shown = await domainQuestion((proc, link) => {
    for (const i of [10, 60]) {
      proc(`p${i}`, 'launcher.exe', i, i, 's'); proc(`h${i}`, 'helper.exe', i + 1, -100 + i);
      link('spawned', 's', `p${i}`, i); link('injected', `p${i}`, `h${i}`, i + 1, 'CreateRemoteThread');
    }
    link('contacted', 'h10', 'd', 12); link('contacted', 'h60', 'd', 20, undefined, 62, 5);
  });
  const helpers = Object.values(shown).filter(m => m.name === 'helper.exe');
  assert.equal(helpers.length, 2, 'the contact before joining is not shown as the incident\'s');
});

for (const [what, a, b] of [['paths that differ only in case', ['foo', '/opt/foo'], ['foo', '/Opt/foo']],
  ['different names behind a placeholder path', ['foo', '-'], ['bar', '-']]] as const) {
  test(`processes with ${what} stay separate`, async () => {
    const shown = await domainQuestion((proc, link) => {
      for (const [i, [name, path]] of [[10, a], [20, b]] as const) {
        proc(`p${i}`, name, i, i, 's', 'run', path); link('spawned', 's', `p${i}`, i); link('contacted', `p${i}`, 'd', i + 2);
      }
    });
    const runs = Object.values(shown).filter(m => m.parent === 'seed.exe');
    assert.equal(runs.length, 2);
    assert.ok(runs.every(m => !m.occurrences));
  });
}
