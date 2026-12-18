// The incident's own program run again and again (a scheduled task every ten minutes) is one incident member
// in each question, with how often and when it ran: as separate entries, a day of runs grew one request past
// the model's input limit and every later check-in failed (CLA-WS-215 insetup.exe, 94 runs, HTTP 400).
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {analyze, findSeed, load} from '../src/analyze.ts';
import {JevClient} from '../src/jev.ts';
import {standIn} from '../src/standin.ts';
import {ecs, EVENTS, explorer, updater, type Ev, type Proc} from './incident.ts';

const dir = mkdtempSync(join(tmpdir(), 'jevline-incident-repeats-'));
test.after(() => rmSync(dir, {recursive: true, force: true}));

const RUNS = 12;
const run = (i: number): Proc => ({...updater, guid: `26BBF027-0000-6AB1-${String(2000 + i).padStart(4, '0')}-000000005C00`, pid: 4100 + i, parent: explorer});

function repeats(): Ev[] {
  const events: Ev[] = [];
  for (let i = 0; i < RUNS; i++) {
    const t = 4000 + i * 600;  // every ten minutes
    events.push({code: 1, t, p: run(i)}, {code: 22, t: t + 1, p: run(i), query: 'c2.example'});
  }
  return events;
}

test('identical runs of an incident program are one member in a question, with their count and times', async () => {
  const path = join(dir, 'repeats.ndjson');
  writeFileSync(path, ecs([...EVENTS, ...repeats()]).join('\n') + '\n');
  const base = standIn();
  const asked: {incident: Record<string, {name?: string; occurrences?: number; first_started?: string; last_started?: string}>; size: number}[] = [];
  const counting = async (body: string) => {
    asked.push({incident: (JSON.parse(body) as {state: {incident: never}}).state.incident, size: body.length});
    return base(body);
  };
  const loaded = await load([{path, format: 'auto' as const}]);
  await analyze(loaded, findSeed(loaded, 'name:invoice.exe').key, new JevClient(counting),
    {description: 'Confirmed malicious.', model: 'm', threshold: 0.8, batchSize: 1, maxRounds: 20, maxCandidatesPerRound: 50, transport: 'test'});
  const folded = asked.flatMap(a => Object.values(a.incident)).filter(m => m.name === 'upd.exe' && m.occurrences === RUNS);
  assert.ok(folded.length > 0, 'a question about what every run did names the runs once, with their count');
  assert.ok(folded.every(m => m.first_started && m.last_started && m.first_started !== m.last_started), 'and when the first and last ran');
  for (const a of asked)
    assert.ok(Object.values(a.incident).filter(m => m.name === 'upd.exe').length <= 2, 'no question lists the runs one by one');
});
