// A loop started again and again (a batch file relaunched every few seconds for hours) is one question per
// step of the loop, not one per run: on a busy host each run's processes would otherwise outnumber what one
// round may ask, and the investigation would stop.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {analyze, findSeed, load, unfold} from '../src/analyze.ts';
import {JevClient} from '../src/jev.ts';
import {standIn} from '../src/standin.ts';
import {ecs, EVENTS, seed, type Ev, type Proc} from './incident.ts';

const dir = mkdtempSync(join(tmpdir(), 'jevline-loops-'));
test.after(() => rmSync(dir, {recursive: true, force: true}));

const RUNS = 30;
const step = (run: number, n: number, image: string, cmd: string, parent: Proc): Proc =>
  ({guid: `26BBF027-0000-6AB1-${String(100 + run * 4 + n).padStart(4, '0')}-000000005C00`, pid: 7000 + run * 4 + n, image, cmd, parent});

function loop(): Ev[] {
  const events: Ev[] = [];
  for (let run = 0; run < RUNS; run++) {
    const t = 200 + run * 13;  // every 13 seconds
    const shell = step(run, 0, 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
      'powershell -NoProfile -Command "Start-Process -FilePath \'C:\\Temp\\zl\\12.bat\' -Verb RunAs"', seed);
    const batch = step(run, 1, 'C:\\Windows\\System32\\cmd.exe', '"C:\\Windows\\System32\\cmd.exe" /C "C:\\Temp\\zl\\12.bat"', shell);
    const launcher = step(run, 2, 'C:\\Windows\\py.exe', '"C:\\Windows\\py.exe" "C:\\Program Files\\Python311\\Scripts\\net.py" session', batch);
    const python = step(run, 3, 'C:\\Program Files\\Python311\\python.exe',
      '"C:\\Program Files\\Python311\\python.exe" "C:\\Program Files\\Python311\\Scripts\\net.py" session', launcher);
    events.push({code: 1, t, p: shell}, {code: 1, t: t + 1, p: batch}, {code: 1, t: t + 2, p: launcher}, {code: 1, t: t + 3, p: python});
  }
  return events;
}

test('each step of a repeated loop is asked once, with only the first run as context', async () => {
  const path = join(dir, 'loop.ndjson');
  writeFileSync(path, ecs([...EVENTS, ...loop()]).join('\n') + '\n');
  const base = standIn();
  const asked: {candidates: string[]; occurrences: number[]; incident: number}[] = [];
  const counting = async (body: string) => {
    const {state} = JSON.parse(body) as {state: {candidates: Record<string, {name?: string; occurrences?: number}>; incident: Record<string, unknown>}};
    asked.push({candidates: Object.values(state.candidates).map(c => c.name ?? ''),
      occurrences: Object.values(state.candidates).map(c => c.occurrences ?? 1), incident: Object.keys(state.incident).length});
    return base(body);
  };
  const loaded = await load([{path, format: 'auto' as const}]);
  const {report} = await analyze(loaded, findSeed(loaded, 'name:invoice.exe').key, new JevClient(counting),
    {description: 'Confirmed malicious.', model: 'm', threshold: 0.8, batchSize: 1, maxRounds: 20, maxCandidatesPerRound: 10, transport: 'test'});
  assert.equal(report.jev.stopped, undefined, 'ten questions a round are enough for 120 loop processes');
  const loopQuestions = asked.filter(a => a.candidates.some(n => ['powershell.exe', 'py.exe', 'python.exe'].includes(n) ||
    a.occurrences.some(o => o === RUNS)));
  for (const name of ['powershell.exe', 'py.exe', 'python.exe']) {
    const questions = asked.filter(a => a.candidates.includes(name));
    assert.equal(questions.length, 1, `${name}: one question for all ${RUNS} runs`);
    assert.equal(questions[0]!.occurrences[questions[0]!.candidates.indexOf(name)], RUNS);
  }
  assert.ok(loopQuestions.every(a => a.incident <= 2), 'a shared question names one run\'s parents, not every run\'s');
  const joined = unfold(report.incident).filter(r => r.name === 'python.exe');
  assert.equal(joined.length, RUNS, 'the answer applies to every run');
});

// Windows PowerShell writes a randomly named policy test script and opens a pipe named after its start time and
// PID every time it starts. Without folding those names, a task that runs a script every minute asks one question
// per run, and a day or two of runs passes what one round may ask.
const TEMP = 'C:\\Users\\alice\\AppData\\Local\\Temp\\';
const random = (run: number, n: number) => ((run + 1) * 7919 * n).toString(36).padStart(n, 'x').slice(-n);

function scriptRuns(extra: (run: number, p: Proc) => Ev[] = () => []): Ev[] {
  return Array.from({length: RUNS}, (_, run) => {
    const t = 200 + run * 60;
    const p = step(run, 0, 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', 'powershell.exe -NoProfile -File C:\\Temp\\job.ps1', seed);
    return [{code: 1, t, p}, {code: 17, t: t + 1, p, pipe: `\\PSHost.1344286${100000 + run}.${p.pid}.DefaultAppDomain.powershell`},
      {code: 11, t: t + 2, p, path: `${TEMP}__PSScriptPolicyTest_${random(run, 8)}.${random(run, 3)}.ps1`},
      {code: 11, t: t + 2, p, path: `${TEMP}__PSScriptPolicyTest_${random(run + 50, 8)}.${random(run + 50, 3)}.psm1`}, ...extra(run, p)] as Ev[];
  }).flat();
}

async function powershellQuestions(name: string, events: Ev[], limit: number) {
  const path = join(dir, `${name}.ndjson`);
  writeFileSync(path, ecs([...EVENTS, ...events]).join('\n') + '\n');
  const base = standIn(), asked: number[] = [];
  const counting = async (body: string) => {
    const {state} = JSON.parse(body) as {state: {candidates: Record<string, {name?: string; occurrences?: number}>}};
    for (const c of Object.values(state.candidates)) if (c.name === 'powershell.exe') asked.push(c.occurrences ?? 1);
    return base(body);
  };
  const loaded = await load([{path, format: 'auto' as const}]);
  const {report} = await analyze(loaded, findSeed(loaded, 'name:invoice.exe').key, new JevClient(counting),
    {description: 'Confirmed malicious.', model: 'm', threshold: 0.8, batchSize: 1, maxRounds: 20, maxCandidatesPerRound: limit, transport: 'test'});
  return {asked, report};
}

test('the names PowerShell makes up on every start do not make each run its own question', async () => {
  const {asked, report} = await powershellQuestions('policy-test', scriptRuns(), 10);
  assert.equal(report.jev.stopped, undefined);
  assert.deepEqual(asked, [RUNS]);
  assert.equal(unfold(report.incident).filter(r => r.name === 'powershell.exe').length, RUNS, 'the answer applies to every run');
});

test('a run that writes anything else is still asked about on its own', async () => {
  const odd: Record<number, string> = {
    3: `${TEMP}payload.ps1`, 4: `${TEMP}__PSScriptPolicyTest_payload.ps1`,  // not the form PowerShell generates
    5: 'C:\\ProgramData\\__PSScriptPolicyTest_abcd1234.xyz.ps1',  // its form, in another folder
  };
  const {asked} = await powershellQuestions('odd-runs', scriptRuns((run, p) => odd[run] ? [{code: 11, t: 203 + run * 60, p, path: odd[run]!}] : []), 100);
  assert.deepEqual(asked.toSorted((a, b) => a - b), [1, 1, 1, RUNS - 3]);
});
