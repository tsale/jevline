# Jevline engine

Give it log files and something you've confirmed as malicious: a process, an IP address, a domain, an account or a host. It returns the incident and a timeline of everything in it:
- every process that continued the malicious execution chain;
- every account, host, address and domain the attacker's activity went through;
- how each one is connected.

It reads hundreds of thousands of events per second. Jev makes every judgment call, but it's only asked about processes that telemetry actually connects to the incident, so the number of Jev calls grows with the size of the incident, not with the size of the logs.

> [!NOTE]
> One engine (TypeScript, no runtime dependencies) runs everywhere: the command line here, and [the website](https://jev-incident-timeline.vercel.app/), where the same code runs in your browser (see [In the browser](#in-the-browser)).

## Quick start

You need Node.js 22.18 or newer. There's nothing to build or install.

```bash
node engine/src/cli.ts inspect export.ndjson --find 2.8.exe
node engine/src/cli.ts analyze export.ndjson --seed name:2.8.exe \
  --context "Analyst-confirmed 2.8.exe execution on CLA-WS-214." --out runs/2.8
```

- `inspect` parses the input and reports what it found (sources, event kinds, processes, links, timings) without calling Jev. With `--find <image>` it lists every start of that image with an ID you can use as the seed.
- `analyze` runs the investigation and prints the incident in time order with how each process joined and Jev's probability. `--out` writes `report.json` and `requests.jsonl`, which holds every exact request sent to Jev.
- `adjudicate` runs the same investigation, then asks Jev "Is this item part of the intrusion?" about each `--item` (repeatable): a file (`file:C:\…\Startup\Updater.lnk`), an event ID (the job or process behind it) or any seed selector. Jev sees up to three routes from the incident to the item, at most four links each. The answer is `part_of_intrusion`, `not_part`, or `undetermined` when it falls within `--margin` of `--threshold` or no route connects the item at all (then Jev isn't asked). `--out` adds `adjudication.json`.
- `--offline` swaps Jev for a stand-in that scores links by type only. Use it to try the engine or measure speed; its results are labelled and are not Jev decisions.

The seed can be a process (an event ID such as `line-12057` or the export's own `_id`, `name:<image>` for its earliest start, or `guid:<ID>` with any source's process ID, such as a Sysmon GUID or an Elastic Defend `entity_id`) or another entity: `ip:198.51.100.66`, `domain:evil.example`, `user:svc_backup` or `host:srv-01`. The TypeSafe key comes from `TYPESAFE_API_KEY`, or from a private `.env` file (`chmod 600`) given with `--key-file`, in the current directory, or in the repository root.

| Option | Default | |
|---|---|---|
| `--threshold` | `0.8` | Jev probability that links a process |
| `--entity-threshold` | `0.5` | Jev probability that links an address, domain, account or host nothing outside the incident ever touched, or a relaunch of the incident's own file by its own persistence (see [Infrastructure only the incident used](#infrastructure-only-the-incident-used)) |
| `--context-lines` | | Also report `context`: the `[input, line]` of every record a later run needs instead of these logs |
| `--batch` | `1` | Candidates per Jev request. Larger batches use fewer tokens, but other candidates in the request sway Jev (see [Batching](#batching)) |
| `--margin` | `0.05` | Mark decisions this close to the threshold "review" |
| `--concurrency` | `8` | Jev requests in flight |
| `--rounds` | `20` | Most expansion rounds |
| `--max-candidates` | `2000` | Stop, and say so, if one round would ask more questions than this |
| `--model` | `jev-latest` | `jev-latest` follows TypeSafe's newest Jev: the run asks which release that is (one tiny request, only when Jev is needed), uses that release in every request and names it in the report. Give one release, such as `jev-1.13.0`, to stay on it; replaying a cache made with a release (`--offline --cache`) needs that same `--model` |
| `--cache <file>` | | Reuse and record Jev answers by request hash; a repeated run is exact and free |
| `--ungrouped` | | Ask about every process separately, even ones identical apart from PID and time |
| `--format` | `auto` | `json`, `ndjson`, `csv` or `text` instead of detecting it |
| `--threads` | up to 8 | Cores used to parse large files |

## Input

Pass one file or several. They're combined, and a record that appears in two files counts once, so overlapping exports and Sysmon and Security exported separately are both fine.

**Formats.** These are detected from the first line:

- JSON: an array of events, `{"events": [...]}`, or an Elasticsearch search response.
- NDJSON.
- CSV or TSV with a header row.
- Plain text, one event per line: `key=value` pairs become fields, and a leading ISO 8601 time becomes the event time.

Records without an ID get `line-N`, their line in the file.

**Any log schema.** The engine doesn't need to know a log source in advance.

- **Built-in sources, no questions asked.** Windows event logs (Sysmon, Security, System and any other channel) and ECS data such as Elastic Defend are read with built-in rules. In Windows channels, event IDs the engine doesn't use are irrelevant, not unknown.
- **Everything else is learned from Jev, once per event type.** That covers other EDRs (Defender for Endpoint, CrowdStrike…), SIEM exports, cloud audit logs and anything structured.
  - Records are grouped by the field that names their event type (`ActionType`, `event_simpleName`, `EventID`…), or by their set of fields.
  - Jev gets a few example values per field, tagged by shape: time, IP, GUID, hash, path, small or large integer, and so on.
  - It answers two small questions: what kind of event this is (process start, injection, file write, network, registry…), then what each field holds, from a menu written for that kind of event.

  For a process start the menu offers the new process and the process that created it. For an injection it offers the process that injected and the process injected into. That matches how EDRs name things: `InitiatingProcess*` in Defender, `ContextProcessId` / `TargetProcessId` in CrowdStrike.
- **The mapping is applied to every record by plain code.** Cost grows with the number of event types, not records. Mappings are kept in `~/.jevline/schemas.jsonl` (`--schemas` to change it) by a fingerprint of the event type and its fields, so the same source costs nothing the next time.
- **What to expect.** The schemas live-tested below took 12–14 small requests, about 0.3 s.
- **Every mapping is in the report.** A process field that only ever holds long numbers (9 digits or more) is treated as a unique ID, not a PID. Anything that looked uncertain is listed: a field Jev was less than 50% sure of, two fields claiming one role, no time field, or started processes whose parents never appear. `inspect` shows the mappings already learned and never calls Jev.

Without a unique process ID, a process is identified by its PID and creation time, as Defender reports them. Paths match however the volume is written (`C:\…` or `\Device\HarddiskVolume3\…`). Times can be ISO 8601 (no offset means UTC, as Sysmon's `UtcTime` is) or epoch seconds, milliseconds, microseconds, nanoseconds or Windows FILETIME, whichever gives a plausible date. Locale formats such as `9/21/2026 5:18:50 PM` are refused rather than read in this machine's time zone.

**Tested schemas.** The shared test incident is rendered as Sysmon, as Defender for Endpoint Advanced Hunting CSVs (five tables) and as CrowdStrike Falcon FDR events. Offline, all three must find the same incident. Live with Jev (October 2026), all three found the same incident:
- Jev mapped every Defender and CrowdStrike field the investigation needs correctly;
- the same three processes were linked from each source;
- `cmd.exe` scored 0.76–0.79 in each, just under the threshold.

## How it works

```
files ─▶ read ─▶ normalize ─▶ processes ─▶ links ─▶ rounds of Jev questions ─▶ incident + timeline
         (parallel) (one model)   (identity)   (typed)    (parallel, cached)
```

1. **Read and normalize.** Large files are parsed on several cores in byte ranges and reassembled exactly as a single reader would produce them. Every record becomes one canonical event: kind, time, host, acting process, target process, file, registry value, pipe or network destination.
2. **Processes.** A process is identified by host and GUID when the source has one, otherwise by host, PID and start time.
   - **PID reuse:** each PID's lifetimes are tracked, so a reused PID never joins two processes.
   - **Twin records:** a Security 4688 and the Sysmon 1 of the same start are merged into one process, so a source with GUIDs and one without describe it the same way.
   - **GUIDs seen late:** when Sysmon doesn't log process creation, a process starts in Security 4688 (no GUID) and its later Sysmon events carry a GUID. That GUID joins the process running with that PID and image at the time.
   - **Two sources, two GUIDs:** Sysmon and an EDR such as Elastic Defend name the same process with different IDs. The ID from the second source joins the process the first already named, if it has the same host, PID and image at the same time (two live processes never share a PID). Within one source, a different GUID is always a different process. Combining the Elastic Defend and Windows exports of CLA-WS-214 gives 25,705 processes, against 25,673 for the Windows logs alone, rather than about 51,000.
   - **Processes that started before the logs** may be mentioned by PID earlier than by GUID, and are still recognised as one process.
3. **Links.** These are every observed way the attack can move. Between processes:

   | Link | From |
   |---|---|
   | `spawned` | parent and child; also the process that really created a child under a spoofed parent (Elastic Defend `process.parent.Ext.real.pid`), one that opened the child's recorded parent with create-process rights (0x80) at most 5 s before it started, and the process that had the child started through WMI, COM or the Task Scheduler (Elastic Defend `process.Ext.effective_parent`; the broker, such as WmiPrvSE.exe, is the recorded parent) |
   | `injected` | Sysmon 8, EDR injection APIs, and Sysmon 25 (`Image is replaced`) from the process's creator. `detail` lists the steps and, in brackets, the technique they prove: `VirtualAllocEx + WriteProcessMemory`, `WriteProcessMemory + SetThreadContext (process hollowing)`, `WriteProcessMemory (shellcode)` |
   | `opened_for_injection` | a handle with VM write and operation, create thread, or full access (credential reads such as `0x1410` are activity, not links) |
   | `dropped_and_ran` | the last process to write the file (or one with the same SHA-256) a process started from |
   | `dropped_and_loaded` | the last process to write a DLL another process loaded |
   | `pipe` | the creator and a client of a named pipe (not an unnamed one: Sysmon labels all of those `<Anonymous Pipe>`) |
   | `persisted_and_ran` | a Run key, Winlogon or logon-script value, service, scheduled task, IFEO entry or Startup-folder shortcut, linked to the next start of the payload it launches |
   | `persists` | the process that registered that persistence (or, when a service did it, the job or process that asked it to) and the last process to write the payload before the registration, linked to the registration itself |

   **Work done through an intermediary.** Windows services do work on a process's behalf: BITS downloads and copies files, the Task Scheduler and WMI start programs, Explorer creates shortcuts. Linking the service process would pull in everything it ever did for anyone. Instead, each request becomes its own **job** with only that request's work:

   | Link | From |
   |---|---|
   | `requested_job` | the process that created a BITS job (BITS-Client event 3 `processPath`/`processId`, or 16403) to the job |
   | `carried_out` | the service process (`svchost.exe -s BITS`) to the job it ran, shown for context; the service itself never joins |
   | `handed_off` | the process that wrote a file to the job or process that then copied or renamed it (Elastic Defend `file.Ext.original.path`), so a payload moved by another process keeps its origin |
   | `near_in_time` | when a service wrote into a Startup folder and nothing logged who asked, the actions in the 10 s before it, as a timing-only lead; Jev is told it's timing only |

   A job's writes to its destination (and the temp files it renamed from) belong to the job, so the shortcut BITS placed in the Startup folder is the job's, and its `persists` link starts at the job. Jobs other processes requested (Edge's updater, Windows Update) stay outside the incident: they have no link from it. Startup shortcuts are resolved to their target through the app-compat inventory (`InventoryApplicationShortcut` `ShortcutPath`/`ShortcutTargetPath`) when the shortcut's own write doesn't say. Causality still applies: a job an injected process requested counts only if it came after the injection.

   In a live test where a loader had BITS copy a shortcut into the user's Startup folder, the loader's job joined the incident and `adjudicate` on the shortcut answered `part_of_intrusion`, while the browser updater jobs the same service ran on that host were all rejected. Before this, the shortcut's only writer was `svchost.exe` and nothing connected it to the incident.

   Between processes and the accounts, hosts, addresses and domains in logs without processes (authentication, firewall, proxy, DNS, web server). These are followed both ways, so a C2 address reached from an incident process leads to every later process or host that contacts it:

   | Link | From |
   |---|---|
   | `contacted` | a process connected to or looked up an address or domain; or, in a firewall flow with no process, a host or address connected to one |
   | `logged_on` | an account logged on to a host |
   | `logon_from` | a logon to a host came from an address or another host |
   | `used_account` / `failed_logon` | an address logged on (or failed to) as an account |
   | `requested` | an address sent web requests to a server |

   An internal address is the host it belongs to whenever any event says so (a record's `host.ip`, a logon's target address). Loopback addresses and built-in identities (`SYSTEM`, machine accounts ending in `$`) are left out.

4. **Rounds.** Starting from the seed, each round collects every process that a link connects to the incident, asks Jev about all of them, and adds the ones Jev links. It stops when a round adds nothing.
   - **Causality:** a process can only pass the incident on through what it did after it joined. A child that explorer.exe started before 2.8.exe injected into it is never even a candidate.
   - **Re-asking:** a process Jev rejected is asked again only if new links reach it.
   - **Complete injections join without a question.** When an incident process injects into another completely (memory it allocated there and wrote, or a remote thread, APC or hijacked thread context, including `Wow64SetThreadContext`), the target joins from the injection, marked `basis: injection`. So does a process its creator hollowed (started it suspended and wrote into it or set its thread context, Elastic Defend marked the write `hollow_image`, or Sysmon 25 saw its image replaced) and one Elastic Defend saw receive shellcode (`shellcode`, `allocate_shellcode`, `execute_shellcode`). A long-running process such as explorer.exe would otherwise be judged on its whole life and score low: in one real intrusion a ghosted payload allocated and wrote memory in the user's Explorer, which then contacted new infrastructure and injected into Edge. A single write is still a question: debuggers and security products write into other processes.
   - **Reach into processes left out.** A timeline row for an injection, or a handle that can inject or create processes, into a process outside the incident carries `target` and `target_after`: what that process did in the next five minutes (its children, connections, lookups, writes, injections and handles). The review sees where the attacker went even when Jev does not link it.
5. **Questions.** Each candidate gets its own request with one Noul: "part of the same incident, continuing its malicious execution chain?". Jev isn't asked for a basis: the links already record exactly how a process is connected, and in the live check a Choice between overlapping bases changed between identical requests. It sees:
   - the seed;
   - the incident processes the candidate's links come from, and when each joined;
   - the links themselves;
   - samples of what the candidate did after it was linked, with executables, scripts and persistence keys first.

   Candidates that would look identical to Jev apart from PID and start time (for example 1,350 relaunches of one beacon) share one question that says how many there are. The names PowerShell makes up on every start (`__PSScriptPolicyTest_*` scripts, `\PSHost.*` pipes) don't count as a difference.
   An account, host, address or domain is shown with its **prevalence**: how many processes, hosts, accounts and addresses touched it across the whole input. That lets Jev tell common infrastructure (a public resolver, a search engine) from addresses only the incident touched. A link seen many times shows how often and until when (a beacon's hundreds of connections), and it counts for causality if any of it came after the incident side joined.
   **Infrastructure only the incident used.** An address, domain, account or host also carries `seen_outside_incident`: how many processes, hosts, accounts and addresses outside the incident touched it, or `none`. Jev scores attacker infrastructure that only the incident touched well below processes, yet far above common infrastructure: on WS-02 (live, October 2026) its C2 domains and addresses scored 0.57–0.77, while `www.google.com`, a Windows Update host and `8.8.8.8` shown as contacted by the same malware scored 0.05–0.20. So such exclusive infrastructure links at `--entity-threshold` (0.5); anything that unrelated activity also touched still needs `--threshold`. A relaunch links at `--entity-threshold` too: a process running a file the incident wrote, started by persistence the incident registered (`dropped_and_ran` and `persisted_and_ran` from members). With no parent in the incident, Jev scores it below its first run: 0.76 for an MSI-dropped `agent.exe` that its Run key started again on WS-03 (live, October 2026). The answers the Windows DNS Client service relays (Elastic Defend `lookup_result`) are not contacts by `svchost.exe`: the asking process's own lookup links instead, so the resolver doesn't make every domain look shared. Each decision reports the threshold it used, and members in a request show how they joined (`joined_via`).
6. **Review flags.** Jev's answer to an identical request varies by up to about 0.05. Decisions within `--margin` of the threshold are marked `review`, because a fresh run without the cache could decide them the other way.
7. **Repeats folded.** The same activity repeated without any meaningful change is reported once: a beacon, a brute force, a scheduled relaunch.
   - **Timeline:** a process's events count from when it joined, so an injected explorer.exe's earlier activity isn't listed. Each run of the same activity is one row, with `count`, `until`, `every_s` (the usual interval) and `last_event_id`. "The same" means the same host, kind, process and detail. A different destination, domain, account, registry value or process makes a new row, and so does activity that resumes after a quiet hour (or three times its usual interval, for slower cycles).
   - **Incident and rejected lists:** identical processes are one row with `repeats`: the count, the last start, and every other member's key, PID and start. They must have the same executable, user and hash, the same (or an identical) parent, and the same links into the incident. `unfold()` gives every member back.
   - **Changing parts:** numbers and generated tokens don't count as a change in a process's folder and arguments, in registry key paths, or in the names of files that aren't executables. Examples are installers rerun from `is-OB9B3JUD4C.tmp`, cache entries `f_00a1b2`, handles such as `$8D0572`, and `RecentDocs\12`. Such rows say how many `variants` they stand for. Executable names and registry values are always compared exactly, so two dropped payloads stay two rows.

   On the CLA-WS-214 exports (Elastic Defend and Windows logs, live), 1,495 incident members become 99 rows and 21,795 events become 2,512 timeline rows. What's left is mostly distinct work, such as three PyInstaller payloads each unpacking 96 different modules.

## In the browser

The website runs this engine in the visitor's browser, so log files are read and linked on their device. The browser and Node use the same code apart from file access:

- **One code base.** `scripts/build_site.js` publishes `src/web-worker.ts` and every module it imports as JavaScript, by erasing the type annotations (the engine uses erasable syntax only). There's no bundler, compiler or dependency. A module that imports anything from Node fails the build.
- **Off the page's thread.** The engine runs in a Web Worker. `src/browser.ts` reads `File` objects in 8 MB chunks cut at line breaks, so a file never has to fit in one string. Each chunk goes through the same parser as one of Node's worker ranges. A CSV field quoted across two chunks makes the file be read again in one piece, as in Node.
- **Same results.** A test reads every test format from `File` objects in chunks as small as 7 bytes and requires exactly the Node reader's events. Another runs a whole analysis with Node's globals removed.
- **Jev through the site's relay.** Browsers can't call TypeSafe directly. `relay()` sends each request to the site's `/api/jev`, with the visitor's key or, without one, the site's own key (within a per-visitor limit).
- **Learned schemas** are remembered in the browser's local storage. They hold field names and roles, never data.

In the browser, files are parsed on one core. The browser code path, timed in Node, read and linked the 1,242 MB Elastic Defend export of CLA-WS-214 (705,017 records) in 12.6 s with 1.5 GB of memory. The command line takes about 4 s on 8 cores. Browsers may be slower, and a tab's memory limit is the practical ceiling on how much you can load at once.

## Reproducibility

The same incident should give the same result whatever telemetry it arrives in, and the same input should give the same result every time.

- **No source-specific values in requests.** Processes are labelled `seed`, `I1…` and `C1…` within each request. Times are relative to the seed in whole seconds, and hosts and users are in one canonical form. GUIDs, record IDs and file positions are never sent.
- **Deterministic order.** Candidates, links, batches and samples are ordered by time, then names, never by input order or completion order. Concurrency can't change the results, because each round's requests depend only on the decisions of the rounds before it.
- **One candidate per request.** Each decision rests only on that candidate's own evidence, never on which other processes happened to be in the logs alongside it.
- **Cache.** Jev isn't deterministic: the identical request can come back a few hundredths different. Exact replays therefore come from the cache (`--cache`), which stores every answer under the SHA-256 of its exact request. A replay of the full CLA-WS-214 investigation made 0 calls and reproduced the report exactly, and `requests.jsonl` lets anyone check what Jev was asked.

[`test/repro.test.ts`](test/repro.test.ts) enforces this. One incident (injection, drop and run, persistence, a named pipe, credential access, PID reuse and unrelated noise) is rendered as:

- Elastic Agent NDJSON with Security 4688 twins;
- a Splunk-style Sysmon CSV with fully qualified hosts and `DOMAIN\user`;
- `key=value` text;
- shuffled lines;
- Sysmon and Security as separate files, in either order;
- Sysmon without process-creation events, with starts from Security 4688 (same incident and rejections; the requests differ only where 4688 has less to say, such as hashes);
- CSV and text together, so every event is duplicated.

All of them must send Jev **byte-identical requests** and produce the same incident. Batch size, concurrency, grouping and cache replays must not change any decision. Security 4688 alone must find exactly the lineage it can see.

## Performance

On an Apple M2 Max, with Jev replaced by the offline stand-in. This measures the engine's own time; with Jev, each round adds one round of requests, which run in parallel.

| Input | Records | Total | Records/s | Peak memory |
|---|---:|---:|---:|---:|
| CLA-WS-214 Elastic export, NDJSON, 955 MB (Sysmon + Security, 6 days) | 310,942 | 2.6 s | 121,000 | 2.0 GB |
| CLA-WS-214 Elastic Defend export, NDJSON, 1,242 MB (`endpoint.events.*`, 6 days) | 705,017 | 6.6 s | 107,000 | 2.4 GB |
| Both exports together | 1,015,959 | 9.6 s | 106,000 | 3.3 GB |
| Synthetic, 300,000 events, NDJSON with 4688 twins / CSV / text | 300,000–382,000 | 2.0–2.4 s | 146,000–162,000 | 0.9–1.1 GB |
| Synthetic, 1,000,000 events, NDJSON with 4688 twins / CSV / text | 1.0–1.3 million | 6.7–9.3 s | 137,000–148,000 | 1.7–2.4 GB |

**Live, with Jev (jev-1.13.0), on the CLA-WS-214 export:**
- **Full investigation outward from 2.8.exe:** 364 requests over 6 rounds, about 700,000 input tokens, 7.6 s end to end (2.3 s local, the rest Jev at 8 requests in flight). The previous engine needed one request per process start and pass on the same file: 28,813 to 57,581.
- **Rerun after an engine change:** reused 219 cached answers and sent 102 new requests, 3.8 s.
- **Replay from the cache:** 0 calls, 2.3 s, an identical report.

```bash
node engine/bench/bench.ts                       # synthetic 100k / 300k / 1M events in three formats
node engine/bench/bench.ts export.ndjson --seed name:2.8.exe
node engine/bench/jev-batching.ts export.ndjson --seed name:2.8.exe --context "..." --round 2 --live
```

**Live, with entities (October 2026).** On the same export, with accounts, hosts, addresses and domains linkable, the investigation took 341 requests and 7.5 s.
- **Linked from the processes into the attacker's infrastructure:** the C2 `193.178.158.107` and two other addresses 2.8.exe contacted, the hollowed Notepad's `sxdment.click`, and twelve algorithmically generated domains the fake `spoolsv.tmp` copies looked up.
- **Rejected:** `www.google.com` and the Google and Bing addresses 2.8.exe touched (0.29–0.73).
- **Just under 0.8, flagged for review:** three ground-truth items: the DGA domain `dym1vps…com` (0.79), the Telegram C2 `149.154.166.110` (0.79) and `193.178.158.65` (0.59).

**Live, on the Elastic Defend export (October 2026),** scored against the analyst's attack chain for CLA-WS-214 (41 processes after the seed, up to 2026-09-24 16:41):

| Input | Jev requests | Total time | Ground-truth processes found | Other processes in the window |
|---|---:|---:|---:|---:|
| Elastic Defend alone | 376 | 10.7 s | 33 / 41 | 1 |
| Elastic Defend + Windows logs | 412 | 14.6 s | 40 / 41 | 1 |

- **Elastic Defend alone** misses four `RuntimeBroker.exe` injections it didn't record (only one appears in its API events). It also scored the relaunched `a2p9xg7d.exe` at 0.77 and `FnHotkeyUtility.exe` (9644) at 0.75, which cost the installer's two descendants as well.
- **With the Windows logs** the injections and the installer chain are linked. The only miss is `FnHotkeyUtility.exe` (9644) at 0.76. The one extra process is the `msedge.exe` that the hollowed Notepad started and injected, which the chain lists for Chrome but not Edge.
- **Linked infrastructure:** the C2 `193.178.158.107`, the Telegram C2 `149.154.166.110` (0.81) and the DGA domain `dym1vps…com` (0.82), all three previously just under the threshold, plus `sxdment.click` and the DGA domains the fake `spoolsv.tmp` copies looked up.
- **Run to run:** a later run on the same inputs, in the [README's results](../README.md#results-on-a-real-intrusion), found the same for these two inputs (33 and 40 of 41) but asked 392 and 1,123 questions. Jev's answers near the threshold vary a little between runs, and when a borderline process with many children joins, its children become candidates too.
- **Folding:** the combined incident's 1,495 members are shown as 99 rows, and its 21,795 events as 2,512 timeline rows. 2.8.exe's 1,591 connections to its C2, every ~290 s for five days, are one row.

[`test/entities.test.ts`](test/entities.test.ts) covers an intrusion seen only through logs without processes, in three formats the engine has no rules for: a JSON authentication log, CSV firewall flows and a JSON web access log.
- From the attacker's address it finds the account used, the two servers reached through it and the attacked web server. It rejects other visitors of that web server and the shared resolver, and never considers unrelated accounts or a separate brute force.
- The authentication log in another format (CSV with different column names) finds the same incident.
- From the malware process it reaches its C2 and then a second host that contacted the same C2 later.

### Batching

`jev-batching.ts` is a live check (about 30 calls, so it spends credit and sends that telemetry to TypeSafe). It asks the same 20 real candidates alone, in batches of 10, in one batch of 20, in reverse order and again, then reports any differences, threshold flips and latency per call. Its first run (October 2026, jev-1.13.0, round 2 of the CLA-WS-214 investigation):

| Compared with asking alone | Largest difference | Mean difference | Decisions that flip at 0.8 |
|---|---:|---:|---:|
| The identical request again | 0.03 | 0.01 | 0 of 5 |
| Batches of 10 | 0.18 | 0.04 | 1 of 20 |
| One batch of 20 | 0.20 | 0.05 | 1 of 20 |
| One batch of 20, reversed | 0.25 | 0.04 | 2 of 20 |

- **Clear-cut candidates are stable.** They scored 0.89–0.95 however they were asked.
- **Borderline ones move with the company they keep.** A `cmd.exe` scored 0.50 alone and 0.25–0.32 in batches; a dropped `.tmp` scored 0.78 alone and 0.92 in every batch.
- **Batching saves tokens, not time.** About 960 input tokens per candidate in a batch of 20 against about 2,160 alone. Calls took about 100 ms alone and about 190 ms for 20, so single-candidate requests in parallel are as fast.

That's why the default is one candidate per request.

## Limitations

- **Not re-measured on CLA-WS-214.** The results above predate `--entity-threshold` and `seen_outside_incident`; on WS-02 they linked all eleven C2 and delivery addresses and domains, against three before.
- **Validated on one incident.** The scores above come from one host and one analyst's attack chain, which stops on 2026-09-24. Decisions after that, and on other incidents, haven't been adjudicated. Many decisions sit near the threshold (155 answers in the combined run), so a fresh run without the cache can move a few of them.
- **Rate limits are unknown.** TypeSafe doesn't publish them; 429 and 529 answers are retried with backoff. Lower `--concurrency` if you see many retries.
- **Unstructured text is only lightly understood.** Plain-text lines are read as `key=value` pairs plus the message; free-form messages (classic syslog) aren't yet reduced to templates, so they rarely carry a process chain.
- **No link from an account to the processes it ran.** An account joins through logons, but the processes it then started on a host don't join through it (that would pull in a user's whole working day). Seed one of those processes to follow it.
- **BITS is the only intermediary with its own log mapping.** Task Scheduler, WMI and SCM requests still link through Elastic Defend's `effective_parent` and `persisted_and_ran`, not as jobs. BITS jobs need the `Microsoft-Windows-Bits-Client/Operational` channel; without it, a Startup write by the service falls back to `near_in_time`, which Jev scores too low to join on its own.
- **No remote-execution links yet.** Hosts connect through logons and shared addresses, but a process started remotely (PsExec, WMI, WinRM) isn't linked to the process that started it.
- **Only what the telemetry records.** Without Sysmon 8/10 or EDR API events there are no injection links; with Security 4688 alone only lineage is visible. The reproducibility tests show exactly this degradation.
- **One JSON document is read whole**, which V8 limits to about 512 MB. Use NDJSON for larger exports.
- **"Other" events aren't kept.** Privilege use, logoffs and handle auditing are counted in `inspect` but not used.

## Development

```bash
cd engine
npm ci              # TypeScript and Node types, for type checking only
npm run typecheck
npm test
```

| Path | Contents |
|---|---|
| `src/read.ts` | Format detection, JSON, NDJSON, CSV and text parsing from any source of lines |
| `src/normalize.ts` | The built-in sources (Windows event logs, ECS), into the canonical model (`src/model.ts`) |
| `src/schema.ts` | Learning any other schema: grouping, value shapes, the questions Jev answers, mappings and their cache |
| `src/identity.ts` | Process identity: GUIDs, PID lifetimes, 4688/Sysmon twins, GUIDs seen late, parents |
| `src/links.ts`, `src/entities.ts` | Typed links between processes, and the accounts, hosts, addresses and domains of logs without processes |
| `src/investigate.ts` | Rounds, causality, grouping, and exactly what Jev is asked |
| `src/repeats.ts` | Folding repeated activity in the results |
| `src/jev.ts`, `src/hash.ts`, `src/standin.ts` | TypeSafe client (retries, concurrency, answer cache), SHA-256 the same in Node and browsers, the offline stand-in |
| `src/pipeline.ts` | Everything after reading: combining inputs, processes, links, the seed, the investigation and the report (Node and browser) |
| `src/analyze.ts`, `src/worker.ts`, `src/files.ts`, `src/cli.ts` | Node only: parallel parsing on several cores, files (logs, answer cache, request log, learned schemas), command line |
| `src/browser.ts`, `src/web-worker.ts` | Browser only: reading `File` objects in chunks, the relay transport, the website's engine thread |
| `test/` | Unit tests and the reproducibility harness (`incident.ts` renders the shared incident) |
| `bench/` | Throughput benchmark and the live batching check |
