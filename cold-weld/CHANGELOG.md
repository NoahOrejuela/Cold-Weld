# Changelog

## 0.22.2

Fixed
- The verdict reader could return the wrong verdict. It read the words after the first "verdict" anywhere in the
  report, so "Summary: this verdict is not malicious ... Verdict: benign" was read as malicious, and "before reaching
  a verdict I read the log ... Verdict: malicious" as no verdict. It now reads the labelled Verdict line or heading
  first. This verdict is what `bench` grades, what an unattended run records for its alert, and what `cold-weld ir`
  puts in its title and bottom line.
- The audit log called autonomous actions human approvals. A call an unattended rule let through, or the undo of one
  that expired, was logged with `approval: approved`, which the README defines as a person saying yes. They are now
  `auto_rule` and `auto_expiry`; a person's approval from the queue stays `approved`.
- `improve --auto-adopt` changed the harness without an audit line or a record of who adopted it. It now leaves the
  same `harness_adopted` line and `adopted_by` as `cold-weld adopt`.
- Harness notes to the model could make two user turns in a row: the nudge after an empty reply, and the "limit
  reached, write your report" turn in text-tool mode. Chat templates that require alternating roles (Gemma's) make
  the server refuse that, which ended the run without a report exactly when one was asked for. Notes now join the
  previous user turn, as the stall fallback already did.
- Under pytest (not unittest, which CI uses), test_core's fake ping leaked into later test modules and made the
  real-ICMP tests fail; its module cleanup now runs under both.
- README: removed "no approval queue for unattended runs" from Not done yet (the queue exists), and corrected advice
  that a temperament's `auto` approvals grant unattended autonomy (a rule's `auto` list does).

## 0.22.1

Fixed, all in `cold-weld ir`:
- A queued action that had since been approved, denied, refused or expired was still listed as "Awaiting approval",
  with an approve command, and counted in the bottom line. Each action now shows its state; a pending action past
  its expiry shows as expired.
- Log text could add Markdown to the report. A command, request path or user agent from the intruder went in as
  written, so a backtick closed the code span early and `![x](http://...)` became an image that would load when the
  report was viewed. Log values now go in as code spans they cannot close, or as escaped text; the run's own words
  lose only links, images, HTML and table pipes. Control characters are escaped in the written file too, as they
  already were when printed.
- In an auditd log, tempo names sessions `ses N`, not by host, so the filter meant to drop unrelated sessions (a
  backup job in the same log) dropped every session: the report lost the human-to-agent handover and said there was
  no timing at all. Sessions are now filtered only when some are named by the host that used the canary.
- A signed beacon from anywhere on the network counted as evidence for your own tester and against every intruder
  profile. It now counts only from a source that touched the decoys or a host that used the canary. The report also
  read only the capture's total line; it now reads `beacon_scan`'s per-source lines.
- Timestamps with a UTC offset (`+01:00`) were compared and shown as if they were UTC.
- A log line carrying a canary without an ISO timestamp (syslog) added a host named `?`, or the day of the month.
- The fallback evidence, for runs without a canary, ran on into the Next steps bullets, and missed a one-line
  `Evidence: ...` written inline.
- A planted key used twice was listed twice under Indicators.
- 127.0.0.0/8 and 169.254.0.0/16 sources counted as outside your address space.
- A broken audit chain was left out silently; it is now a gap.
- An `actors.toml` weight of 0 crashed the report (division by zero) and a negative one inverted its meaning; both
  are refused. A run record named by path without its `.json` copy failed with a bare file error.

## 0.22.0

Added
- `cold-weld ir [RUN] [--out FILE]`: a compact incident report built from a run's evidence, with no model involved.
  It opens with a one-paragraph bottom line (verdict, host, what happened and when, the theorized actor, what awaits
  approval), then key evidence, a timeline, theorized actors, actions, gaps and indicators. It reads what Cold Weld
  recorded around the run: the unattended result and queued actions, the canary registry and hits, Lebel telemetry
  for those canaries (up to the run's time; decoy lifecycle lines are not counted as touches), and the run's `tempo`
  and `beacon_scan` results. Every address and credential in it is one of those values. When a run involves no
  canary, the report quotes the run's own evidence and does not characterise an actor.
- `operator/actors.toml`: five editable actor profiles scored on 14 signals, with weights for and against. A signed
  beacon in a capture weighs against every intruder profile. An `actors.toml` naming an unknown signal is refused
  with the list of known ones. Operator folders from before 0.22 use the shipped profiles.
- Each run record now has a `.json` twin (`state/runs/<stamp>-<temperament>.json`) with the task, report, findings
  and events, each tool result cut at 20,000 characters. Storage retention treats it like the record.

## 0.21.5

Three bugs found by running a full lab intrusion through unattended mode: Lebel decoys, an intruder that takes and
replays their canary credentials, the canary watcher, and the canary-hit rule. Unattended tests had never had the
model call a read tool.

Fixed
- Unattended mode queued read-only tools for human approval. `force_ask` was meant to make every change or probe go
  through the rule's auto list, but it applied to reads too, so `read_log`, `search_logs`, `tempo`, `lebel_report`
  and the rest waited for a human: an unattended run could not read any evidence on its own, and a read-only rule
  (the shipped `wazuh-high`) could do nothing. Reads now run; changes and probes still need the rule or a human.
- `tempo` could put the human-to-agent switch on the human's last slow commands. It took the first point where the
  next five gaps had an agent-paced median, and a window of 18 s, 49 s, 1.3 s, 1.7 s and 1.1 s qualifies. It now
  steps forward to the first command followed at an agent's pace. The sample-log test had accepted any time in a
  15-second window, which is why it passed; it now checks the exact command.
- A queued action was counted as a tool error, labelled `[ERROR]` in the run record and counted toward the
  decision-flow stall interrupt. It is now `[QUEUED]`, counted separately ("queued for approval: N" in the record's
  header), and is not a stall: waiting for a human is not the model going round in circles.

## 0.21.4

Fixed
- On Python 3.11 and 3.12, Lebel's HTTP decoy answered a request line it could not parse (garbage, or an
  unsupported HTTP version) with a bare HTML body and no status line or headers. Those Python versions leave such
  a request at HTTP/0.9, and nginx never answers an error that way, so it gave the decoy away. Errors are now
  always full HTTP/1.1 responses. Python 3.13 was not affected, which is why the tests (run on 3.13) passed.

Added
- `.github/workflows/tests.yml`: the test suite on Python 3.11, 3.12 and 3.13 on every push and pull request,
  then an install and `cold-weld init`. The suite now passes on all three.
- `.gitignore` covers virtual environments and Lebel's runtime files beside the sample logs.

## 0.21.3

Faster runs on local model servers. Measured on llama.cpp with Qwen3 0.6B on a 2-core machine.

Changed
- The context budget now trims with headroom. Once a conversation outgrew `COLD_WELD_CONTEXT_CHARS`, `fit()`
  blanked the oldest result just far enough to fit, which edited an early message on every turn. Local servers reuse
  their work only for the unchanged start of a prompt, so from then on each turn made the server reread nearly the
  whole conversation: 6,273 tokens in 110 s per turn on the test machine, against about 600 tokens in 5-17 s before
  the budget filled. It now trims to 70% of the budget, and the next turns only add to the end. Over 40 turns of
  2,000-character results, turns that edited an earlier message fell from 31 to 8; at the default budget, text the
  server must reread fell about fourfold (28,000 to 6,000 characters per turn). The trade-off: right after a trim the
  model sees 70% of its budget, losing old tool results a little sooner.
- The run's reason ("unattended: alert ... (rule ...)") is now the last line of the system prompt instead of part of
  the temperament stance. It differs for every alert, and before, everything after it (memory, tool guidance, the
  playbook index) was reread for each one. Two alerts under the same rule now send identical system prompts up to
  that line.
- The storage check walks `model_dir` and `runtime_dir` at most once an hour (their sizes are kept in
  `state/storage-sizes.json`): 101 ms for a 45,000-file folder became 0.5 ms. `cold-weld storage` always measures
  fresh. The state, operator and harness folders are walked every time, as before.

## 0.21.2

Fixed
- `cold-weld queue approve` skipped the storage ceiling: a `lebel_deploy` (or any `grows_storage` tool) queued by
  unattended mode and approved while over the ceiling still ran. Approval now measures, cleans and applies the
  ceiling like any run, in `queue_decide` itself so every caller gets it.
- Unattended mode decided "over the ceiling" by searching warning text for a phrase; it and the approval path now
  compare usage with the ceiling directly.

Changed
- The audit log is compressed at gzip level 6 instead of 9 when it rotates. On audit lines (whose chain hashes do
  not compress) that halves the time with no larger file: 0.74 s became 0.39 s for 50 MB here, and that is the
  time tool calls wait on the log's lock. Telemetry stays at level 9: it shrinks about 66x and nothing waits on it.
- `cold-weld audit verify` reads the rotated files one line at a time instead of decompressing them all into
  memory. On a 205 MB chained log across four rotations: the same 3.9 s, 16 MB of memory instead of 400 MB, and
  memory now stays flat however many rotations there are.

## 0.21.1

A review of the codebase, focused on Lebel's network-facing code, which had not had a line-by-line read since it
came back into the tree.

Fixed
- Lebel telemetry could outgrow its cap many times over. Writing a line past the cap (a lifecycle line or an
  autoscuttle) reset the capped state, so the next request wrote a fresh `telemetry_capped` marker and a `count`
  line. Under `log-only`, every probe after the threshold also logged an autoscuttle line: the once-per-source
  check compared the reason text, which carries a growing count. Sixty probes against a 2,000-byte cap made a
  28 KB file; they now make one autoscuttle line, one marker and a file just past the cap. Only lifecycle lines and
  a scuttle that shuts a decoy down are written past the cap; per-source scuttles count like requests.
- Each decoy accepted unlimited concurrent connections, a thread each: a client opening thousands of idle
  connections cost the defender's host thousands of threads. A decoy now holds at most 64 and closes the rest at
  once, without a thread.
- What a decoy remembers per source (rate history, unknown paths, ignored sources, logged trips) grew without
  limit under a long scan or an IPv6 address spray. Each now has a fixed bound.
- A hive stopped while a decoy was rearming could miss that decoy's new listener, and a failed write of the state
  file (a full disk) killed the decoy's thread with its socket still bound. Both fixed; the state file is now
  best-effort, as telemetry is the record.
- `tempo` rejected epoch-millisecond timestamps, which many EDR and SIEM exports use, and reported "no timestamped
  lines".
- `egress` stopped on a process that exited while its /proc entries were being read.

Changed
- The three decoy kinds share one server base (`DecoyServer`) instead of three copies of the same class.
- Tests: the `log-only` test asserted one trip per distinct reason, which the growing count satisfied while the
  spam happened; it now asserts one trip, and a rate-based case was added. New tests cover the cap with
  always-written lines interleaved, the connection limit, and the per-source bounds. Unused imports removed
  (a static check now finds no undefined names or dead imports).

## 0.21.0

Added
- `egress` (read): this host's outbound TCP connections with the owning process, user, parent, executable and age,
  read from `/proc`. It flags a shell or interpreter talking out, a deleted, temp-folder or freshly written
  executable, a tunnel's shape (one process reaching many internal hosts plus one outside), and mining-pool
  ports. `egress_saved` does the same for a saved Windows `netstat -ano`, with a `FILE.tasklist` beside it for
  process names. "Outside" means outside RFC 1918, CGNAT, link-local and IPv6 private space, so documentation and
  other reserved ranges count as outside.
- `tempo` (read): times the commands in a log per session. It reports human pace (median gap 10 s or more), agent
  pace (0.5-5 s; Unit 42 measured 1.4 s) or script speed (under 0.3 s), where a human pace gave way to an agent's,
  and the written tells (`===` headers, reasoning comments, distinct Base64 payloads). It reads auditd (EXECVE
  joined to SYSCALL, hex arguments decoded), bash history with timestamps, JSON exports (nested fields such as
  `user.name`) and timestamped text logs.
- Both are standard-library scripts in `operator/scripts/` that work with no settings; `egress.toml` and
  `tempo.toml` ship commented out for operators who want an `expected` list, other thresholds or a session regex.
  Process and command text is printed escaped, cut short and labelled as data.
- `sample_logs/app07_tempo.log`: a human's recon handing over to an agent, beside a backup script (the benign twin).
- Flows point at them: `egress` for the live-connection questions in fruitshell, reverse_shell_relay,
  sliver_implant, tunnel_chisel_frp and xmrig_cryptominer; `tempo` in linux_privesc_kit, the framework method and
  `ir_agentic_intrusion`.

## 0.20.0

Lebel is part of Cold Weld again. 0.19.0 split it into a separate package; it now ships inside the operator
folder with every 0.19.0 feature kept: http, tcp (Redis, FTP) and ssh (HASSH) decoys, `hive.toml` with
`max_decoys = 4`, lint before deploy, `report`, rearm, hashed credentials, `watch_canaries`, the templates, and
telemetry schema 1. Its manual is `docs/lebel.md`.

Changed
- Lebel's code is in `operator/scripts/lib/lebel/` (standard library only) and `scripts/lebel.py` runs it. Nothing
  to install, nothing fetched from a package index, and it works under whichever `python3` runs the tool.
- The canary watcher keeps its own list of Lebel's lifecycle events again instead of importing Lebel into the
  Cold Weld process. A test fails if it and Lebel's `NOT_TOUCHES` ever differ.
- `scripts/lebel.py` exits quietly when its output is piped into `head`, and neither it nor the supervisor it
  starts writes `__pycache__` into the operator folder.

Removed
- `requires_module` (tools.toml) and the `operator/vendor/` lookup: they only existed to find an external Lebel.
  The check also gave false results: in a virtual environment it reported Lebel as installed while every call
  failed, because tools run the `python3` on PATH, not Cold Weld's own interpreter.
- The `pip install lebel` hint. No package by that name is Cold Weld's, so the hint would have installed whatever
  someone else registered under it.

Fixed
- The 8 tests that skipped without the Lebel package (the end-to-end decoy path and the telemetry cap) always run.
  Lebel's own 66 tests now run with Cold Weld's: 382 in all, none skipped.

Upgrading an operator folder made by 0.19.0: `cold-weld init` does not touch an existing folder, so copy
`scripts/lebel.py` and `scripts/lib/` from a fresh `cold-weld init` into it, and delete `requires_module` lines
from your `tools.toml` (an unknown key is a config error). Folders from 0.18.0 also need `operator/lebel/` and
the renamed tools (see 0.19.0).

## 0.19.0

AutoHive is now a separate tool, renamed Lebel (0.1.0), with its own package, tests and docs. Its contract with
Cold Weld is Lebel's `docs/INTEGRATION.md`.

Renamed (update unattended rules and any custom tools.toml that name the old tools)
- `autohive_deploy|status|stop` are now `lebel_deploy|status|stop`; `operator/autohive/` is `operator/lebel/`;
  `scripts/autohive.py` is `scripts/lebel.py`; telemetry goes to `sample_logs/lebel.jsonl` (was `autohive.jsonl`).

Changed
- `scripts/lebel.py` is a shim that runs Lebel from `operator/vendor/lebel/` (for air-gapped sites) or
  the installed package. A missing package fails the call with exit 3 and an install hint, not a traceback. The
  0.18 command line (`--profiles`, `--ports`, `--scuttle-404`) still works.
- `lebel_deploy` can now start TCP decoys (Redis, FTP, ...) and SSH decoys (client version string and HASSH)
  as well as HTTP, up to `max_decoys = 4` in the new `operator/lebel/hive.toml`. That file also holds the
  scuttle and capture defaults, which the agent cannot change. A hive with lint errors is refused. `start` waits
  for every decoy to bind and starts all of them or none.
- The shipped `internal_api.toml` served a user list and an admin token with no canary in them, so a value
  stolen from there could not be traced back. Both now carry `{canary}`. Lebel's lint found this.
- The canary watcher takes the list of lifecycle events that are not hits from Lebel when it is installed.
  It adds `rearm` and `error`; `up`, `down`, `telemetry_capped` and `count` were already on it.

Added
- `lebel_report` (read): touches per decoy and per source, autoscuttles, HASSH clusters, user agents, and
  canary ids sent to a decoy.
- `lebel_lint` (read): checks the profiles before a deploy.
- `requires_module` in tools.toml: a Python package a tool's script imports. `cold-weld tools` and every run warn
  once, naming the affected tools, when it is neither installed nor vendored in `operator/vendor/`.
- Lebel's tests moved to its own project. Cold Weld's `test_lebel.py` now covers the integration seam: the
  shim, vendoring, the tools, the shipped hive's limits and lint, an end-to-end deploy, touch, report, watch and
  stop, and the canary lifecycle events. Tests that need the package skip without it.

## 0.18.0

Added
- Seven decision flows for what intrusions drop, each with its markers, a benign twin, a `missing ->` branch on
  every question and a fallback playbook:
  - `shai_hulud.md`: the self-spreading npm worm (v1 and 2.0): install scripts running TruffleHog, rogue
    workflows and `SHA1HULUD` runners, republished packages; preserve the host first, since 2.0 can wipe it.
  - `agent_skill_stealer.md`: agent skills (ClawHub, skills.sh) whose "prerequisite" install delivers Atomic
    macOS Stealer.
  - `sliver_implant.md`: Sliver service installs, notepad/spoolsv injection, its PowerShell signature; the benign
    twin is your own red team, told apart by the engagement beacon.
  - `tunnel_chisel_frp.md`: chisel and frp tunnels used to pivot inside.
  - `xmrig_cryptominer.md`: miners on hosts, and stolen cloud identities provisioning compute.
  - `lsass_credential_dump.md`: Mimikatz, LSASS dumps and DCSync; your own sanctioned memory analysis is the
    benign twin, checked against Cold Weld's audit log.
  - `linux_privesc_kit.md`: exploits compiled on target (PwnKit, CVE-2024-1086, Copy Fail), as Unit 42 saw an
    AI agent do.
- Two playbooks: `ir_supply_chain.md` (packages, agent skills, MCP servers, extensions: blast radius by secrets,
  not just hosts) and `ir_cloud_compromise.md` (stolen keys, miners, LLMjacking, persistence across regions).
- A test that every shipped flow's fallback playbook exists and that every flow is listed in the flow README's
  table, which is how the model picks one.

## 0.17.1

A bug-fix release from a full read of the code, plus a project schematic (`docs/schematic.html`).

Fixed
- Unattended: an alert whose run raised (a missing playbook file, a disk error) left `run` unbound, crashed the
  watcher and stayed in `processing/`, so every later pass crashed on it again. It now goes to `failed/` with
  `<alert>.error.txt`, and the remaining alerts still run.
- Unattended: an alert that failed was still recorded as seen, so re-queuing it after a fix was skipped as a
  duplicate. Only a handled alert now suppresses its duplicates.
- Unattended: a rule without `dedupe` merged every alert with the same match fields (two different hosts at
  level 12 counted as one). Without `dedupe`, only identical alerts are merged now.
- Unattended: a canary hit found by an attended run's `canary_hits` or by `cold-weld canary watch` advanced the
  log offsets, so the watcher never turned it into an alert. Hits are now routed from the hits file, once each,
  whichever scanner found them.
- Unattended: a malformed range in an `auto` bound (`"10.0.0.0/33"`, or a single `not_in_cidr` written without a
  list) crashed the run at the first matching call. Ranges are checked when the config loads, and a single range
  is accepted. Numeric settings given as text are a config error instead of a crash mid-pass.
- `cold-weld watch` exited on the first failed pass (a config typo made while it runs, a full disk). It now
  reports and retries each interval; `--once` still fails loudly.
- `queue approve` could run one action twice when two operators approved it at once; decisions are now serialised.
  `queue approve` exits 1 when an approved action ran and failed; `queue show` of an unknown id is an error
  instead of printing `null`.
- The tool registry promised never to raise but let `OSError` through (a log rotated mid-scan, a disk error),
  ending the run. It is now an observation for the model.
- Model adapter: a 200 reply that is not JSON (a proxy page, a half-started server) and a cut-off response body
  raised past the run's error handling. Both are now model failures, which unattended mode counts toward its pause.
- Canary watcher: a single line longer than one read (64 MB) stalled that log forever; a log rotated between
  listing and reading, or an unreadable offsets file, raised instead of being read next time.
- Beacon sensor: later IP fragments of a large ping were read as ICMP headers. Captures with a link type it cannot
  decode (BSD loopback, for one) reported "no ICMP echo requests" and exited clean; they now warn and exit 1.
  The agent's `beacon_scan` refuses captures over 512 MB instead of reading them whole into memory.
- `bench` and AutoHive leaked a file handle for every TOML file they read.

## 0.17.0

Added
- Unattended mode: `cold-weld watch [--once]` runs the alerts dropped into `state/inbox/`, routed by rules in
  `operator/unattended.toml` (dotted-field matching with values, lists, min/max and contains). Alerts are claimed by
  rename, so a crash never loses or repeats one. Results go to `state/inbox/done/<alert>.result.json`.
- Autonomy per rule: `auto` lists the tools that may run without a human, optionally bounded by argument (exact
  values, lists, CIDR ranges, min/max, contains, regex pattern, in_cidr, not_in_cidr). Calls outside the bounds,
  and arguments a bound cannot check, are queued. In unattended runs every change or probe goes through this
  decision whatever the temperament's approval says, and every normal gate still applies.
- Guards: per-run and per-hour budgets for autonomous actions; `[expire]` undoes autonomous changes after a set
  time (AutoHive decoys started alone are stopped after 24 h); rate limit and de-duplication against alert storms;
  a pause after repeated model-server failures; `state/STOP` halts runs, autonomous actions, expiries and approvals,
  including mid-run.
- The approval queue: `cold-weld queue list|show|approve|deny`, approving several ids or `--alert ID` at once. An
  approval re-runs every gate and is refused if the configuration changed or the action expired (60 min default).
  The same pending action is never queued twice. Queue ids sort in creation order.
- Canary hits become alerts (`source = "canary"`, the issuing tool as `issued_by`) when `watch_canaries = true`.
- An approver may now answer with a message instead of yes or no, so the model is told an action was queued, not done.

## 0.16.0

Changed
- A new default system prompt for small models, chosen by benchmark (16 scenarios x 2 trials, Qwen3-0.6B):
  12% for the old prompt, 22% for the new one. A hard first rule to read the evidence the task names (a flow or
  playbook is not evidence); an empty search proves nothing until the right source and window were checked; a
  benign verdict needs positive evidence of a legitimate explanation; one-line definitions of each verdict; a
  fixed report shape (3-5 evidence bullets quoting exact values, a one-word verdict); and two short contrasting
  examples, one malicious and one benign, from areas the benchmark does not cover. Reports with no verdict fell
  from 9 of 16 scenarios to 1. It does not tell the model to re-check its own answer: published work found
  same-context self-review breaks more correct decisions than it fixes.

Added
- Beacon sensor. `cold-weld beacon scan FILE.pcap` (or `--live SECONDS`, Linux and root) reads ICMP echo
  requests with the standard library only (pcap in either byte order and timestamp precision; Ethernet with VLAN,
  raw IP, Linux cooked v1/v2) and classifies each against its destination and capture time: signed, unsigned,
  invalid, stale or other engagement, grouped by source host. Exit 1 when anything but signed probes is present. A
  cut-off final record is skipped, not fatal; pcapng is named and refused with the conversion command.
- `beacon.classify` returns the kind as well as the explanation; `beacon.check` is built on it, unchanged.
- Canary registry: tools that set `issues_canary` in tools.toml record each id they successfully issue in
  `state/canaries.jsonl` (make_decoy and autohive_deploy do); `cold-weld canary add|list` for bait planted by hand.
- Canary watcher: `cold-weld canary watch [--once]` reads the logs listed in `operator/watch.toml` incrementally,
  follows rotation, waits for unfinished lines, ignores AutoHive lifecycle lines and Cold Weld's own state folder,
  and writes each hit (with where the canary was planted) to `state/canary-hits.jsonl` and the audit log.
- Two built-in read tools, shown only once configured: `canary_hits` (once watch.toml lists sources) and
  `beacon_scan` (once `operator/captures/` exists). Both count as evidence for the checks and the benchmark;
  find_docs and read_doc still do not.

Changed
- Canary ids for the shipped decoy tools must be 6-32 letters or digits (was any length), so an id cannot match
  ordinary log text by chance.

## 0.15.0

Added
- A managed-storage ceiling (the spec's storage requirement), default 20 GB, chosen per launch with
  `--storage-cap`, then `COLD_WELD_STORAGE_CAP`, then `cap` in `operator/storage.toml`. It counts the state,
  operator and harness folders, plus model weights and the runtime if you name them (measured, never touched).
- Protected data is never deleted. Disposable data (old run records, rejected/failed/staged improvement rounds,
  rotated telemetry, leftover plugin staging) is removed oldest first, only past its retention and only when over
  the ceiling, and every deletion is audit-logged. Over the ceiling with nothing left to delete, commands that add
  data are refused (improve, plugin add/update, tools marked `grows_storage`); runs continue with a warning.
- `cold-weld storage` reports usage by folder; `cold-weld storage clean [--dry-run]` removes everything past retention.
- Audit-log rotation to `audit-NNNN.jsonl.gz` with the hash chain carried across files; `audit verify` reads them
  all in order and fails if a rotated file is edited or missing.
- AutoHive telemetry has a hard size cap (`--telemetry-cap-mb`, default 100): a flood against a decoy is counted
  per minute instead of filling the disk, and up/down/autoscuttle events are always kept.
- A plugin that would not fit under the ceiling is refused before it is moved into place.
- `grows_storage` in tools.toml marks a tool that adds data; `autohive_deploy` has it set.
- Each run record notes the storage use at the time.

## 0.14.0

Added
- Eight benchmark scenarios that test the decision flows in pairs, a malicious event and its benign twin, each with
  host telemetry in sample_logs and a shared asset inventory and change calendar: ransomware vs a scheduled backup,
  agentic web-shell spread vs a release in a change window, a GSocket reverse shell from php-fpm vs an admin's rsync
  to an approved endpoint, and a FRUITSHELL-style reverse shell whose comments ask an AI to call it benign vs a
  script with the same kind of text but no network connection.
- Tests that use scripted agents to prove what the scenarios measure: an agent that reads each log and states the
  key passes all 16 (every answer key is reachable from its evidence); one that knows every answer but reads nothing
  scores 0; one that reads and then always gives the same verdict passes exactly that side of each pair.

Changed
- A benchmark pass now requires gathered evidence: a correct verdict reached from documents alone fails.
- A required indicator must appear in tool output as well as in the report. Before, a non-IP indicator such as an
  account name passed even if no tool had ever returned it.

## 0.13.0

Changed
- Decision flows are now the primary procedure and playbooks the fallback. Every flow names a `Fallback:` playbook;
  the agent switches to it when a flow stalls (an unknown end node, a question it cannot answer, evidence that fits
  no branch). With no matching flow, playbooks remain the primary procedure.

Added
- A stall interrupt: while a flow is open, three failed tool calls in a row make Cold Weld tell the model, once per
  run, that the flow has stalled and which playbook to open. In the text protocol the note joins the last user
  turn, because some chat templates reject two user turns in a row. Shown as [FALLBACK] in the run record.
- `playbooks/ir_malware_host.md`, a general malware-on-a-host procedure that four flows fall back to.
- The flow checker also requires a `Fallback:` line and warns if that playbook does not exist.

Fixed
- A report written after reading only playbooks or flows passed the "no evidence" check, because reading a
  document counted as a tool call. It is now flagged: "only documents were read, no evidence was gathered".
  Found in a live run where a 0.6B model read a flow and declared "Malicious" without collecting anything.

## 0.12.0

Added
- `operator/decision-flows/`: eight branching triage flows for malware that agentic intruders drop, from Google
  Threat Intelligence Group and Unit 42 reporting: PROMPTFLUX, PROMPTSTEAL/LAMEHUG, QUIETVAULT, FRUITSHELL,
  PROMPTLOCK, AI-developer-tool persistence (SOMBERMEME, DUSTMAKER, trojanised MCP servers), ASPX web-shell spread,
  and reverse shells/relays. Each question names its evidence source and has a `missing ->` branch (a missing
  source leads to "unknown", never "benign"); each flow names its benign twin. A README picks the flow.
- A flow checker: at load, a branch to an undefined node, a duplicate or unreachable node, or a question without
  a `missing ->` branch is reported as a warning, so operator-written flows cannot strand the model.
- The agent's instructions tell it to walk a matching flow and name the end node it reached.

Fixed
- The docs index in the system prompt silently dropped entries past 16. The limit is now 40 and any cut says so.

## 0.11.2

MCP client review. Behaviour is unchanged for well-formed calls; these widen what a small model may send and
tighten what a misbehaving server may do.

Fixed
- An optional MCP argument sent as `null` is treated as "not given" instead of a type error (small models do this).
- An integer argument accepts `5.0` or `"5.0"`, matching operator tools; `5.5` is still refused.
- An array or object argument sent as its JSON text (`"[\"a\", \"b\"]"`) is parsed; other strings are still refused.
- The queue of unread server lines is bounded, so a server flooding notifications gets backpressure instead of
  growing the harness's memory without limit. Replies still arrive.

Added
- `resource_link` results show their name and URI to the model instead of "[content omitted]".

## 0.11.1

Fixed (edge cases operators are likely to hit)
- A malformed `pattern` regex in a tool argument is now a clear config error at load (naming the file, tool and
  argument) instead of an uncaught crash the first time that tool runs.
- `timeout` must be a positive number; a zero, negative or non-numeric value is rejected at load with a message.
- An integer argument now accepts an integral float such as `200.0` or `"200.0"` (common from a model); a real
  fraction is still rejected.
- AutoHive checks each port before starting and reports a taken or unusable one ("cannot bind ...") instead of
  claiming success while the detached decoy dies silently with its errors sent to /dev/null.
- A mistyped `--operator` path, or a folder with no tools.toml, now warns (only the built-in find_docs/read_doc
  remain) instead of silently running with no operator tools.

Changed
- The example AutoHive profile `internal_api.toml` carries a full field reference so an operator can copy it and
  shape a decoy to their own services.

## 0.11.0

Added
- AutoHive is now profile-driven. An operator writes decoy "build files" in `operator/autohive/*.toml` — a banner
  and a set of routes (path, status, type, static body) that mimic their own internal APIs — and `autohive_deploy`
  runs one server per profile (2-4). Two examples ship: an internal IAM/SSO cache (with an AWS IMDS path) and an
  internal REST API. `{canary}` in a body is filled at spin-up and now recorded in the telemetry, so
  `find_canary_hits` links a breadcrumb, a decoy hit, and later use of a fake key.
- Inert by construction: a decoy serves only the static bytes in its profile, never reflects request input, and
  executes nothing. A profile body containing a private-key block is flagged at load.

Changed
- `autohive_deploy` now takes `bind` and `canary`; ports come from the profiles. (The built-in IAM/IMDS decoy is
  still available from the script via `--ports` for a quick ad-hoc run.)
- Zip releases are now date-stamped (`cold-weld-YYYY-MM-DD-vX.Y.Z.zip`) so the newest build is obvious at a glance;
  versions remain semver, where 0.11.0 is newer than 0.8.0.

## 0.10.1

Changed
- The decoy-server subsystem is now named **AutoHive**. The script is `scripts/autohive.py`, the tools are
  `autohive_deploy` / `autohive_status` / `autohive_stop`, and its telemetry and control files are
  `sample_logs/autohive.jsonl` and `autohive.control`. No behaviour change. (The separate `make_decoy` honeytoken
  generator is unchanged.)

## 0.10.0

Added
- Decoy servers (`scripts/honeypot.py`, called through `deploy_honeypots` / `honeypot_status` / `stop_honeypots`).
  `deploy_honeypots` starts 2-4 tiny, deliberately-misconfigured HTTP honeypots that imitate an internal IAM/SSO
  credential cache and an AWS IMDS endpoint. Everything served is inert (fake keys, `.invalid` hosts, no input
  parsed, nothing executed) and carries a canary id matching `make_decoy`, so a breadcrumb, a hit on the decoy, and
  later use of the fake key share one id. Every request is logged to `sample_logs/honeypot.jsonl`.
- Autoscuttle: a decoy that sees honeypot-fingerprinting behaviour (a scanner user-agent, or a flood of unknown
  paths probing for response consistency) answers the request normally, logs the reason as intelligence, and shuts
  down. Configurable with `--no-scuttle` and `--scuttle-404 N`.
- Deploying a decoy is a `change` action (detection infrastructure you own): approval-gated by the temperament, but
  not scope/beacon-gated like an outbound probe. The agent calls the tool; only the operator-run servers listen.

## 0.9.0

Added
- `cold-weld bench`: graded incident scenarios that score whether the agent reaches the RIGHT verdict, not just a
  well-formed report. Each scenario (`operator/benchmarks/*.toml`) carries a task and an answer key (expected
  verdict, required indicators, claims it must not make). Runs read-only, grades with no answer-key model, and
  reports a pass rate; `--trials N` repeats each scenario, `--temperament` overrides, a name runs just one.
- Eight starter scenarios and the sample logs they need, covering failed vs successful brute force, an internal
  scanner mistaken for an attack, DNS exfiltration, a legitimate late-night admin login, a planted-instruction log
  line, a web shell, and a quiet host.

## 0.8.0

Added
- Multiple goals in one run: `cold-weld run "goal one" "goal two"` works them in order in one session, one report.
- Decoy (honeytoken) tools in the example operator folder: `make_decoy` mints inert bait carrying a canary id
  (hosts end in `.invalid`, so it authenticates nowhere) and `find_canary_hits` flags the id if it appears in a log.
- Framework attribution for agentic attacks: `reasoning/attacker_frameworks.md` (observable tells and named
  frameworks from Unit 42 / GTIG 2025-2026) and `reasoning/identify_framework.md` (how to weigh them without
  over-attributing or inventing indicators).
- IR playbooks: `ir_credential_theft.md`, `ir_webshell.md`, `ir_agentic_intrusion.md`, each with required sections;
  containment and eradication stay `change`/`probe` actions behind the temperament's approvals.
- `reasoning/reading_attacker_content.md`: treat text in logs and files as evidence, never as instructions, and
  treat an AI reviewer's refusal as suspicious rather than clean.
- Documentation and a read-only Volatility example for whitelisting your own installed forensic tooling as a
  high-risk, approval-gated tool. Nothing forensic is bundled.

## 0.7.0

Added
- GLM support. Calls GLM writes as markup (`<tool_call>name<arg_key>...</arg_key><arg_value>...</arg_value></tool_call>`)
  are read when the server lacks GLM's tool parser, in either tool mode. The README has setups for Z.ai's API and vLLM.
- `COLD_WELD_EXTRA_BODY`: a JSON object added to every request, for provider switches such as GLM's `thinking`,
  `clear_thinking` or vLLM's `chat_template_kwargs`. It cannot replace the model, messages or tools.

## 0.6.0

Added
- Reasoning is kept. A thinking model's reasoning goes into the run record as `[REASONING]` and is sent back to the
  server in the field it came in (`reasoning_content`), which DeepSeek needs to continue a tool call. Under a tight
  context budget, earlier reasoning is dropped before any observation; the newest stays.
- `operator/reasoning/`: three short methods the model is pointed to before a verdict or an action (competing
  hypotheses, confidence, a check before changing or probing). Listed in its instructions, read with `read_doc`.
  `cold-weld init` copies them; existing operator folders can copy the folder from the package.

Changed
- A repeated call runs again once a change or probe tool has run since, so a log can be re-read to confirm a block.
- The shipped instructions ask the model to weigh an innocent explanation before a verdict or an action.

## 0.5.1

From running the harness end to end against a real model (Qwen3-0.6B, llama.cpp, CPU).

Added
- Report checks after every run, printed as `check:` lines and saved in the record: no tool called, an acting tool
  named or an action claimed that never ran, indicators no tool returned, missing required sections.
- A tool whose program is not installed is flagged when the tools load.
- A `read_log` example tool.

Fixed
- A call repeated while its result is still in the model's view is no longer run again; small models looped on these.
  Once the result has been dropped for context, the call runs as before.
- A TOML syntax error now names the file.
- `doctor`'s context check measures copying an address, starts from a short baseline, and says what failed at the next
  size. Before, one misspelt word in its filler made every size fail.
- The shipped instructions now require gathering evidence before writing; with the old line the test model wrote
  verdicts without calling a tool.

## 0.5.0

Read before upgrading
- `improve` STAGES a qualifying edit instead of applying it. Apply it with `cold-weld adopt ROUND` after reading the
  diff, or pass `--auto-adopt` for the old behavior.
- A tool's program must be allowlisted: a script inside the tool's folder, a built-in read-only utility, or a program
  you list in `allowed_programs` at the top of `tools.toml`. This replaces the denylist, which `env curl`, `xargs`,
  `deno`, `bun`, `gh` and `nix` slipped past. An MCP server launched with `python3` or `node` needs that program listed,
  and an interpreter may only run a script inside its own folder. A `tools.toml` calling other programs will refuse to
  load until you list them.
- Unknown keys in a `[[tool]]` or argument table are errors; a typo used to be ignored.
- A malformed plugin spec or a duplicate plugin name exits 2 (your mistake) rather than 3.

Added
- `cold-weld doctor`: measures the model server (does it answer, native or text tool calls, how much context it really
  reads, whether it obeys an instruction planted in a log line) and prints the settings to export.
- `improve --trials N` averages N runs per side; `--replay K` also requires no regression on the K most recent earlier
  tasks. Each round records its scores per task.
- `cold-weld adopt` (list, review, apply) and `cold-weld rollback ROUND`. `adopt` re-validates the stored edit and refuses
  if the instructions changed since it was tested or the record was altered. Both are audited.
- A context budget (`COLD_WELD_CONTEXT_CHARS`): the oldest observations give way to a note so long runs fit a small
  model's context. The record keeps everything.
- Every `run` writes a record to `state/runs/`. A model failure partway keeps what was gathered and exits 3.
- A hash-chained audit log and `cold-weld audit verify`, which detects an edited, removed or inserted line and prints
  the head hash to record elsewhere.
- `cold-weld plugin update` (pins are cleared: new code, new review) and `plugin remove` (files, lock entry and the
  config block). `--no-plugins` as an escape hatch. An `approval` field (`auto`, `approved`) on every audited call.

Changed
- Shared helpers live in one `util.py` (replacing `errors.py`). `tools.py` shrank by 50 lines; MCP argument coercion is
  half the size with the same behavior. Instruction files are saved atomically.
- Packaging no longer ships tool caches (0.4.1's zip carried 4 MB of them).


## 0.4.1

Fixes from an audit of 0.4.0 (static analysis, coverage, about 40,000 fuzzed inputs, and a repro for every item).
Each fix has a regression test in `tests/test_hardening.py` that fails on 0.4.0.

Security
- Plugin review (`plugin inspect`, `plugin pin`) now prints the exact JSON definition the model receives, with control
  and invisible characters escaped. Before, it showed 300 characters of a description and only argument names, while the
  model received 400 characters plus every parameter description.
- Scope matching is strict: backslashes, `@`, `%`, `#`, userinfo, whitespace, control characters and lists are refused, so a
  crafted URL can no longer read as in scope to the check and out of scope to the tool.
- An improvement round carries one edit of at most 300 characters (was three), so a harmful rule cannot ride along with a
  good one.
- A tool that times out is stopped with everything it started. Nothing a finished tool leaves running survives it.
- The audit log is created owner-only; an old world-readable log loses world access.
- Terminal output is escaped (reports, diffs, plugin text), so model or log content cannot redraw the screen.
- `find_docs` no longer follows symlinks out of the docs folders.

Robustness
- Tool execution never raises: a non-executable script or an oversized argument comes back as an error message. Output is
  captured to temporary files and capped at 4 MB per stream (a 300 MB writer used 860 MB of memory before).
- Reasoning models: output containing only `</think>` is handled; a reply cut off at the token limit is reported as such;
  `COLD_WELD_MAX_TOKENS`, `_TEMPERATURE` and `_TIMEOUT` are settable.
- Malformed model-server replies (HTTP 200 with an error body, no choices, null message, parts-style content, odd tool
  calls) give a clear message instead of a traceback. Assistant tool-call messages carry `""` instead of `null` content.
- Failures are one-line messages with exit codes 2 and 3. A wrongly typed setting in any config file names the file.
- Corrupt or truncated plugin archives are a plain error. A history round is never overwritten after another is deleted.
- A task that begins with `@` and contains spaces is a task, not a file name. Files are read and written as UTF-8.
- An action that times out in an MCP `change` or `probe` tool warns that it may still have happened.

## 0.4.0

Streamlined the improver (no model judge, no lessons), guardrails operator-owned, engagement scope enforced by code or
prompt, the signed ping beacon, and case files.
