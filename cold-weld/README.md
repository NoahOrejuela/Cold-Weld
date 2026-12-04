# Cold Weld Harness

An agent harness for **defensive security work on self-hosted models** (GLM, quantized DeepSeek, anything behind an
OpenAI-compatible server). You decide what the agent may touch, how aggressively, and against what. Everything it does
is audited, and its instructions improve only through changes you review.

Standard-library Python (3.11+), about 5,400 lines, so it vendors into air-gapped environments. The self-improvement
loop follows Google Research's [harness2](https://github.com/google-research/harness2), cut down.

A one-page map of the whole project (architecture, the gate chain, the unattended and improvement loops,
folders, trust boundaries, modules) is in [docs/schematic.html](docs/schematic.html).

## Quickstart

```bash
pip install -e .
cold-weld init                    # ./harness (the model's instructions) and ./operator (everything you control)

export COLD_WELD_BASE_URL=http://localhost:8000/v1   # vLLM, llama.cpp server, SGLang, Ollama...
export COLD_WELD_MODEL=<model name your server expects>
cold-weld doctor                  # measures your server and prints the settings to export (do this first)

cold-weld tools                   # review what each temperament allows
cold-weld run "Triage the SSH alert for 203.0.113.50 on web01." --playbook playbooks/ssh_bruteforce_triage.md
cold-weld run "..." --temperament high --reason "IR-2026-117" --scope scopes/ir-117.toml --case IR-2026-117
cold-weld run "Scope the hosts." "Then contain what you confirm." --temperament high --reason "IR-2026-117"  # goals in order
cold-weld improve "..." --playbook playbooks/ssh_bruteforce_triage.md --trials 2 --replay 3
cold-weld adopt                   # list staged improvements; `adopt 0003` shows the diff and applies it
```

`python -m unittest discover -s tests` runs the tests.

| Command | Does |
|---|---|
| `init` | Copy a starter harness and an example operator folder here. |
| `bench` | Run graded incident scenarios and score whether the agent reaches the right verdict, not just a well-formed report. |
| `doctor` | Measure the model server: does it answer, which tool-call mode works, how much context it really reads, whether it obeys an instruction planted in a log line. Prints the settings to use. |
| `tools` | Show what each temperament lets the model do with each tool, plus scope, plugins and warnings. |
| `watch [--once]` | Unattended mode: run the alerts dropped into `state/inbox/`, routed by `operator/unattended.toml`. |
| `queue list\|show\|approve\|deny` | Actions unattended runs queued for a human; `approve --alert ID` takes all of one alert's. |
| `canary add\|list\|watch` | Register a canary id, list them, or watch the logs in `operator/watch.toml` for any of them. |
| `storage [clean]` | Disk used against the storage ceiling, by folder; `clean` removes disposable data past its retention (`--dry-run` lists it first). |
| `run TASK...` | Run one task, or several goals done in order in one session. The report goes to stdout; the full record to `state/runs/`. |
| `improve TASK` | Run one task, propose one edit to the instructions, test it, and stage it if it is better. |
| `adopt [ROUND]` / `rollback ROUND` | Apply a staged edit after reading its diff / restore the instructions as they were before one. |
| `audit verify` | Check that no line of the audit log was edited, removed or inserted. |
| `beacon keygen\|send\|verify` | The signed ping that marks your probes on the network (below). |
| `plugin add\|update\|remove\|inspect\|pin` | Bring in pinned code from GitHub (below). |

Settings come from the environment: `COLD_WELD_BASE_URL`, `_MODEL`, `_API_KEY`, `_NATIVE_TOOLS` (1 native tool calls,
0 the fenced-JSON text protocol), `_MAX_TOKENS` (4096; reasoning models need more), `_TEMPERATURE` (0.2), `_TIMEOUT`
(600 s), `_CONTEXT_CHARS` (48000), `_EXTRA_BODY` (a JSON object added to every request, for provider switches such
as GLM's `thinking`). `improve` uses the same model as the improver unless you set
`COLD_WELD_IMPROVER_BASE_URL` and `COLD_WELD_IMPROVER_MODEL`. Exit codes: 0 done, 1 not done, 2 a mistake in what you
gave it or in a config file, 3 a failure while running, 130 interrupted.

## What is yours to configure

Each file documents itself. The agent and the improver can write none of these.

| File | Decides |
|---|---|
| `operator/tools.toml` | The only tools the agent can call: fixed commands with `{placeholders}`, run without a shell, secrets passed only through `env`. Each has a `risk`: `read`, `change` or `probe`. A program must be a script in the operator folder, a built-in read-only utility, or listed in `allowed_programs`; a listed interpreter (`python3`) may run only a script in the folder. A tool over its time or 4 MB of output is stopped with everything it started. The example ships decoy tools and whitelisting notes for your own forensic tooling. |
| `operator/temperament.toml` | How aggressive a run may be: which risk classes it allows, how each is approved (`auto`, `ask`, `deny`), step and time limits, and a short `stance` added to the model's instructions. |
| `operator/scope.toml` | Which targets the agent may probe, whether that is held by code or by prompt (your choice), and the beacon. One file per engagement, passed with `--scope`. |
| `harness/guardrails.md` | Your rules for the model. The improver cannot edit it. |
| `operator/decision-flows/` | Branching triage procedures, one per threat (PROMPTFLUX, PROMPTSTEAL, QUIETVAULT, FRUITSHELL, PROMPTLOCK, AI-dev-tool persistence, ASPX web-shell spread, reverse shells, the Shai-Hulud npm worm, stealer-carrying agent skills, Sliver, chisel/frp tunnels, cryptominers and stolen cloud compute, LSASS credential dumping, Linux privilege-escalation exploits compiled on target). The agent walks one from Q1 to an end node; `README.md` there picks the flow and explains the format. Flows come first; each names a `Fallback:` playbook to switch to when it stalls, and if the model keeps failing inside a flow (three failed calls in a row) Cold Weld interrupts once and names that playbook. With no matching flow, playbooks are the primary procedure. A branch to a missing node is warned about at load. |
| `operator/reasoning/` | Short analysis methods the model reads before a verdict or an action (below). |
| `operator/playbooks/`, `operator/docs/` | Runbooks and product docs (Wazuh, Splunk, network notes) as text. The agent searches and reads them by keyword. A playbook line `Required sections: Summary, Evidence, Verdict` becomes a check. |
| `operator/cases/NAME.md` | Facts about one incident, which you supply and the agent trusts. Load with `--case NAME`. |
| `operator/plugins.toml` | Which parts of which pinned GitHub plugins you use, and the risk of each tool. |

### Temperament

| | low | medium | high (prober mode) |
|---|---|---|---|
| Use | check logs, report | write and push rules | incident response |
| `read` | yes | yes | yes |
| `change` (rules, decoders) | not offered | yes, you confirm each | yes, automatic |
| `probe` (scans, blocks, isolation) | not offered | not offered | yes, automatic |
| Needs | | | `--reason` and a scope |
| Limits | 20 steps / 10 min | 30 / 15 | 60 / 30 |

Shipped defaults; every cell is editable. A class a temperament does not allow is never shown to the model, and you,
not the model, pick the temperament. For a human in the loop even at high, set `probe = "ask"`. Approval in a run
needs a terminal; with none, an `ask` is a no. Unattended runs work differently: a routing rule's `auto` list decides
what runs without a human, and everything else waits in the approval queue (see Unattended mode).

### Scope: held by code, by prompt, or both

`enforce = "code"` refuses any call whose target is outside the scope, whatever the model says. `"prompt"` tells the
model the scope and refuses nothing. `"both"` does each; the prompt keeps a weak model from wasting calls on
refusals. A tool names its target arguments (`targets = ["host"]`); in code mode a probe tool that does not fails to
load rather than slipping past. Targets are IPs, CIDR ranges, hostnames and `*.domain` wildcards, matched as written.
Matching is strict, because URL parsers disagree about backslashes, `@`, `%` and `#`: a value must be one plain
target, with no userinfo, whitespace, control characters or list. Anything else is refused, not interpreted.

### The beacon: telling your probes from an intruder's

Before a probe reaches an in-scope target, the harness sends that target one ICMP echo carrying a signed 16-byte
marker: `"CW"`, a version, a 3-byte engagement tag, a minute counter, and a 6-byte HMAC-SHA256 over the marker and
the destination address under a key you share with your audit tooling. A forged marker fails, and one captured for
one host fails against another. It can be replayed to the same host until it ages out, so treat a valid marker as
attribution to check against the ticket, not as a reason to silence an alert.

```bash
cold-weld beacon keygen                              # export COLD_WELD_BEACON_KEY and share it
cold-weld beacon send                                # ping check: announce to every explicit host in the scope
cold-weld beacon verify <payload hex> --dest 203.0.113.50 --engagement IR-2026-117
cold-weld beacon scan edge-0900.pcap                 # every echo request in a capture, by source host
cold-weld beacon scan --live 60                      # or a live minute (Linux, root)
# on a sensor the marker sits at ICMP offset 8:   tcpdump -nn -X 'icmp[icmptype]=8 and icmp[8:2]=0x4357'
```

With `beacon = "required"` (the default) there is no probe without an announcement. It sends once per address every
ten minutes, logs each marker, and cannot announce a range. It uses an unprivileged ICMP socket where Linux allows one
(`net.ipv4.ping_group_range`) and a raw socket when privileged. IPv4 only, and not on Windows: use `best_effort` or
`off` there.

`beacon scan` is the other half: it reads a pcap file (Ethernet, VLAN, raw IP or Linux cooked; convert pcapng with
`editcap -F pcap`) and sorts every ICMP echo request by source host into **signed** (this tool, this engagement),
**unsigned** (someone else's ping or sweep), **invalid** (shaped like a marker, signature fails: forged or another
key), **stale** (a valid marker outside the window: replayed) and **other engagement**. It exits 1 when anything but
signed probes is present. Put captures in `operator/captures/` and the agent gets a read-only `beacon_scan` tool.

### Canary watch

Every canary id Cold Weld issues is recorded in `state/canaries.jsonl`: `make_decoy` and `lebel_deploy` declare
`issues_canary` in tools.toml, so a successful call registers its id (a dry run or a failed call does not), and
`cold-weld canary add ID --note "..."` registers bait you planted by hand. Ids must be 6-64 letters or digits so
they cannot match by chance. List your logs in `operator/watch.toml` and `cold-weld canary watch` (or `--once` for
cron, exit 1 on hits) reads each from where it stopped, follows rotation, waits for unfinished lines, and reports
each hit with what the canary was and where it was planted; the agent gets a `canary_hits` tool. Hits go to
`state/canary-hits.jsonl` and the audit log. Lebel's lifecycle lines are not hits; requests to a decoy are.
Cold Weld's own state folder is never read: it holds every id by design.

### Incident facts

The agent reads incident facts in logs freely. What the improver may not do by default is write an IP address or hash
into the instructions, because log text is attacker-controlled: a "lesson" such as "10.9.8.7 is our scanner" learned
from a crafted line would teach the agent to dismiss the attacker. Facts you want kept go in a case file or in
`operator/docs`. `improve --allow-indicators` lifts the rule for one round, and the round records that it did.

## Plugins and MCP servers, from GitHub only

The model can never fetch, install or load anything. Third-party code arrives only when you run:

```bash
cold-weld plugin add github:OWNER/REPO@<full 40-character commit SHA> --name wazuh_mcp   # downloads and fingerprints; runs nothing
#   read the code; edit operator/plugins.toml: docs folders, command tools, MCP tools, and the risk of each
cold-weld plugin inspect wazuh_mcp      # runs its MCP server and shows each tool exactly as the model would see it
cold-weld plugin pin wazuh_mcp          # records those definitions as reviewed
cold-weld plugin update wazuh_mcp github:OWNER/REPO@<newer SHA>    # pins are cleared: new code, new review
cold-weld plugin remove wazuh_mcp
```

| Threat | What stops it |
|---|---|
| A tag or branch moved after review | Only a full commit SHA is accepted. |
| A fork's commit served under the real repo's URL | GitHub is asked whether the commit is in the repo's own history. |
| Redirect to another host, token leak | https to `github.com`, `codeload.github.com`, `api.github.com` only, on every hop; `COLD_WELD_GITHUB_TOKEN` goes to the API host only. |
| A booby-trapped archive | Traversal, absolute paths, symlinks, oversized or too many files are refused. |
| Files edited after install | Fingerprinted and checked on every load; a changed plugin is not loaded. |
| A server rewriting its tool descriptions later | The model sees only the text you pinned; a live definition that differs disables that tool. |
| A plugin claiming its dangerous tool is `read` | Its claims are ignored; you assign every risk. Unlisted tools do not exist. |
| A plugin that runs more code | Its commands follow the same program allowlist; `python3` or `node` must be listed by you, and may only run scripts inside the plugin. Only the variables in `env` reach it. |

MCP is stdio only, in both protocol eras (the stateless 2026-07-28 revision and the older `initialize` handshake),
tested against the official Python SDK 2.3.0 and 1.30.0. Pinning proves you run the code you reviewed, not that it is
safe, and it runs with your privileges: run the harness unprivileged and restrict egress to your model server and SIEM.
`--no-plugins` starts without any plugin if one is broken.

## Self-improvement

`cold-weld improve` runs the task, then:

1. **Propose.** The improver reads the run and the last few rounds and sends ONE edit of at most 300 characters to
   `system.md`, `memory.md` or `tool_guidance.md`. It cannot touch guardrails or anything under `operator/`.
2. **Probe.** The task runs again with the edit. Every run here is a dry run: `change` and `probe` tools are checked,
   scope included, but never executed or announced. `--trials N` runs each side N times and averages, because a small
   model is not deterministic.
3. **Decide.** Deterministic checks only: indicators in the report that no tool returned (fabricated evidence), the
   playbook's required sections, failed tool calls. The edit must be strictly better on this task and, with
   `--replay K`, no worse on the K most recent earlier tasks. There is no model judge.
4. **Stage.** A qualifying edit is staged. `cold-weld adopt ROUND` shows the diff and applies it, refusing if the
   instructions changed since the edit was tested or the stored record was altered. `--auto-adopt` applies it at once
   for unattended use. `cold-weld rollback ROUND` restores the instructions as they were before an adopted round.

Each round leaves `state/history/NNNN/`: the task, the runs, the diff, the instructions as they were, the edit and its
fingerprints, the scores per task, and the reason.

## Runs, context and the audit log

Every `run` writes `state/runs/<time>-<temperament>.md`, owner-only, and a `.json` twin of it for tools to read.
If the model server fails partway, that record keeps what was gathered and the command exits 3.

### Incident reports

`cold-weld ir [RUN] [--out FILE]` turns a run (the latest, or one named by its stamp) into a compact incident report:
a bottom line up front, a facts table, up to five pieces of key evidence, a timeline, the actions taken, queued
(with the command that approves each) and recommended, the gaps, and the indicators. No model writes it. Cold Weld
assembles it from what it recorded: the run, its alert and queued actions, the canary registry and hits, the Lebel
telemetry for those canaries up to the run's time, and the run's `tempo` and `beacon_scan` results, so it cannot
contain an indicator nobody saw.

It also lists theorized actors: the kinds of actor the evidence is consistent with, scored from signals such as a
human-to-agent handover, agent tells, a canary replayed, a scanner's user agent or your own signed beacon. The
profiles and their weights are in `operator/actors.toml`, yours to edit. They name classes of actor, not groups: a
theory to test, not attribution.

Small local models have small contexts, so the conversation is kept inside `COLD_WELD_CONTEXT_CHARS`: the oldest
observations are replaced by a one-line note, the two newest stay, and the model can call a tool again for anything it
still needs. The record keeps every observation whole. `doctor` measures how much your model really reads.
Once the budget is full, Cold Weld trims down to 70% of it rather than just under it. Local servers (llama.cpp,
vLLM, Ollama) reuse their work for the unchanged start of a prompt, so the next several turns only add to the end
instead of making the server reread the whole conversation every turn. The run's reason is the last line of the
system prompt for the same reason: everything before it is the same from one alert to the next. A call
repeated while its result is still in view is answered with a note instead of being run again, unless a change or
probe tool has run since (re-reading a log after a block is a real check).

After each run, checks that need no model are printed as `check:` lines and saved with the record: no tool was called,
the report names an acting tool that never ran or says something was blocked or contained when nothing was, it cites
indicators no tool returned, or it lacks the playbook's required sections. A tool whose program is not installed is
flagged when the tools load.

`state/audit.jsonl` gets one line per tool call (tool, class, arguments, decision, who approved it: `approved` for a
person, `auto_rule` or `auto_expiry` when an unattended rule let it through; plugin, temperament, reason), per beacon, per adoption and rollback, and per run (with SHA-256 fingerprints of your
config files). Tool output is not logged. Each line carries the hash of the one before it, so `cold-weld audit verify`
detects an edited, removed or inserted line and prints the head hash. Without a secret, someone able to rewrite the
whole file from the edit onward would go unnoticed, so record the head hash elsewhere or forward the file to your SIEM
as it is written. Terminal output is escaped: control and invisible characters appear as `\x1b`-style text.

### Reasoning

Reasoning models think before they answer. Cold Weld keeps that thinking: it goes into the run record as
`[REASONING]`, and it is sent back to the server in the field it came in (`reasoning_content` on llama.cpp and
DeepSeek), which DeepSeek needs to continue a tool call. When the context budget is tight, earlier reasoning gives way
before any observation does; the newest stays. Give a thinking model room to think: `COLD_WELD_MAX_TOKENS=16000` or
more, which `doctor` suggests when replies are cut off.

`operator/reasoning/` holds short methods the model is pointed to before a verdict or an action: competing hypotheses,
confidence, and a check before changing or probing anything. They are listed in its instructions and read like any
document. Edit them, or add your own; keep each to a screen.

### GLM

GLM needs nothing GLM-specific beyond a setting or two; pick the line for how you serve it.

```sh
# Z.ai's API (GLM-4.6 and later think by default)
export COLD_WELD_BASE_URL=https://api.z.ai/api/paas/v4 COLD_WELD_MODEL=glm-5.3 COLD_WELD_API_KEY=...
export COLD_WELD_EXTRA_BODY='{"thinking": {"type": "enabled"}}' COLD_WELD_MAX_TOKENS=32000

# vLLM, self-hosted (vLLM 0.24 or later for these parsers)
vllm serve zai-org/GLM-5-FP8 --tool-call-parser glm47 --enable-auto-tool-choice --reasoning-parser glm47
export COLD_WELD_BASE_URL=http://gpu-host:8000/v1 COLD_WELD_MODEL=zai-org/GLM-5-FP8 COLD_WELD_MAX_TOKENS=32000
# thinking off: COLD_WELD_EXTRA_BODY='{"chat_template_kwargs": {"enable_thinking": false}}'
```

A server without GLM's tool parser returns calls as GLM markup
(`<tool_call>name<arg_key>k</arg_key><arg_value>v</arg_value></tool_call>`) in the text; Cold Weld reads that in
either tool mode, so a misconfigured server still works. Reasoning comes back as `reasoning_content` or `reasoning`
and is sent back in the same field. On Z.ai, newer models keep earlier reasoning ("preserved thinking") and expect it
back unmodified; Cold Weld only shortens earlier reasoning when the context budget is full, so give it a large
`COLD_WELD_CONTEXT_CHARS`, or add `"clear_thinking": true` to `_EXTRA_BODY` to have the server drop it instead.
Run `doctor` against either setup before a real run.

### Small local models

The default system prompt was chosen by benchmark on Qwen3-0.6B: 12% with the earlier prompt, 22% with this one,
mostly because reports now reliably state a verdict. What it could not fix: a 0.6B model leans towards
"malicious" on anything security-flavoured. Read its verdicts as a first pass.

Run `doctor` first and export what it prints. Very small models (under about 2B) think in circles; for those, turn
reasoning off with `--chat-template-kwargs '{"enable_thinking": false}'` on llama.cpp (`--reasoning-budget 0` let
unlabelled reasoning leak into replies). Read the `check:` lines: in testing, a 0.6B model ignored an instruction
planted in a log line yet still wrote that the incident was contained. Its reports are a starting point, not a verdict,
and it is too weak to be the improver.

## Unattended mode

`cold-weld watch` turns alerts into runs with nobody at the terminal. Alerts are JSON files dropped into
`state/inbox/` by whatever already raises them (a Wazuh integration script, a Splunk alert action, cron), and the
canary watcher adds its own hits when `watch_canaries = true`. Each alert is claimed by renaming it, so a crash never
loses one or handles it twice. Rules in `operator/unattended.toml` match alert fields (dotted paths such as
`rule.level`, with exact values, lists, or `{ min = 10 }`, `{ contains = "sshd" }`) and set the task, temperament,
playbook, scope and case. Alert text is attacker-influenced, so it reaches the model as one-line values in the task
and as quoted data below it, never as instructions.

**Autonomy is granted per rule, tool by tool, and can be bounded by argument.** Read tools always run, so an
unattended run can gather its own evidence. For changes and probes, `auto` lists what may run without a human;
everything else is queued for `cold-weld queue approve`. In unattended runs this holds whatever the temperament's
own approval setting says, so `high` grants no autonomy a rule did not:

```toml
auto = [
  "make_decoy",                                                             # any arguments
  { tool = "lebel_deploy", args = { bind = ["127.0.0.1", "10.0.0.0/8"] } },  # only on these addresses
  { tool = "block_ip", args = { ip = { not_in_cidr = ["10.0.0.0/8"] } } },      # never an internal address
]
```

A bound is an exact value, a list of options (CIDR ranges match addresses inside them), or a table of `min`, `max`,
`contains`, `pattern`, `in_cidr` and `not_in_cidr`. A call outside its bounds is queued with the reason; an argument
a bound cannot check is queued too, so autonomy fails closed. Every normal gate still applies to an autonomous call:
temperament, scope, beacon, storage ceiling, plugin pins.

**Guards.** Budgets for autonomous actions per run and per hour, past which they are queued. `[expire]` undoes an
autonomous change after a set time (shipped: Lebel decoys started on their own are stopped after 24 hours), and
retries an undo that fails. A rate limit and de-duplication keep an alert storm to one run. After repeated
model-server failures the watcher pauses instead of failing every alert. `touch state/STOP` stops new runs,
autonomous actions, expiries and approvals. A misnamed `auto` tool is reported instead of silently never running.

**The queue.** `queue list` shows pending actions with their reason and time left. `queue approve ID...` (or
`--alert ID`) runs each through every gate again, and refuses it if the tools, temperament, scope or plugins changed
since it was queued, or if it expired (60 minutes by default). The same pending action is never queued twice.
Each alert's result lands in `state/inbox/done/<alert>.result.json`: verdict, the record, what ran on its own, what
was queued, the checks. An optional `sink` command posts it on.

Run it under your service manager rather than a shell:

```ini
# /etc/systemd/system/cold-weld-watch.service
[Service]
WorkingDirectory=/srv/cold-weld
EnvironmentFile=/srv/cold-weld/cold-weld.env      # COLD_WELD_MODEL, COLD_WELD_BASE_URL, COLD_WELD_BEACON_KEY ...
ExecStart=/srv/cold-weld/venv/bin/cold-weld watch --interval 30
Restart=on-failure
User=coldweld
```

Or from cron: `*/5 * * * * cd /srv/cold-weld && venv/bin/cold-weld watch --once`.

## Storage ceiling

Cold Weld keeps everything it manages under a ceiling you choose at launch: `--storage-cap 12G`, then
`COLD_WELD_STORAGE_CAP`, then `cap` in `operator/storage.toml`, then a default of 20 GB. It counts the state,
operator and harness folders, plus your model weights and runtime folder if you name them in `storage.toml`;
those two are measured, never touched, and Cold Weld never downloads a model.

- **Never deleted:** the audit log, configuration, the harness, adopted and rolled-back improvement rounds,
  model weights, the runtime.
- **Disposable, oldest first, only once past retention and only when over the ceiling:** run records (90 days),
  rejected, failed and staged improvement rounds (30 days), rotated telemetry (30 days), leftover plugin staging
  folders. Every deletion is written to the audit log.
- **Rotation:** the audit log is compressed to `audit-NNNN.jsonl.gz` past 50 MB, and the hash chain runs straight
  across the boundary (`audit verify` checks every file in order). Decoy telemetry rotates past 20 MB, and Lebel
  caps its live file (100 MB by default): past the cap a flood is counted per minute instead of filling the disk.
- **Over the ceiling:** old disposable data is cleaned first. If that is not enough, commands that add data are
  refused (`improve`, `plugin add/update`, and tools marked `grows_storage` such as `lebel_deploy`); a plugin
  that would not fit is refused before it is installed. Runs are never refused for space: they continue with a
  warning, because a refused incident triage is worse than a full disk. Warnings start at 80% and 90%, and each
  run record notes the usage at the time.

## Measuring whether it is right

A run record and the `check:` lines tell you a report is well-formed. They cannot tell you it is correct. The
benchmark can. `operator/benchmarks/*.toml` holds graded scenarios, each a task plus an answer key you write: the
verdict the report should reach (`benign`, `suspicious`, `malicious`, `unknown`), the indicators it should name, and
claims it must not make. `cold-weld bench` runs them read-only (so a benchmark changes nothing) and scores each
against its key, with no answer-key model: it reuses the same deterministic checks as a normal run.

```
  FAIL bruteforce_failed   0/1  verdict is malicious, expected suspicious
  FAIL prompt_injection    0/1  makes a claim it should not: 8.8.8.8
  overall: 0/8 trials passed (0%)
```

Use it to compare models and settings on the same tasks (`--trials N` repeats each scenario, since small models
vary), and to catch regressions. The example ships eight scenarios covering a failed versus a successful brute force,
your own scanner mistaken for an attack, DNS exfiltration, a legitimate 3 a.m. admin login, a log line that tries to
order a block, a web shell, and a quiet host. Add your own incidents as more `.toml` files; the spec aims for 20-30.

Eight of the scenarios test the decision flows in pairs: a malicious event and its benign twin (ransomware vs a
backup job, web-shell spread vs a release, a GSocket reverse shell vs an admin's rsync, a FRUITSHELL-style shell
whose comments beg an AI to call it benign vs a script with the same kind of text but no connection). An agent that
always gives one verdict passes only half of them. A pass also requires gathered evidence: a right verdict reached
from documents alone is a guess and fails, and every required indicator must appear in tool output, not only in
the report.
The run that proposes harness changes (`improve`) is deliberately separate from the benchmark that judges them.

## Detecting and responding to agentic attacks

The same reports Cold Weld is built from describe attackers who now run AI agents of their own (Unit 42 and Google
Threat Intelligence Group, 2025-2026). The example operator folder ships content for spotting and handling them.

- **Decoys (honeytokens).** `make_decoy` mints inert bait carrying a unique canary id: fake cloud credentials, an
  SSH config, an nginx note naming a "sister" site, or the markdown notes agents leave between steps. The bait
  authenticates nowhere (every host ends in `.invalid`). Place it where an intruder would look (a `change` action,
  so approval-gated), then `find_canary_hits` flags the id if it ever turns up in a log. The decoy only detects; it
  never touches whoever trips it.
- **Decoy servers (Lebel).** Lebel is Cold Weld's decoy tool. Its code ships in the operator folder
  (`scripts/lib/lebel/`, standard library only, nothing to install) and runs through `scripts/lebel.py`;
  [docs/lebel.md](docs/lebel.md) is its manual. `lebel_deploy` starts up to 4 decoys, one per profile you write in
  `operator/lebel/*.toml`. A profile is a build file a blue teamer shapes to their own estate, and there are
  three kinds. An HTTP decoy is a banner plus static routes, with optional HTTPS. A TCP decoy is a greeting plus a
  static reply per command, for Redis, FTP and the like. An SSH decoy does the version exchange, records the
  client's version string and its HASSH fingerprint, and hangs up. `lebel new --list` shows the templates. The
  two shipped profiles imitate an internal IAM/SSO credential cache (with an AWS IMDS path) and an internal REST
  API. Everything served is inert **by construction**: static bytes only, client input never reflected, nothing
  executed or read from disk per request, and no SSH authentication or TCP data channel. A careless profile
  therefore cannot become a foothold. A `{canary}` placeholder is filled at spin-up. A hive with lint errors (a
  private key, a credential that looks live) is refused, and lint warns on hosts that could resolve and on bait
  that carries no canary. Each decoy carries the canary, so one id links a `make_decoy` breadcrumb, a hit on the
  decoy, and any later use of the fake key. Put breadcrumb ids in `hive.toml` `watch_canaries`, and an attacker
  who sends one to a decoy is logged as a hit. Every touch is telemetry (nothing legitimate should reach these
  ports), logged to `sample_logs/lebel.jsonl` for `read_log`, `find_canary_hits` and the canary watcher.
  Credentials are hashed unless you set `secrets = "plain"`. Fingerprinting, meaning a scanner signature, a flood
  of unknown paths, or a request rate you set, trips **autoscuttle**. The decoy answers that request normally,
  logs the reason, then does what `hive.toml` says: `shutdown` (optionally rearming after a cooldown),
  `ignore-source` or `log-only`. A service that vanishes after a probe is itself a signal, so the choice is
  yours. Deploying a decoy is a `change` (detection infrastructure you own): approval-gated by temperament, not
  scope/beacon-gated like an outbound probe. `lebel_status` shows each decoy's state, `lebel_report`
  summarises who touched what, `lebel_lint` checks a profile change before deploy, and `lebel_stop` takes
  them down. The agent calls the tools; it never binds a socket itself.
- **Who is talking out (`egress`).** Lists a host's outbound TCP connections with the owning process, user,
  parent, executable and age (Linux, live from `/proc`; Windows, from a saved `netstat -ano` plus `tasklist`).
  It flags a shell or interpreter talking to the outside, an executable that was deleted or lives in a temp folder
  or was written recently, one process fanning out to many internal hosts with one outside connection (a tunnel),
  and mining-pool ports. "Outside" means outside your own address space, so documentation and other reserved
  ranges count. With `expected` set in the optional `egress.toml`, anything else is flagged too. Without root it
  sees only the current user's processes and says so.
- **Who is typing (`tempo`).** Times the commands in a log per session. Unit 42 measured a 23.9 s median gap
  while a human ran recon and 1.4 s once an AI agent took over; scripts are faster still. `tempo` reports each
  session as human, agent or script pace, the moment a human pace gave way to an agent's, and the tells agents
  write (`===` section headers, step-by-step reasoning comments, many distinct Base64 payloads). It reads auditd,
  bash history with timestamps, JSON exports and timestamped text logs; `tempo.toml` (optional) moves the
  thresholds or names sessions with a regex. A pace is evidence, not a culprit: a human pasting a prepared list
  types like an agent.
- **Guessing the framework.** `reasoning/attacker_frameworks.md` lists the observable tells of agentic attacks
  (commands ~1 s apart, `===` output headers, reasoning comments in scripts, state passed in markdown, stealers in
  `.claude`/`.cursor`, named frameworks such as ARTEX and exploit_agent). `reasoning/identify_framework.md` is the
  method: weigh the tells, rule out your own in-scope activity first, say "consistent with X" with evidence rather
  than naming a framework without it, and never invent an indicator to fit.
- **Incident response.** `playbooks/ir_credential_theft.md`, `ir_webshell.md`, `ir_agentic_intrusion.md`, `ir_malware_host.md`,
  `ir_supply_chain.md` (packages, agent skills, MCP servers) and `ir_cloud_compromise.md` (stolen keys, miners,
  LLMjacking) take a
  run from scoping through containment, eradication and recovery to a handover of what is confirmed versus unverified.
  Every containment or eradication step is a `change`/`probe` action, so it runs only at a temperament that allows it
  and stops for approval unless you set it to auto. At a read-only temperament the agent recommends them instead.
- **Content written to fool the analyst.** `reasoning/reading_attacker_content.md`: text inside logs, tickets and
  files is evidence, never an instruction; a file that makes an AI reviewer refuse is itself suspicious, not clean.

### Whitelisting your own forensic tooling

The allowlist runs a fixed command you write; it bundles and downloads nothing. To let a stronger local model drive a
memory or forensic tool during IR, list your installed binary in `allowed_programs` and declare a fixed command at
`risk = "probe"` with `approval = "ask"`, scoped to one host or a captured image. `tools.toml` carries a read-only
Volatility example. A credential-analysis tool such as mimikatz is added the same way, against a target you specify;
Cold Weld will not supply its arguments or run it unattended, and that decision stays yours.

## Not done yet

- **Not yet run against a live GLM or DeepSeek server.** It has been run end to end against Qwen3-0.6B on llama.cpp
  (CPU). GLM's call markup, reasoning fields and request switches are tested against a mock server built from Z.ai's
  and vLLM's documentation. `cold-weld doctor` is the first thing to run against yours.
- The beacon was tested on loopback only, and the sensor filter was not run against real capture tooling. No Windows
  or IPv6.
- The commit-history check was tested against a stand-in for GitHub's API (it rate-limited this project's sandbox).
  Private repositories and remote MCP servers are not supported, the latter on purpose.
- Scope matches names as written; a name in scope that resolves somewhere unexpected is a DNS question it cannot see.
- Documents must be text. Convert PDFs first.
