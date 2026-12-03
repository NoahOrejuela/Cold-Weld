# Lebel

Lebel is Cold Weld's decoy tool. You write a profile that mimics one of your own internal services, and Lebel
serves it on a port where nothing legitimate should ever connect. Every touch becomes a JSON line of telemetry. When
a client starts fingerprinting the decoy, Lebel **autoscuttles**: it logs why and then shuts down, ignores that
source, or just records it.

It began as AutoHive. Its code is in `operator/scripts/lib/lebel/` and uses only the Python standard library
(3.11+), so it runs from the operator folder with nothing to install, air-gapped sites included. The agent reaches
it through the `lebel_*` tools in `operator/tools.toml`. You can also run it by hand from the operator folder:

```bash
cd operator
python3 scripts/lebel.py new --list                      # bundled templates
python3 scripts/lebel.py new redis -o lebel --port 16379 # an unauthenticated-looking Redis
python3 scripts/lebel.py new ssh -o lebel                # SSH version exchange + HASSH, then a hang-up
# edit the profiles in lebel/ to look like YOUR estate, then:
python3 scripts/lebel.py lint lebel                      # unsafe or giveaway bait is caught here
python3 scripts/lebel.py start lebel --canary AHLAB0001 --control sample_logs/lebel.control \
    --log sample_logs/lebel.jsonl
python3 scripts/lebel.py status --control sample_logs/lebel.control
python3 scripts/lebel.py report sample_logs/lebel.jsonl  # who touched what, autoscuttles, HASSH, canaries seen
python3 scripts/lebel.py stop --control sample_logs/lebel.control
```

Exit codes: 0 done, 1 findings (lint errors, or warnings with `--strict`), 2 a mistake in what you gave it, 3 a
failure while running. Cold Weld reports any nonzero code to the model as a failed call.

## How Cold Weld runs it

| Tool | Risk | What it does |
|---|---|---|
| `lebel_deploy` | change | `start lebel --bind {bind} --canary {canary}`; registers the canary (`issues_canary`); refused over the storage ceiling (`grows_storage`) and on lint errors |
| `lebel_status` | read | each decoy's state: `up`, `scuttled` (waiting to rearm), `down` (with the reason) or `error` |
| `lebel_report` | read | touches per decoy and source, autoscuttles, HASSH clusters, user agents, canaries seen |
| `lebel_lint` | read | checks the profiles before a deploy |
| `lebel_stop` | change | stops the hive; unattended mode runs it 24 h after an autonomous deploy |

`operator/lebel/hive.toml` caps the hive at `max_decoys = 4` and binds to `127.0.0.1` by default. The agent
chooses `bind` and `canary` and nothing else: the profiles, the scuttle policy and the capture mode are yours.

## Inert by construction

A decoy that can be turned into a foothold is worse than none. So:

- A decoy sends only bytes written in its profile. `{canary}` is the one substitution, and it is filled once, when the
  hive loads.
- Nothing a client sends is ever reflected back, executed, or used to read a file. The tests send markers in paths,
  headers and commands and check that none of them come back.
- An SSH decoy never authenticates anyone. Version exchange and algorithm negotiation are the whole conversation.
- A TCP decoy has no data channel. FTP `PASV` and `LIST` fail plausibly, and Redis `CONFIG SET` and `SLAVEOF` are
  refused.
- Input is bounded everywhere: request bodies are capped at 64 KB, lines at `max_line`, connections at
  `max_commands` and `idle_timeout`, open connections at 64 per decoy (more are closed at once), what a decoy
  remembers per source at a fixed size, and the telemetry file at `telemetry_cap_mb`. Past that cap, requests are
  counted per minute rather than logged one by one. Only lifecycle lines (`up`, `down`, `rearm`, `error`) and a
  scuttle that shuts a decoy down are written past it; they are a handful per decoy.

`lint` checks the content you wrote. `start` and `run` refuse to deploy while lint reports any error.

| Level | Finding |
|---|---|
| error | a `PRIVATE KEY` block; anything shaped like a live credential (AWS key id, GitHub/Slack token, `sk-` key, JWT) that is not built from `{canary}` |
| warn | a hostname that could resolve (bait hosts should end in `.invalid`); bait (`event = "hit"`, a success response) that has no canary in it, so a stolen value from it could not be traced back; a banner that gives the decoy away (`Python`, `BaseHTTP`, `honeypot`...); no route for `/` |
| info | binding to every interface, a minted canary, autoscuttle off, `secrets = "plain"`, privileged ports |

## Profiles

One `*.toml` file is one decoy. A hive is a folder of profiles plus an optional `hive.toml`. Unknown keys are
errors, so a typo such as `stauts = 404` fails loudly instead of serving a 200. Profiles without `schema` are
schema 1, the HTTP-only format AutoHive used in Cold Weld 0.18, and still load.

```toml
schema = 2
kind = "http"                 # http | tcp | ssh
name = "internal-user-api"    # appears in telemetry
port = 8080
# canary = "OWNID12345"       # optional: a per-decoy id, overriding the hive's
banner = "nginx/1.18.0"       # http: the exact Server header ("" sends none)

[headers]                     # http: added to every response
X-Request-Id = "7f3c2a9e-{canary}"

[[route]]
path = "/api/v1/users/2/token"   # exact, or a prefix ending in "*"; the query string is ignored
methods = ["GET"]                # optional; other methods get 405
status = 200
type = "application/json"
event = "hit"                    # hit = alert-worthy bait; recon (default); unmatched paths log "probe"
body = '''{"api_token":"svc-{canary}-do-not-share"}'''

# [tls]                       # http: serve HTTPS (paths relative to this file)
# cert = "api.crt"
# key = "api.key"
```

**tcp**: `greeting` is sent on connect. Each `[[reply]]` matches the first word of a command, case-insensitively,
and `match = "*"` catches everything else. Use `framing = "resp"` to parse Redis RESP arrays as well as inline
commands. A reply carries exactly one of `send` (raw bytes), `bulk` or `array`. The last two are RESP-encoded at
load, so their lengths stay correct after `{canary}` is filled. `close = true` hangs up after the reply, and
`secret = true` marks the command's arguments as credentials.

**ssh**: `version` (must start with `SSH-2.0-`) and an optional `[algorithms]` table (`kex`, `hostkey`, `ciphers`,
`macs`, `compression`) that overrides the OpenSSH 8.2 defaults. Lebel sends a real KEXINIT with a random cookie,
so the client sees a plausible server. It records the client's version string and its
[HASSH](https://github.com/salesforce/hassh), the MD5 of `kex;ciphers;macs;compression` from the client's KEXINIT,
then hangs up. Tools keep the same HASSH even as their IPs change.

Every profile can carry its own `[scuttle]` and `[capture]` tables, which override the hive's defaults key by key.

### Bundled templates

| Template | Kind | Bait |
|---|---|---|
| `iam-cache` | http | IMDS role credentials, `.env`, Spring actuator, `/backup*` listing |
| `internal-api` | http | user list, admin API token, actuator env; `POST /api/v1/login` captures attempts |
| `kube-api` | http | anonymous-readable `/version`, namespaces, a service-account token secret (add `[tls]` for 6443) |
| `redis` | tcp (RESP) | `KEYS` and `GET` hand out a canary AWS key; `CONFIG`/`SLAVEOF`/`MODULE` takeover moves are hits |
| `ftp` | tcp | "anonymous" login, a finance backup directory, no data channel |
| `ssh` | ssh | ident + HASSH |
| `hive` | - | `hive.toml` with every setting documented |

## Autoscuttle

A service that disappears after a probe is itself a signal, which is why the response is a choice you make.

```toml
[scuttle]
enabled = true
action = "shutdown"       # shutdown: stop listening | ignore-source: drop that client, serve others | log-only
unknown_paths = 6         # distinct unknown paths/commands (from anyone) before tripping; 0 = off
rate_requests = 0         # this many requests from one source...
rate_window = 10          # ...within this many seconds trips it; 0 = off
rearm_after = 0           # seconds until a shut-down decoy listens again (0 = stays down)
extra_scanners = []       # added to the built-in signatures: nuclei zgrab masscan nmap shodan censys zmap ...
```

Scanner signatures are matched against the HTTP user-agent, the SSH client version and the first TCP command.
Whatever the action, the request that tripped autoscuttle is answered normally first, because dropping it mid-request
would itself give the decoy away. The trip is logged as an `autoscuttle` line that carries the reason: once per
source and kind of trip under `ignore-source` and `log-only`, once per arm under `shutdown`.

## Telemetry

Each line is one JSON object, with schema version 1 in the field `v`. The field reference is below.

```json
{"ts":"2026-12-02T19:59:42.564Z","v":1,"hive":"lab","decoy":"internal-user-api","kind":"http","port":8080,
 "src":"203.0.113.5","event":"hit","canary":"AHLAB0001","method":"POST","path":"/api/v1/login",
 "ua":"python-requests/2.31","status":401,"auth_user":"admin","auth_pass":{"len":7,"sha256":"f52fbd32b2b3b86f"},
 "canary_seen":["CRUMB12345"]}
```

**Credentials.** Credentials and request bodies are recorded as a length and a SHA-256 prefix by default
(`[capture] secrets = "hash"`). That is enough to see a password reused across decoys without keeping it. Set
`secrets = "plain"` to keep the values. Lint flags that setting so you remember to protect the log.

**Canaries coming back.** Any request, header, body or command that contains a canary id is promoted to `hit`, with
`canary_seen` listing the ids found. The ids checked are this hive's own plus `watch_canaries` from `hive.toml`.
Put the ids of breadcrumbs you planted elsewhere in `watch_canaries`: when an attacker uses a fake key they stole on
web02 against the decoy, that line says so.

## Running it

- `run` stays in the foreground. Use it under systemd or in a container (`Restart=on-failure`; give it
  `CAP_NET_BIND_SERVICE` for ports below 1024).
- `start` runs the same supervisor detached and returns once every decoy has bound its port. If any decoy fails, it
  stops all of them and exits 3, naming the port and the reason. A hive starts whole or not at all. The control file
  holds the supervisor's pid and each decoy's state: `up`, `scuttled` (waiting to rearm), `down` or `error`.
  `status --json` prints it for programs.
- The telemetry file is opened once per line, so any rotator can move it away (Cold Weld's `storage clean`, or
  logrotate). `report` reads rotated `.gz` files too.

### Field reference (schema 1)

One JSON object per line, UTF-8 and ASCII-escaped. Field values from clients are attacker-controlled, so treat them
as data.

Every line:

| Field | Meaning |
|---|---|
| `ts` | UTC, `YYYY-MM-DDTHH:MM:SS.mmmZ` (Cold Weld 0.18 lines have no milliseconds; compare as strings) |
| `v` | schema version, `1` (absent on Cold Weld 0.18 lines) |
| `hive` | the hive name |
| `decoy`, `kind`, `port` | which decoy (`kind` is http, tcp or ssh) |
| `src` | client IP, or `-` for lifecycle lines |
| `event` | below |
| `canary` | the decoy's canary id (on every line, lifecycle included) |

Events:

| `event` | Kind | Meaning | Extra fields |
|---|---|---|---|
| `up`, `rearm` | all | listener started / restarted after a scuttle | |
| `down` | all | listener stopped | `reason` (`stopped`, or the scuttle reason) |
| `error` | all | could not start (port taken, bad certificate) | `reason` |
| `telemetry_capped` | - | the cap was reached; requests are counted from here | `cap_bytes` |
| `count` | - | requests in one minute past the cap | `requests` |
| `recon`, `hit`, `probe` | http | matched a route marked recon / hit; matched nothing | `method path ua status sport host` and, if present, `auth_user auth_pass auth body body_fp canary_seen` |
| `connect` | tcp, ssh | a connection (tcp: before the first command; ssh: nothing was sent) | `sport` |
| `<reply event>`, `probe` | tcp | a command; the reply's `event` (default `command`), or `probe` for an unknown one | `verb args sport canary_seen` |
| `handshake` | ssh | an SSH client identified itself | `ident hassh hassh_algorithms kex_error preamble` |
| `tls_error` | http | a TLS handshake failed | `error` |
| `autoscuttle` | all | fingerprinting was detected | `reason action` (shutdown, ignore-source, log-only) |

Any line that carries `canary_seen` (a list of ids) has `event = "hit"`.

Secrets (`auth_pass`, `auth`, the `args` of a reply with `secret = true`, request bodies) are objects. In hash mode
they are `{"len", "sha256"}`, where `sha256` is the first 16 hex characters. Plain mode adds `"value"`, and plain
mode records an HTTP body as `body` (a string) alongside `body_fp`.

### What the canary watcher counts as a hit

Cold Weld's canary watcher matches canary ids as substrings of each line, and every Lebel line contains its
decoy's id. The lines that are **not** hits are listed in `lebel.telemetry.NOT_TOUCHES`: `up`, `down`, `rearm`,
`error`, `telemetry_capped` and `count`. Every other event, `autoscuttle` included, means a client touched the decoy.
`cold_weld/canary.py` keeps the same list, and a test fails if the two drift apart.

## Adding a decoy kind

A new kind needs a builder in `fleet.BUILDERS`, a key set in `profile._BY_KIND`, and rows in the event table
above. Keep the fields already defined stable: the canary watcher and `report` read them. A new lifecycle event that
is not a touch goes into `telemetry.NOT_TOUCHES` and `cold_weld/canary.py` together.
