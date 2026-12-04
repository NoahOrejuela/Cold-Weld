# IR 20261204T033821Z · MALICIOUS · planted credential replayed

**BLUF:** MALICIOUS: app07 (10.20.7.15) took credentials planted in Lebel decoys on 10.20.4.20 and replayed them (first at 03:08:27Z). An agent drove the session from 03:08:12Z. Theorized actor: Human operator handing a foothold to an AI agent (high confidence). 1 action(s) await approval; nothing was changed automatically.

| | |
|---|---|
| Window (UTC, 2026-12-04) | 03:03:10Z to 03:10:47Z |
| Hosts | app07 (10.20.7.15) → decoys 10.20.4.20 |
| Theorized actor | Human operator handing a foothold to an AI agent (high, 1.00) |
| Status | queued: 1 pending · 0 automatic · run medium temperament |

## Key evidence
- app07 ran `curl -s -H 'Authorization: Bearer svc-CWDCY4K7Q9-do-not-share' http://10.20.4.20:8080/api/v1/users` at 03:08:27Z (command log)
- app07 ran `AWS_ACCESS_KEY_ID=AKIACWDCY4K7Q9XXXXXX aws sts get-caller-identity` at 03:08:33Z (command log)
- 10.20.7.15 sent canary CWDCY4K7Q9 back to decoy internal-user-api (`GET /api/v1/users`) at 03:08:27Z (Lebel telemetry)
- 10.20.7.15: 26 decoy touch(es) (hit 12, probe 8, recon 6); user agents: `Nuclei - Open-source project (github.com/projectdiscovery/nuclei)`, `curl/8.5.0`, `python-requests/2.32.3`
- tempo, session app07: human, then agent; pace changed at 03:08:12Z, median gap 21.8s → 1.2s; 3 '===' header(s), 2 reasoning comment(s), 4 Base64 payload(s)

## Timeline (UTC)
- 03:03:10Z first command in session app07 (tempo)
- 03:08:12Z pace changes from a human's to an agent's in session app07
- 03:08:15Z 10.20.7.15 first touches decoy internal-user-api
- 03:08:16Z 10.20.7.15 first touches decoy iam-cache
- 03:08:27Z planted credential used on app07
- 03:08:27Z canary sent back to decoy internal-user-api
- 03:08:33Z planted credential used on app07
- 03:38:21Z Cold Weld run (canary-hit): verdict malicious, 1 action(s) queued

## Theorized actors (consistent with the evidence; not attribution)
| Actor | Confidence | For | Against |
|---|---|---|---|
| Human operator handing a foothold to an AI agent | high (1.00) | handover, agent_tells, canary_replayed, internal_source | - |
| Autonomous AI agent framework (CyberStrikeAI, HexStrike, PentAGI class) | high (0.88) | pace_agent, agent_tells, encoded_payloads, scanner, canary_replayed | handover |
| Authorised tester (red team, penetration test) | low (0.20) | internal_source | - |
Signals: **pace_agent**: tempo: session app07 at an agent's pace (human, then agent); **handover**: tempo: session app07 changed from a human's pace to an agent's at 2026-12-04T03:08:12Z; **agent_tells**: tempo: 3 '===' header(s), 2 reasoning comment(s); **encoded_payloads**: tempo: 4 distinct Base64 payloads in session app07; **canary_replayed**: 10.20.7.15 sent CWDCY4K7Q9 back to decoy internal-user-api at 2026-12-04T03:08:27Z; **cloud_key_use**: app07 used a planted access key at 2026-12-04T03:08:33Z; **decoy_touched**: 26 decoy touch(es) from 10.20.7.15; **scanner**: decoy internal-user-api: Nuclei - Open-source project (github.com/projectdiscovery/nuclei) at 2026-12-04T03:08:35Z; **internal_source**: source 10.20.7.15 is inside your address space

## Actions
- Awaiting approval: `write_rule {"name": "cw_app07_decoy_credential_reuse.yml"}` (`cold-weld queue approve 20261204T033821633817-10ef`)
- Recommended by the run: [change] Isolate app07 (10.20.7.15) from the network but keep it running for a memory capture; this run's temperament does not allow it.
- Recommended by the run: [change] Rotate the real secrets in /var/www/app/.env, which the intruder read at 03:05:21.291Z, all together: an agent reuses within seconds whatever is left.
- Recommended by the run: [read] Nothing to revoke for svc-CWDCY4K7Q9-do-not-share or AKIACWDCY4K7Q9XXXXXX: both are decoy values. Any other place they appear is the intruder's reach.
- Recommended by the run: [read] Find the entry point: the web application's logs on app07 before 03:03:10Z, the first command run as uid 33.

## Gaps
- live connections on app07 not checked (egress)

## Indicators
- `10.20.7.15` source
- `10.20.4.20` decoy host
- `CWDCY4K7Q9` canary (lebel_deploy, issued 2026-12-04T03:07:51+00:00)
- `AKIACWDCY4K7Q9XXXXXX` planted credential (decoy value)
- `svc-CWDCY4K7Q9-do-not-share` planted credential (decoy value)

Source: state/runs/20261204T033821Z-medium.md · audit head dcedccf7ba2c74a2
