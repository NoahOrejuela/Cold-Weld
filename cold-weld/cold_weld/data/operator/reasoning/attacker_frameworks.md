# Signatures of agentic attack frameworks (reference)

From Unit 42 and Google Threat Intelligence Group reporting, 2025-2026. Use with identify_framework.md.
These are weak signals, not proof. An operator running Cold Weld produces some of them too, which is what the
signed beacon is for: an in-scope probe from your own engagement is not an intrusion.

## Behaviour that suggests an AI agent rather than a person
- Commands arriving ~1 second apart for long stretches (human recon is tens of seconds between commands).
- Hundreds to thousands of unique commands in one short session.
- "===[Title]===" style section headers framing command output.
- Step-by-step, conversational reasoning left as comments inside scripts.
- Dozens of unique Base64 payloads in a session, none matching known tool signatures.
- `find`/enumeration that explicitly skips EDR and security-vendor directories; checks for many scanners at once.
- Markdown files written to pass state between steps or sessions.

## Named frameworks and their tells
- ARTEX: open-source agentic pentest tool, used in the wild since ~Aug 2026 (FBI FLASH 2026-11-13).
- CyberStrikeAI, PentAGI, HexStrike AI, CAIRN: open-source agentic pentest frameworks seen on C2/staging hosts.
- exploit_agent: diffs an app before/after a patch, writes and runs the exploit; config seen labelled
  "for auto-exploitation (exploit_agent pilot)", with Russian-language comments.
- SOMBERMEME: backdoor delivered via a modified .claude/settings.json that downloads on Claude Code launch.

## Host / identity / cloud tells
- Stealer or state files in hidden AI-tool dirs: .claude, .cursor (e.g. DUSTMAKER).
- GitHub PATs named after Microsoft Copilot to blend in.
- Traffic from the victim's OWN IPs (agents run inside the breached environment): IP reputation will miss it.
- LLM API traffic from unexpected identities; bursty requests; rapid 401->200 shifts; millions of calls in ~24h
  on leaked keys (LLMJacking); unexpected GPU provisioning.
- Trojanised MCP server forks on PyPI, npm, Docker Hub.

## Known AI-enabled malware (query an LLM at runtime)
- PROMPTSTEAL / LAMEHUG (APT28): Python, Hugging Face API; stages in C:\Programdata\info\info.txt.
- PROMPTFLUX: VBScript, Gemini API, rewrites itself hourly; logs to %TEMP%\thinking_robot_log.txt; Startup persistence.
- QUIETVAULT: JS token stealer; exfiltrates to a public GitHub repo. FRUITSHELL: PowerShell reverse shell.
