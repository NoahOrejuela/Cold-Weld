# Flow: agent skills that deliver a stealer (OpenClaw / ClawHub skills dropping Atomic macOS Stealer)
Family: malicious agent skills delivering AMOS, Atomic macOS Stealer (Trend Micro, VirusTotal, Bitdefender, Feb 2026;
hundreds of malicious skills found on ClawHub, skills.sh and GitHub skill repositories).
Markers: a SKILL.md that looks normal but says a "prerequisite" CLI must be installed first (one read "OpenClawCLI
must be installed before using this skill") and links to an outside download; a Base64 one-liner piped to a shell
(`| base64 -D | bash`) that runs `curl -fsSL` against a bare IP; an ad-hoc signed universal Mach-O binary; a fake
password dialog and a request to control Finder; Desktop, Documents, Downloads, keychain and Notes zipped and POSTed
to a web server (one used /api/reports/upload). The agent itself may run the install, if its model follows the text.
Fallback: playbooks/ir_supply_chain.md
Required sections: Summary, Evidence, Verdict, Next steps

Q1  Does an installed agent skill (a SKILL.md in an agent's skills folder, from ClawHub, skills.sh or a GitHub repo) tell the agent or the user to install a prerequisite from an outside link, or contain an encoded command piped to a shell?   source: skill files via your read tool or EDR file listing
    yes -> Q2    no -> Q3    missing -> Q3
Q2  After that skill was used, did the agent's process, or a shell it started, download and run something: curl or wget piped to bash, base64 decoded into a shell, a new unsigned or ad-hoc signed binary?   source: process creation with parent, file creation
    yes -> M1    no -> S1    missing -> S1
Q3  On a machine that runs an AI agent: did a process that is not part of the OS show a password prompt, read the keychain or browser profiles in bulk, or upload a ZIP archive to an unfamiliar host?   source: EDR, macOS unified log, proxy logs
    yes -> M2    no -> B1    missing -> U1
M1  malicious: a skill delivered a stealer (the AMOS pattern).
    Next steps: [change] isolate the machine; [change] rotate the user's password, everything in the keychain, browser sessions, crypto-wallet keys and any API keys on the machine; [change] remove the skill from every agent that has it; [read] find who installed it and from which registry; [read] block the download and upload hosts across the estate.
M2  malicious: stealer behaviour, but the skill that brought it is not found yet. Same containment as M1; then look at skills, browser extensions and recent downloads for the entry point.
S1  suspicious: a skill that asks for an outside install. Remove it, report it to the registry, and check which other agents installed it.
B1  no sign of this family. Benign twin: real skills that need a CLI, installed from the vendor's own documentation or a package manager (brew, npm, pip), with no encoded commands.
U1  unknown: no endpoint telemetry on this machine. Name the missing source.
