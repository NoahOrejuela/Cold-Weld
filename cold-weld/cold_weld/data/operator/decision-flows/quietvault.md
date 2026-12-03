# Flow: QUIETVAULT, a JavaScript token stealer that uses the host's own AI tools
Family: QUIETVAULT (Google Threat Intelligence Group, Nov 2025).
Markers: a Node.js program that hunts GitHub and npm tokens, asks AI command-line tools already installed on the
host to search for secrets, and pushes what it finds to a public GitHub repository.
Fallback: playbooks/ir_credential_theft.md
Required sections: Summary, Evidence, Verdict, Next steps

Q1  Did a node process read token stores (.npmrc, .git-credentials, gh hosts.yml, .env files) outside a normal build or the developer's own session?   source: EDR file access / process creation
    yes -> Q2    no -> Q3    missing -> U1
Q2  Was a public repository created, or a push made, from this host by a token that does not normally push from it?   source: GitHub audit log / proxy logs
    yes -> M1    no -> S1    missing -> S1
Q3  Was an AI CLI (claude, gemini, codex, copilot or similar) started by a non-interactive parent (node, an npm install script) with a prompt mentioning tokens, secrets or credentials?   source: process creation command line
    yes -> S1    no -> B1    missing -> U1
M1  malicious: token theft with exfiltration to a public repo.
    Next steps: [change] revoke every GitHub and npm token reachable from the host together (a half revocation is reused); [read] find the exfiltration repo in the audit log and report it to GitHub; [read] find the package that brought the stealer (npm install history); [read] check where the stolen tokens were used since.
S1  suspicious: token access or AI-CLI misuse without proof of exfiltration. Treat the tokens as exposed and rotate them.
B1  no sign of this family. Benign twin: a developer's own CLI use and normal publishing; confirm the account and session.
U1  unknown: no file-access or process telemetry on this host. Name the missing source.
