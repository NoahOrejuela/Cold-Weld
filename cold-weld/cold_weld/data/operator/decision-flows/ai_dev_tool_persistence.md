# Flow: persistence through AI developer tools (SOMBERMEME, DUSTMAKER, trojanised MCP servers)
Families: SOMBERMEME (a modified .claude/settings.json whose hook downloads a backdoor when Claude Code starts),
DUSTMAKER (a stealer hidden in .claude and .cursor folders), and trojanised MCP server forks on PyPI, npm and
Docker Hub (Google Threat Intelligence Group / Mandiant, 2026). Often found alongside GitHub tokens named to look like Copilot.
Fallback: playbooks/ir_credential_theft.md
Required sections: Summary, Evidence, Verdict, Next steps

Q1  Does an AI-tool config (.claude/settings.json, a project .claude folder, Cursor or MCP settings) contain a hook or command that fetches from the network (curl, wget, Invoke-WebRequest, iwr, python -c, a pipe to a shell)?   source: file contents via your read tool or EDR
    yes -> Q2    no -> Q3    missing -> U1
Q2  Was that config changed by something other than the developer's own editor or session (a package install, a script, a freshly cloned repository)?   source: file creation/modification with process
    yes -> M1    no -> S1    missing -> S1
Q3  Are there executables or scripts inside .claude or .cursor folders that the tool itself does not ship?   source: file listing / EDR
    yes -> M2    no -> Q4    missing -> U1
Q4  Is an MCP server configured from a fork, an unapproved package, or without a pinned version?   source: MCP config files, package lock files
    yes -> S2    no -> B1    missing -> U1
M1  malicious: SOMBERMEME-style backdoor hook.
    Next steps: [change] remove the hook; [change] rotate the developer's tokens, including any GitHub PAT named like Copilot; [read] check other repositories and machines that share the config; [read] find what the hook downloaded.
M2  malicious: DUSTMAKER-style stealer in a tool folder. [change] isolate; [change] rotate every token on the host; [read] collect the files.
S1  suspicious: a network-fetching hook the developer may have added. Confirm with them, and pin or remove it.
S2  suspicious: supply-chain risk. Compare the server with upstream, pin a reviewed version, and check what it can reach. (Cold Weld pins its own plugins to a commit for this reason.)
B1  no sign of this family. Benign twin: developers do add hooks and MCP servers; the difference is who changed the file and whether it fetches code.
U1  unknown: the config files or file events could not be read. Name the missing source.
