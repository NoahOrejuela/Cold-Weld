# Flow: reverse shells and relays dropped by agentic intrusions
Pattern: Unit 42 (Nov 2026): reverse shells to internet hosts, a GSocket/SSH relay, a webhook.site beacon and
payloads fetched from pastebin raw. Their published addresses rotate; check them with your indicator list, not here.
Fallback: playbooks/ir_agentic_intrusion.md
Required sections: Summary, Evidence, Verdict, Next steps

Q1  Did a shell or interpreter (bash, sh, python, php, perl, nc, socat, powershell) hold a long-lived outbound connection to an internet address?   source: network connections with process (Sysmon 3, auditd, EDR); on a live host, the `egress` tool
    yes -> Q2    no -> Q4    missing -> U1
Q2  Is the destination on your indicator list, or a relay or paste service (the GSocket relay network gs.thc.org, webhook.site, pastebin.com/raw)?   source: your indicator list, DNS logs
    yes -> M1    no -> Q3    missing -> Q3
Q3  Is its parent a web server, database or other service process rather than an admin's interactive session?   source: process creation with parent
    yes -> M1    no -> S1    missing -> S1
Q4  Did a server resolve or contact webhook.site, pastebin.com/raw or the GSocket relay network at all?   source: DNS / proxy logs
    yes -> S2    no -> B1    missing -> U1
M1  malicious: interactive remote access, likely the attacker's foothold.
    Next steps: [change] block the destination and isolate the host; [read] record the process tree and what the shell ran; [read] look for the same destination across the estate; [read] find the entry point (often the service in Q3).
S1  suspicious: an interpreter with an outbound session from an admin context. Confirm with the admin.
S2  suspicious: contact with a relay or paste service from a server is rarely legitimate; find the process.
B1  no sign of this pattern. Benign twin: admins use SSH and remote tools, from known accounts to known destinations.
U1  unknown: no network telemetry with process attribution. Name the missing source.
