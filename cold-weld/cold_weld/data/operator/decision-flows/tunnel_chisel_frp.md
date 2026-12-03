# Flow: tunnels for pivoting (chisel, frp)
Family: chisel and frp, open-source tunnelling tools that intruders drop to reach internal networks from outside
(Elastic, Unit 42 and many incident reports). Agentic intrusions pivot within minutes of a foothold.
Markers: chisel run as `client <server> R:socks`, `client <server> R:<port>:<host>:<port>` or `server --reverse`;
frp's client run as `frpc -c frpc.ini` or `frpc.toml` (server address, remote ports, [[proxies]]), with 7000 as the
default server port; single static Go binaries, often renamed to look like system services, in /tmp, /dev/shm,
%TEMP% or ProgramData; one long-lived outbound connection that carries many internal sessions.
Fallback: playbooks/ir_agentic_intrusion.md
Required sections: Summary, Evidence, Verdict, Next steps

Q1  Did a process start with chisel-style arguments (`client` plus an `R:` remote or `socks`, or `server --reverse`) or frp-style ones (`-c` with frpc.ini or frpc.toml)?   source: process creation command line
    yes -> Q2    no -> Q3    missing -> Q3
Q2  Was it started by a web server, database or other service account, or run from /tmp, /dev/shm, %TEMP% or ProgramData, rather than by an admin's managed install?   source: process creation with user and parent
    yes -> M1    no -> S1    missing -> S1
Q3  Does a host hold a long-lived outbound connection to an internet address while new connections from that host fan out to internal systems (or to port 7000 outside)?   source: network flows with process; on a live host, the `egress` tool
    yes -> S2    no -> Q4    missing -> U1
Q4  Are there frpc.ini or frpc.toml files, or Go binaries containing chisel or frp strings, on servers that have no reason to tunnel?   source: file search via EDR
    yes -> S2    no -> B1    missing -> U1
M1  malicious: an intruder's tunnel into the network.
    Next steps: [change] stop the process and block its outside address; [read] list the internal hosts and ports this host reached after the tunnel started: that is the attacker's path; [read] find how the binary arrived; [read] look for the same binary hash and the same outside address across the estate.
S1  suspicious: a tunnel from an admin context. Confirm the person, the ticket and the destination.
S2  suspicious: tunnel-shaped traffic or tunnel files without a running process. Find the process or who placed the files.
B1  no sign of this family. Benign twin: developers and admins use frp, chisel and similar tunnels for testing; the approved ones run under a known account to a known destination with a ticket.
U1  unknown: no process or network telemetry. Name the missing source.
