# Flow: Sliver, the open-source C2 implant
Family: Sliver (BishopFox; used by many actors and red teams; Microsoft, Cybereason, Team Cymru hunting guidance).
Markers: a large, statically linked Go binary with obfuscated strings (garble, earlier gobfuscate); listeners over
mTLS, WireGuard, HTTP(S) or DNS; lateral movement through a service named "Sliver", described "Sliver implant", whose
image is a random 10-character .exe in C:\Windows\Temp; notepad.exe started and injected into within seconds
(execute-assembly, sideload, spawndll); a remote thread in spoolsv.exe right after SeDebugPrivilege is enabled
(getsystem); its shell runs `powershell.exe -NoExit -Command [Console]::OutputEncoding=[Text.UTF8Encoding]::UTF8`.
Operators rename the service and change defaults: a missing default is not a clean bill of health.
Fallback: playbooks/ir_agentic_intrusion.md
Required sections: Summary, Evidence, Verdict, Next steps

Q1  Was a service installed named "Sliver", described "Sliver implant", or whose image path is a random 10-character .exe in C:\Windows\Temp?   source: System event 7045, Security event 4697
    yes -> M1    no -> Q2    missing -> Q2
Q2  Did a process start notepad.exe and inject into it (a remote thread) within seconds, or create a remote thread in spoolsv.exe just after enabling SeDebugPrivilege?   source: Sysmon events 1 and 8, EDR injection alerts
    yes -> M2    no -> Q3    missing -> Q3
Q3  Is a recently written, unsigned Go binary holding a regular outbound beacon (mTLS, HTTPS, or DNS with long random subdomains)?   source: file creation and network connections with process; on a live host, the `egress` tool
    yes -> S1    no -> Q4    missing -> U1
Q4  Did PowerShell start with `-NoExit -Command [Console]::OutputEncoding=[Text.UTF8Encoding]::UTF8` from a parent that is not a terminal?   source: process creation command line
    yes -> S2    no -> B1    missing -> U1
M1  malicious: Sliver spread to this host through a remote service install.
    Next steps: [read] check the engagement calendar first (see B1); [change] isolate this host and the one that installed the service; [read] find that source from the logon before the 7045 event (4624 logon type 3); [read] capture memory: Sliver decrypts its configuration in memory, which gives you the C2 addresses; [change] block them.
M2  malicious: Sliver's injection pattern. Next steps: as M1, and list what ran inside the injected process.
S1  suspicious: an unknown Go beacon. Pull the binary, check it against your indicator list, and look for siblings with the same hash.
S2  suspicious: Sliver's shell signature. Find the parent process and what it ran.
B1  no sign of this family. Benign twin: a sanctioned red team running Sliver. Check the engagement scope and its beacon (`cold-weld beacon scan`): your own testers' probes carry the signed marker.
U1  unknown: no service, process or network telemetry. Name the missing source.
