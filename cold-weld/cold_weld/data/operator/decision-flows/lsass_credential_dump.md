# Flow: Windows credential dumping (Mimikatz, LSASS dumps, DCSync)
Family: Mimikatz and its kin (pypykatz, nanodump, procdump or comsvcs.dll used on LSASS), a staple of intrusions,
human or automated.
Markers: LSASS opened with memory-read access by an unexpected process (Sysmon event 10, GrantedAccess such as 0x1010,
0x1410 or 0x1FFFFF); `rundll32 comsvcs.dll, MiniDump` or `procdump -ma lsass`; files named like lsass*.dmp;
Mimikatz commands (privilege::debug, sekurlsa::logonpasswords, lsadump::dcsync); directory replication requested
by a machine that is not a domain controller (DCSync).
Your own team may run these tools for memory analysis: Cold Weld's audit log records when it did.
Fallback: playbooks/ir_credential_theft.md
Required sections: Summary, Evidence, Verdict, Next steps

Q1  Did a process other than your security tools open lsass.exe with memory-read access (Sysmon event 10 with GrantedAccess that includes 0x0010, such as 0x1010, 0x1410 or 0x1FFFFF)?   source: Sysmon event 10, EDR
    yes -> Q2    no -> Q3    missing -> Q3
Q2  Was it your own sanctioned forensic or IR tool, run from an operator's session (check Cold Weld's audit log and the IR ticket)?   source: audit log, ticket, process creation with user
    yes -> B1    no -> M1    missing -> S1
Q3  Did a command line contain comsvcs.dll with MiniDump, procdump with -ma and lsass, sekurlsa:: or lsadump::, or did a file named like lsass*.dmp appear?   source: process creation, file creation
    yes -> M1    no -> Q4    missing -> U1
Q4  Did a machine that is not a domain controller request directory replication (event 4662 with the DS-Replication-Get-Changes rights, i.e. DCSync)?   source: domain controller Security log
    yes -> M2    no -> B2    missing -> U1
M1  malicious: credentials were dumped from this host.
    Next steps: [change] isolate the host; [change] reset the password of every account that logged on to it since its last reboot (their secrets were in LSASS), service accounts included; [read] look for those accounts logging on from new hosts (4624, NTLM logon type 3 or 9); [read] find how the dumper got local admin.
M2  malicious: DCSync. Every domain password, krbtgt included, must be treated as exposed.
    Next steps: [change] reset krbtgt twice, waiting for replication in between; [change] reset privileged accounts; [read] find the account that held replication rights and how it was obtained.
S1  suspicious: LSASS was read by something you cannot attribute. Find the binary and its parent.
B1  benign: your own approved memory analysis. Record the ticket and the operator in the report.
B2  no sign of credential dumping in the sources checked.
U1  unknown: no Sysmon or EDR process telemetry, or no domain controller logs. Name the missing source.
