# Flow: Linux privilege-escalation exploits compiled on the target
Pattern: Unit 42 (Nov 2026) watched an AI agent try five escalation techniques in sequence and compile exploits on
the target when prebuilt binaries failed: Copy Fail (CVE-2026-31431), PwnKit (CVE-2021-4034, polkit's pkexec) and
CVE-2024-1086 (netfilter nf_tables).
Markers: a web or service account running gcc, cc or clang, or fetching C sources and ELF files into /tmp, /dev/shm
or /var/tmp; several attempts minutes apart; PwnKit's trace in the auth log ("The value for the SHELL variable was
not found the /etc/shells file") or pkexec run with GCONV_PATH set; a root process whose ancestry starts at the
unprivileged account with no sudo or su record.
Fallback: playbooks/ir_agentic_intrusion.md
Required sections: Summary, Evidence, Verdict, Next steps

Q1  Did a web server, database or other service account run a compiler (gcc, cc, clang, tcc), or download C sources or ELF binaries into /tmp, /dev/shm or /var/tmp?   source: auditd execve records, EDR process creation
    yes -> Q2    no -> Q3    missing -> Q3
Q2  Did a root process then appear whose ancestry leads back to that account, with no sudo or su record in between?   source: process tree with user ids, auth log
    yes -> M1    no -> S1    missing -> S1
Q3  Does the auth log or journal show pkexec with "The value for the SHELL variable was not found the /etc/shells file", or was pkexec run with GCONV_PATH in its environment?   source: auth.log or journal, auditd
    yes -> M2    no -> Q4    missing -> Q4
Q4  Did one account try several escalation routes within minutes (sudo -l, failed su, pkexec, `find / -perm -4000`, kernel version checks followed by a compile)?   source: auditd; shell history only as a hint, since it can be edited; `tempo` on that log times the attempts
    yes -> S2    no -> B1    missing -> U1
M1  malicious: root was gained through a local exploit.
    Next steps: [change] isolate the host and plan a rebuild: root can hide anything; [read] record the kernel and polkit versions and the exploit used, then find every host with the same versions; [read] look for what root did next (SSH keys, cron, systemd units, PAM changes, new accounts); [read] find how the service account was first reached.
M2  malicious: a PwnKit attempt. Whether it worked depends on the polkit version; walk Q2 to find out.
S1  suspicious: exploit building by a service account without a root result yet. Patch, and watch the account.
S2  suspicious: escalation hunting in the rapid, sequential style of an automated attacker. Contain the account.
B1  no sign of this pattern. Benign twin: build servers and developers compile in /tmp all the time; the difference is the account (a build user, not a web server) and what runs afterwards.
U1  unknown: no execve or process-tree telemetry. Name the missing source.
