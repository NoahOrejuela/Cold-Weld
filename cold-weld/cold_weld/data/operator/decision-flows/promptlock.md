# Flow: PROMPTLOCK-style ransomware that writes its own scripts with an LLM
Family: PROMPTLOCK (a Go proof of concept that generates Lua scripts at runtime with an LLM, reported 2025).
Markers: an unsigned Go binary that calls an LLM endpoint (reportedly a local model server) and writes then runs
Lua scripts that enumerate, read and encrypt files.
Ransomware rule: if files are being encrypted now, containment outranks completeness.
Fallback: playbooks/ir_malware_host.md
Required sections: Summary, Evidence, Verdict, Next steps

Q1  Is one process modifying or renaming many files within minutes (new extensions, rewritten contents)?   source: file events (Sysmon 11/23, auditd) / EDR
    yes -> Q2    no -> Q3    missing -> U1
Q2  Is that process a backup, sync, archive or antivirus agent from your inventory?   source: process image, signer, inventory
    yes -> B1    no -> M1    missing -> M1
Q3  Did an unsigned binary call an LLM endpoint (remote API, or a local model server such as one on port 11434) and then write and run .lua scripts?   source: network + process creation + file creation
    yes -> S1    no -> B2    missing -> U1
M1  malicious: encryption in progress. Act first, then investigate.
    Next steps: [change] isolate the host now; [read] record the process, its parent and the first file it touched; [read] check backups and shadow copies are intact; [read] look for the same binary elsewhere.
S1  suspicious: LLM-driven script generation without encryption yet; this is the precursor. Collect the binary and the Lua it wrote.
B1  benign twin: a backup or sync job rewrites many files on schedule; confirm the schedule and that file contents are not encrypted.
B2  no sign of this family.
U1  unknown: no file or process telemetry. Name the missing source.
