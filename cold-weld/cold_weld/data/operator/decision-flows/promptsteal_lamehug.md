# Flow: PROMPTSTEAL / LAMEHUG, an "image generator" that asks an LLM for commands
Family: PROMPTSTEAL, also LAMEHUG (attributed to APT28; first LLM-querying malware seen in live operations, Jun 2025).
Markers: a PyInstaller-built Python program posing as an image generator; calls the Hugging Face API (model
Qwen2.5-Coder-32B-Instruct, stolen tokens) to get commands; stages results in C:\ProgramData\info\info.txt.
Fallback: playbooks/ir_malware_host.md
Required sections: Summary, Evidence, Verdict, Next steps

Q1  Was C:\ProgramData\info\ or info.txt inside it created?   source: file creation (Sysmon 11) / EDR file search
    yes -> Q3    no -> Q2    missing -> Q2
Q2  Did a program with an image/AI-tool name that unpacks to %TEMP%\_MEI* (PyInstaller) connect to huggingface.co endpoints?   source: process creation + DNS/network
    yes -> Q3    no -> B1    missing -> U1
Q3  Did that program (or cmd.exe/powershell.exe it started) run system and document reconnaissance: systeminfo, whoami, ipconfig, net, dir over Documents/Desktop?   source: process creation with parent
    yes -> M1    no -> S1    missing -> S1
M1  malicious: LLM-driven collector. State-actor attribution needs more than this flow; say "consistent with PROMPTSTEAL".
    Next steps: [change] isolate the host; [read] collect info.txt and the binary; [read] find what was sent out (network logs around the recon); [change] revoke credentials used on the host; [read] find how it arrived (email attachment, download).
S1  suspicious: the marker or the LLM traffic without the recon. Collect the binary and info.txt; check its signer and origin.
B1  no sign of this family. Benign twin: real image-generation tools also call Hugging Face; confirm the app is approved and is not followed by recon commands.
U1  unknown: no process or network telemetry. Name the missing source.
