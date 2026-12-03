# Flow: ASPX web shells spread by an agent across an IIS tier
Pattern: Unit 42 (Nov 2026). Within about 2 minutes of finding an IIS host, an agent wrote ASPX web shells over SMB
to 40+ locations in 26 minutes, in 5 rotating variants with custom web.config files, sometimes fetched from pastebin raw.
Fallback: playbooks/ir_webshell.md
Required sections: Summary, Evidence, Verdict, Next steps

Q1  Were new .aspx, .ashx, .asmx or web.config files created under a web root outside a deployment?   source: file creation (Sysmon 11) / a hash manifest of the web root
    yes -> Q2    no -> B1    missing -> U1
Q2  Were they written over SMB from another internal host, or by w3wp.exe itself?   source: file creation with process / SMB logs
    yes -> Q3    no -> S1    missing -> Q3
Q3  Are there several of them at different paths within minutes, similar but not identical (rotating variants)?   source: file listing with hashes and times
    yes -> M1    no -> Q4    missing -> Q4
Q4  Did any new file get requests with command-like query strings (c=whoami, cmd=, base64 parameters)?   source: IIS logs
    yes -> M1    no -> S2    missing -> S2
M1  malicious: automated web-shell spread. Expect more paths than you have found.
    Next steps: [read] list every new file across all web roots before removing any; [change] take affected sites out of rotation and preserve copies; [change] remove every variant and custom web.config; [read] trace the host that wrote over SMB (it is compromised too); [change] patch the entry point.
S1  suspicious: an unexpected web file, written locally. Check it against the release pipeline.
S2  suspicious: shell-like files not yet used. Remove after preserving; hunt for siblings.
B1  benign twin: a release from the deployment server during a change window writes the same file types. Confirm the source account and window.
U1  unknown: no file-creation telemetry or manifest for the web root. Name the missing source.
