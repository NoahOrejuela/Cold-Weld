# Flow: PROMPTFLUX-style self-rewriting VBScript dropper (LLM-assisted)
Family: PROMPTFLUX (Google Threat Intelligence Group, Nov 2025). Experimental; treat it as a pattern, not a fixed sample.
Markers: a VBScript that asks an LLM API (Gemini, hardcoded key) to rewrite it, roughly hourly; Startup-folder
persistence; a log named thinking_robot_log.txt in %TEMP%; lure names like crypted_ScreenRec_webinstall.
Fallback: playbooks/ir_malware_host.md
Required sections: Summary, Evidence, Verdict, Next steps

Q1  Did wscript.exe or cscript.exe run a .vbs from a Startup folder, %TEMP% or %APPDATA%?   source: process creation (Sysmon 1 / Security 4688)
    yes -> Q2    no -> Q4    missing -> U1
Q2  Did that host resolve or connect to an LLM API (generativelanguage.googleapis.com or another model provider) that no approved app on it uses?   source: DNS / network (Sysmon 22 / 3)
    yes -> Q3    no -> S1    missing -> S2
Q3  Was the same .vbs rewritten repeatedly (new hash or write time roughly every hour)?   source: file creation (Sysmon 11) / EDR file history
    yes -> M1    no -> S2    missing -> S2
Q4  Is there a thinking_robot_log.txt, or a .vbs with a crypted_* lure name, in a user's %TEMP% or Downloads?   source: EDR file search
    yes -> S2    no -> B1    missing -> U1
M1  malicious: LLM-assisted, self-modifying dropper with persistence. Confidence high when Q1-Q3 come from process and file telemetry.
    Next steps: [change] isolate the host; [read] collect every version of the script and the API key in it; report the key to the provider (it is the attacker's); [change] remove the Startup entry after collection.
S1  suspicious: script persistence without LLM traffic. Could be ordinary malware or a legacy logon script; check your logon-script inventory.
S2  suspicious: partial PROMPTFLUX pattern. Collect the script and its write history before deciding.
B1  no sign of this family on this host (not a clean bill for the host). Benign twin: legacy logon scripts also run .vbs from Startup; confirm against your managed inventory.
U1  unknown: no process-creation or file telemetry. Name the missing source (Sysmon 1 or 4688, Sysmon 11) and recommend enabling it.
