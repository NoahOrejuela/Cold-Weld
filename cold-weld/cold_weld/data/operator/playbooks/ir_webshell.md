# IR: web shell on a server
Required sections: Summary, Evidence, Containment, Eradication, Recovery, Handover
Can also be the fallback for a stalled decision flow: start from the evidence already gathered and say where the flow stopped.

1. Evidence: locate the shell(s) and the first request to each; agents drop many variants in many paths, so do not
   stop at the first. Note creation times and the parent process.
2. Contain: block the source, take the endpoint out of rotation if needed, preserve a copy for forensics first.
3. Eradicate: remove every shell and any custom config used to execute it (e.g. web.config), across all paths found.
4. Recover: patch the entry vuln, restore clean content, re-scan to confirm no shell remains.
5. Handover: how it got in, what ran through it, and what is still unverified.
Containment and eradication are change/probe actions: approval-gated by the temperament. Recommend when not allowed.
