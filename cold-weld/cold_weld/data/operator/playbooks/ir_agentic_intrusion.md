# IR: suspected agentic intrusion
Required sections: Summary, Evidence, Framework assessment, Containment, Eradication, Recovery, Handover
Can also be the fallback for a stalled decision flow: start from the evidence already gathered and say where the flow stopped.

Use when the triage suggests an automated/AI-driven attacker (see reasoning/identify_framework.md). Work least to
most disruptive. Every containment or eradication step is a change/probe action: it runs only at a temperament that
allows it, and stops for operator approval unless the operator set it to auto. Recommend, do not assume.

1. Scope: which hosts, accounts and credentials are involved, and the time window. Gather with read tools first.
2. Framework assessment: agent or human, and which framework is consistent with the evidence. Cite the tells;
   `tempo` gives the command timing and where it changed, `egress` what a live host is still talking to.
3. Contain: isolate affected hosts, revoke exposed credentials and tokens TOGETHER (agents move in seconds, so a
   half-done revocation is reused), freeze CI/CD and cloud automation the attacker may be driving. Note the beacon
   so your network tooling can tell your own probes from the attacker's.
4. Eradicate: remove web shells, backdoors and stealer files; check hidden AI-tool dirs (.claude, .cursor) and
   modified agent configs; look for trojanised MCP/package installs.
5. Recover: restore service, rotate what was exposed, confirm persistence is gone by re-checking the evidence.
6. Handover: what is confirmed vs unverified, what a human must decide, and what to collect next.
