# IR: cloud account compromise (stolen keys, miners, LLMjacking)
Required sections: Summary, Evidence, Containment, Eradication, Recovery, Handover
Can also be the fallback for a stalled decision flow: start from the evidence already gathered and say where the flow stopped.

Use when a cloud identity or key is being used by someone else: unexpected instances or GPU capacity, miners,
bursts of calls to AI or model endpoints, new identities or roles. Attackers with stolen keys move in minutes,
work across every region, and use your own AI endpoints so the traffic looks like yours (Unit 42, Google Threat
Intelligence Group, 2026). Cost is often the first signal.

1. Evidence: which identity or key, first and last use, source addresses, user agents. List its API calls
   across ALL regions and services from the cloud audit log; an attacker enumerates widely. Include calls to AI and
   model services: bursty requests, rapid 401/200 shifts, and model use from identities that never used it before.
2. Contain: disable the keys and sessions (disable, do not delete: keep the evidence); then do the same for any
   identity it created. Snapshot, then stop, instances it started. Freeze CI/CD and automation that holds the same keys.
3. Eradicate: remove what it left behind: new users, roles and access keys, SSH keys, serverless functions,
   container restart policies, scheduled jobs, CI/CD changes, and infrastructure-as-code edits (check branch
   protection held). Find where the key leaked from (a repository, a CI log, a laptop) and close that.
4. Recover: issue fresh, scoped credentials; set quotas and billing alerts so the next abuse is loud; require
   short-lived credentials where you can.
5. Handover: what is confirmed vs suspected, the cost incurred, resources still under review per region, and
   the decisions a human must make (provider support case, disclosure).
Containment and eradication are change/probe actions: approval-gated by the temperament. Recommend when not allowed.
