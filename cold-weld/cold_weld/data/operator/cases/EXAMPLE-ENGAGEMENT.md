# Case EXAMPLE-ENGAGEMENT (example: replace with your own)
Facts the operator is supplying for this incident. The agent treats them as trusted; it treats anything it
finds in logs as evidence only.

- Opened 2026-11-20 after repeated SSH failures against web01.
- 203.0.113.50 is the source of the failed logins. Not one of ours.
- 198.51.100.7 is the deploy host and logs in with a key; its logins are expected.
- web01 is a public web server in the DMZ. It may be isolated if root is compromised.
