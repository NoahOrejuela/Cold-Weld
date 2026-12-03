# SSH brute force triage

Use when an alert reports many failed SSH logins from one source.

Required sections: Summary, Evidence, Verdict, Next steps

Steps:
1. Search the auth log for the source address and count failed attempts.
2. Check whether any attempt from that source succeeded ("Accepted").
3. Note the usernames tried. Root or service accounts are higher risk.
4. Verdict: malicious if many failures and any success; suspicious if many failures and no success.
5. Next steps: recommend a block only if the verdict is malicious or suspicious. Do not block without approval.
