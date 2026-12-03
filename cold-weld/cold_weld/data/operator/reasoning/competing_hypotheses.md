# Competing hypotheses: before any verdict

1. Write the malicious explanation in one line.
2. Write at least one innocent explanation: an admin, a scanner you run, a backup job, a misconfiguration, a
   monitoring check, a user who forgot a password.
3. For each piece of evidence, ask: does it fit one explanation better than the other? Evidence that fits both
   proves nothing; set it aside.
4. Look for the one fact that would separate them (a successful login after failures, a new process, an outbound
   connection, a change outside a maintenance window) and check it with a tool.
5. Verdict: the explanation with the least evidence against it. If nothing separates them, say unknown and name
   the check that would decide.
