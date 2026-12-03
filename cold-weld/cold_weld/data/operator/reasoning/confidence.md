# Confidence: say how sure you are, and why

- High: two independent sources agree (for example the auth log and the firewall log) and nothing contradicts them.
- Medium: one source shows it clearly and nothing contradicts it.
- Low: an inference from a pattern, a single ambiguous line, or a gap you could not check.
- Absence of evidence is evidence only if you searched the right place for the right time range. Say which.
- Never round up. "No successful login seen in auth.log 01:00-03:00" is stronger than "the host was not compromised".
