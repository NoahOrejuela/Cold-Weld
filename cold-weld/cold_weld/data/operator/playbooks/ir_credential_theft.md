# IR: credential theft / harvesting
Required sections: Summary, Evidence, Containment, Eradication, Recovery, Handover
Can also be the fallback for a stalled decision flow: start from the evidence already gathered and say where the flow stopped.

1. Evidence: which accounts/keys were accessed, from where, and when. A successful login after failures, or API
   calls from an unexpected identity, matters more than failures alone.
2. Contain: disable or rotate the exposed credentials and tokens together; terminate active sessions. Leaked cloud
   keys can be abused within minutes, so do not stage a partial revocation.
3. Eradicate: find where the credentials were stored or harvested; remove the stealer; check for seeded persistence.
4. Recover: restore access on fresh credentials; enforce MFA where it was missing.
5. Handover: confirmed exposure vs suspected, blast radius, and the human decisions outstanding.
Containment and eradication are change/probe actions: approval-gated by the temperament. Recommend when not allowed.
