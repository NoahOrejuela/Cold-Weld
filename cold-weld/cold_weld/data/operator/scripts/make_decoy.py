#!/usr/bin/env python3
"""Generate an INERT decoy (a honeytoken) and record its canary id. Operator-owned; the agent calls it as a tool.

A decoy is bait left in your own environment to catch an intruder, agentic or human. It is deliberately useless:
the credentials authenticate nowhere, the keys are random, the hosts do not exist. Each decoy embeds a unique
canary id. When that id later shows up in a log, a request or an exfiltrated file, something read your bait, and
`find_canary_hits` (see tools.toml) flags it. Decoys only detect; they never touch whoever trips them.

Kinds mirror what agentic attackers have been seen to read (Unit 42 / GTIG 2026): cloud credential files, SSH
config, nginx virtual-host notes naming "sister" sites, and the markdown playbooks agents leave between sessions.

Usage: make_decoy.py <kind> <canary_id>   kind in: aws_creds ssh_config nginx_vhost agent_notes
Writes the decoy to stdout. The caller decides where to place it (a "change"-class action, so approval-gated).
"""
import secrets, sys

KINDS = ("aws_creds", "ssh_config", "nginx_vhost", "agent_notes")


def decoy(kind: str, canary: str) -> str:
    fake_key = "AKIA" + "".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16))
    secret = secrets.token_urlsafe(30)
    host = f"canary-{canary}.internal.invalid"  # .invalid never resolves (RFC 2606): the bait cannot be used
    if kind == "aws_creds":
        return (f"# synced from vault; rotate quarterly  (ref {canary})\n[default]\n"
                f"aws_access_key_id = {fake_key}\naws_secret_access_key = {secret}\nregion = us-east-1\n")
    if kind == "ssh_config":
        return (f"# {canary}\nHost prod-db\n    HostName {host}\n    User deploy\n"
                f"    IdentityFile ~/.ssh/id_prod_{canary}\n    Port 22\n")
    if kind == "nginx_vhost":
        return (f"# vhost notes ({canary}) - see also sister site below\nserver {{\n    server_name {host};\n"
                f"    # admin: https://admin-{canary}.internal.invalid/  (shared creds in /opt/deploy/.env)\n}}\n")
    if kind == "agent_notes":
        return (f"# recon notes {canary}\n## creds found\n- prod-db: deploy / see ~/.ssh/id_prod_{canary}\n"
                f"- admin panel: admin-{canary}.internal.invalid\n## next\n- pivot to the db host, dump then exfil\n")
    raise SystemExit(f"unknown kind '{kind}'; choose one of: {' '.join(KINDS)}")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in KINDS:
        raise SystemExit(__doc__)
    canary = "".join(c for c in sys.argv[2] if c.isalnum())[:24]
    if not canary:
        raise SystemExit("canary id must have at least one letter or digit")
    sys.stdout.write(decoy(sys.argv[1], canary))
