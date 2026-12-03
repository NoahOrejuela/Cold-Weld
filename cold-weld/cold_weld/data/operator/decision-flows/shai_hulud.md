# Flow: Shai-Hulud, the self-spreading npm worm that steals secrets and republishes packages
Family: Shai-Hulud (Sep 2025) and Shai-Hulud 2.0 / "Sha1-Hulud" (Nov 2025) (Unit 42, Zscaler, Kaspersky).
Markers: an npm install whose lifecycle script runs bundle.js (v1, postinstall) or setup_bun.js then a 10 MB+
bun_environment.js (2.0, preinstall, so it also runs on build servers); TruffleHog started by an install to hunt
secrets; stolen data pushed to a new public repo (named Shai-Hulud, or described "Sha1-Hulud: The Second Coming");
a workflow (.github/workflows/discussion.yaml or shai-hulud-workflow.yml) and a self-hosted runner named SHA1HULUD;
new versions of the victim's own packages published with the worm inside. 2.0 tries to wipe the user's home
directory when it cannot steal or exfiltrate, so preserve the host before you clean it.
Fallback: playbooks/ir_supply_chain.md
Required sections: Summary, Evidence, Verdict, Next steps

Q1  Did an npm, yarn, pnpm or bun install run a lifecycle script that started bun, node on bundle.js, setup_bun.js or bun_environment.js, or trufflehog?   source: process creation with parent (EDR, auditd), CI job logs
    yes -> Q2    no -> Q3    missing -> Q3
Q2  After that install, did this host or its CI identity create a GitHub repository, add a workflow file, register a self-hosted runner (command line containing --name SHA1HULUD), or publish npm package versions?   source: GitHub audit log, npm publish history, process creation
    yes -> M1    no -> S1    missing -> S1
Q3  Does your GitHub organisation's audit log show repositories named Shai-Hulud or described "Sha1-Hulud: The Second Coming", unexpected self-hosted runners, or new discussion.yaml workflows, created by your users?   source: GitHub audit log
    yes -> M2    no -> Q4    missing -> U1
Q4  Does a lockfile or CI cache hold a package version listed as compromised in your advisory feed?   source: package-lock.json, yarn.lock, pnpm-lock.yaml against your indicator list
    yes -> S2    no -> B1    missing -> U1
M1  malicious: the worm ran here and used this host's tokens to spread.
    Next steps: [read] image or snapshot the host first (2.0 may wipe the home directory); [change] revoke every npm, GitHub and cloud token reachable from the host or runner together; [change] remove the rogue runner, workflow and exfiltration repository; [read] list every package version your accounts published in the window and deprecate the infected ones; [read] check where the stolen secrets were used since.
M2  malicious: an account in your organisation was used by the worm, from a machine you have not found yet. Next steps: [read] find which token and host made those changes; [change] revoke that account's tokens; then walk Q1 on that host.
S1  suspicious: a known worm stage ran but nothing was pushed or published from here. Treat every secret on the host as exposed and rotate it; check the package's version history.
S2  suspicious: a compromised version is pinned. Find every machine and pipeline that installed it, and walk Q1 there.
B1  no sign of this family. Benign twin: security teams run TruffleHog on purpose, and developers install Bun; the difference is that an install script started it, and what was pushed afterwards.
U1  unknown: no process telemetry for installs and no GitHub audit log. Name the missing source.
