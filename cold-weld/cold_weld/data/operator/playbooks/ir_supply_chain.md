# IR: supply-chain compromise (packages, agent skills, MCP servers, extensions)
Required sections: Summary, Evidence, Blast radius, Containment, Eradication, Recovery, Handover
Can also be the fallback for a stalled decision flow: start from the evidence already gathered and say where the flow stopped.

Use when something your people or pipelines installed turned out to be hostile: an npm or PyPI package, an agent
skill, an MCP server, a browser or IDE extension, a container image. The attacker's code ran with whatever the
installer could reach, so the question is less "which host" than "which secrets, and where else did it go".

1. Evidence: name the component, the bad versions and the install time. Find what ran (install scripts, process
   creation under the package manager or agent) and what it touched: token files, environment variables, keychains.
2. Blast radius: every place that installed it: developer machines, CI runners and their caches, container images,
   agent skill folders. Then every secret those places could reach at install time; CI runners often hold the most.
   Then everything those secrets could change: packages you publish, repositories, cloud accounts.
3. Preserve: snapshot or image before cleaning. Some families destroy data when they lose access
   (Shai-Hulud 2.0 tries to wipe the user's home directory).
4. Contain: revoke the exposed tokens and keys TOGETHER (a stealer reuses whatever you leave); freeze publishing
   from your accounts; block the bad versions in your registry proxy; remove rogue workflows, self-hosted runners
   and repositories; remove the skill, server or extension from every agent and machine that has it.
5. Eradicate: purge package caches and rebuild images from pinned, known-good versions; reinstall machines where
   the code ran with admin or root; check the persistence the family is known for.
6. Recover: re-enable publishing with two-factor or trusted publishing; pin versions and review updates before
   they land (Cold Weld pins its own plugins to a commit for this reason); deprecate any infected versions you published.
7. Handover: confirmed vs suspected installs, secrets rotated vs still to rotate, packages you published in the
   window, and the outside parties to notify (the registry, downstream users).
Containment and eradication are change/probe actions: approval-gated by the temperament. Recommend when not allowed.
