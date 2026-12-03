# Guessing what breached the environment

Goal: a careful hypothesis about whether an AI agent was involved and which framework, from evidence you can see.
Read attacker_frameworks.md for the signatures. Name a framework only when real evidence points to it.

1. Agent or person? Count the behavioural tells (command timing, volume, "===" headers, reasoning comments in
   scripts, markdown state files). One tell is noise; several together raise the chance of an agent. Run `tempo`
   on the command log: it measures the timing and counts the written tells, and tells a script's speed apart.
2. Rule out yourself. Was this an in-scope Cold Weld or authorised red-team action? Check the beacon log and the
   engagement scope before calling anything hostile. Your own probes look agentic.
3. Match carefully. Line up what you actually observed against the named-framework tells. A single shared trait is
   not attribution; say "consistent with X" and give the evidence, never "it was X" without it.
4. State confidence (see confidence.md) and the one check that would raise it (a hash, a config label, a PAT name,
   the source IP being internal).
5. Never invent indicators to fit a framework. If the evidence is thin, say "unattributed; agentic involvement
   possible" and list what you would collect next.
