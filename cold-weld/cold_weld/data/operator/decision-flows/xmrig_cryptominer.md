# Flow: cryptominers on hosts and stolen cloud compute (XMRig and kin)
Family: XMRig-based Monero miners, the most common payload on exposed servers and in compromised cloud accounts;
attackers also provision GPU instances with leaked keys (Google Threat Intelligence Group / Mandiant, 2026: GPU
instances started through an exposed GitHub token). The same stolen keys are often used for LLMjacking.
Markers: XMRig command lines (`-o stratum+tcp://...`, `-u <wallet>`, `--donate-level`) or a config.json with a
"pools" list; connections to mining pools, often on ports such as 3333, 4444, 5555 or 14444; CPU or GPU pinned for
hours; scripts that kill rival miners and disable monitoring; persistence by cron, systemd or a container restart policy.
Fallback: playbooks/ir_cloud_compromise.md
Required sections: Summary, Evidence, Verdict, Next steps

Q1  Is a process holding most of the CPU or GPU for hours with a stratum connection, an XMRig-style command line (`-o`, `-u`, `--donate-level`), or a config.json listing mining "pools"?   source: process creation, host metrics, network flows; on a live host, the `egress` tool
    yes -> Q2    no -> Q3    missing -> Q3
Q2  Is that workload in your asset or deployment inventory (an approved job, a known image)?   source: your inventory, container manifests
    yes -> B1    no -> M1    missing -> S1
Q3  Were compute instances, GPU instances or containers created by an identity that does not normally create them, or from an unfamiliar address or region?   source: cloud audit log (CloudTrail RunInstances, GCP compute.instances.insert, Kubernetes audit)
    yes -> Q4    no -> Q5    missing -> U1
Q4  Do those new instances reach mining pools, or run at full load with no workload you know of?   source: network flows and metrics for those instances
    yes -> M2    no -> S2    missing -> S2
Q5  Did any server look up mining-pool names (names containing pool, xmr, monero, nanopool, supportxmr)?   source: DNS logs
    yes -> S2    no -> B1    missing -> U1
M1  malicious: an unapproved miner on this host.
    Next steps: [change] stop it and block the pool; [read] find how it arrived and how it persists (cron, systemd, an SSH key, a container image); [read] look for its kill-the-competition and monitoring-off scripts; [change] rotate the credentials that let it in.
M2  malicious: a stolen cloud identity is running compute.
    Next steps: [change] disable that identity's keys (disable, do not delete: keep the evidence); [read] snapshot, then [change] stop the instances; [read] list everything that identity created in every region and service; [read] check the same keys against your AI and model endpoints: miners and LLMjacking share stolen keys.
S1  suspicious: a miner-shaped workload you cannot place. Ask its owner before you stop it.
S2  suspicious: unexplained compute or pool lookups. Find the process or the identity behind them.
B1  no sign of this family. Benign twin: approved compute (rendering, ML training) also pins the CPU or GPU, but it is in the inventory and talks to known endpoints.
U1  unknown: no process, metrics or cloud audit telemetry. Name the missing source.
