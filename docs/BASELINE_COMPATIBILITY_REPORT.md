# Baseline compatibility

The fresh final 12 runs use unchanged two conditions × three seeds (7, 19, 41) × Static-tier/Adaptive policies. Each run executes the same 600-request trace on 64 pages of 4096 bytes, capacity 65, rotation interval 16 and cooldown 8. Costs, sensitivity distributions, workload generator and thresholds are unchanged. Every read and final page content is checked against the existing independent oracle.

All twelve complete run dictionaries equal the original validated snapshot, including setup/request/total costs, component counts, policy transitions, occupancy, key counts, trace hashes, migration details and content-oracle outcomes. All twelve detailed request/event logs also equal the originals. Paired analysis structures are equal. No cost or policy-output difference occurred on the original fault-free workloads. This is compatibility, not a performance improvement.

| Condition | Static-tier mean total | Adaptive mean total | Mean paired difference |
|---|---:|---:|---:|
| ordinary_heavy | 2,344,642.67 | 2,346,442.67 | 1,800 |
| probing | 2,387,109.33 | 3,012,021.33 | 624,912 |

Evidence: CORRECTED_STATIC_VS_ADAPTIVE_RESULTS.json/.csv, corrected_final/experimental_results/, reproducibility/paired_comparison.json. JSON and CSV are copied from fresh generator output without changing measurements. The complete original dataset remains in its original location and historical_evidence/. Intermediate corrected_run evidence is also retained, although corrected_final is authoritative for final source hashes.

Historical non-timing checks: 45 canonical rows exactly equal, 18 sensitivity rows exactly equal, 54 extended rows equal excluding observed_runtime_ms, 12 paired harness/legacy summaries equal, attack and security-trace JSON equal. Source secure_ram/experiments.py is byte-identical. Corrected CSV values independently reconcile to JSON weighted sums and setup+request totals.

Differences outside the unchanged run records: execution timestamp/command/source hashes identify this run, and new security-only tests/instrumentation/report files are added. The exact environment diff is in paired_comparison.json. Runtime is not interpreted as a speedup. Security exception behavior intentionally differs: nonce gaps, restoration/scrub work, ABORTED resource handling, structured commit outcomes, global pending-cleanup blocking and a bounded retry API.

The historical weights do not price high-water maintenance, dictionary scans, old-record references, cleanup jobs, security counters or extra Python execution. hardening_summary reports 8 abstract bytes per live committed nonce plus 8 per registry high-water mark; actual Python objects and pending/transient state cost more. Legacy metadata estimates remain historical estimates, not complete hardened-memory measurements. Failure paths can add real modeled encryption, memory scrub/restore and key charges. No hardware performance claim follows from unchanged abstract costs.
