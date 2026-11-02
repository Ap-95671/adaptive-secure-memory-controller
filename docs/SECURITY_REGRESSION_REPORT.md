# Security regression report

Final complete suite: 77 tests, zero failures/errors, zero skips, zero expected failures. Log: reproducibility/final_tests.log; machine summary: reproducibility/test_summary.json. The original controlled copy first passed 59 tests. After the first correction 59 passed; expanded development runs passed 72 and 76; final suite passes 77. All logs are retained.

New positive assertions executed against the exact original controller: two test methods reject it with 33 subtest assertion failures, zero test errors (original_rejection_tests_final.log). This intentional nonzero run demonstrates regression sensitivity; it is not suppressed or counted as a hardened-suite failure. An earlier original-rejection diagnostic also encountered missing new-audit-API errors; that log is retained. The final legacy-observation test removes that harness mismatch and fails on security assertions alone.

| Coverage | Executed assertion/evidence |
|---|---|
| GCM L2/L3 and CTR L1 failed writes | 21 scenarios, three failures plus final write, direct completed key/nonce uniqueness and exact old bytes/version preservation |
| Allocation | 18 scenarios; unpublished data/key cleanup, or explicit committed outcome with page ID |
| Migration faults | 14 historical stages, six corrected leak cases, three pending-cleanup cases followed by successful cleanup |
| Repeated migration | All 16 level pairs, three failures then retry; original generation, destination scrub, reserve and final tier |
| Fail-stop | Failed restore/scrub/key cleanup; uncertain identity/read-back; committed write accounting; bounded cleanup exhaustion |
| Key/nonce lifecycle | Allocation, writes, constructor/reservation-store faults, renewal, L3 rotation after failed write, counter/epoch/pid bounds |
| Existing security | Authenticated tamper/replay/cross-page rejection, full-overwrite verification, ownership denial, release/expiry normal paths |
| Policy and workload | Original Normal/Full/Static-tier/Adaptive behavior; trace equivalence and risk boundaries |
| Negative characterization | L0/L1 corruption before promotion still accepted; old trusted state still rolls back; full high-water rollback still permits nonce reuse; failed scrub leaves raw bytes |

Full supported-fault assertions compare generation identities, trusted metadata, known plaintext, frame bytes, lifecycle states, encryption inputs and counters. Read success alone is never treated as nonce safety. Unit-test methods use subtests; 77 is not the number of fault injections or independent statistical trials. Negative-characterization methods are included in the test count, but their observed behaviors remain failed stronger security properties.

Raw exception evidence: before_extended/write_matrix.json, before_migration_traces.json, final_extended/write_matrix.json and exception_contract_traces.json under security_tests/. Matrices retain expected injected exceptions. No expectedFailure decorators, skipped security checks, or altered measurements hide a defect.

The tests establish bounded serialized behavior only. They do not establish a cryptographic proof, general crash consistency, concurrent atomicity, power-failure recovery, persistent anti-rollback, physical key erasure, or complete recovery after arbitrary cleanup failure. Release/expiry fault recovery and quantitative GCM key-usage budgets remain unverified.
