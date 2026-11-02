# Research implications after hardening

The corrections materially strengthen the implementation evidence for safe serialized adaptive transitions: the demonstrated retry nonce reuse and six ordinary prepublication resource leaks no longer occur in the tested fault paths. Postpublication cleanup has an explicit outcome and bounded recovery/fail-stop contract. These are implementation and validation improvements, not proof of the full architecture.

The scientific comparison is unchanged. Static sensitivity tiers still explain the benign Full-relative modeled cost saving; Adaptive adds prospective authenticated protection under denied probes at extra modeled cost. Both policies already enforce the same ownership rule. No cost advantage over Static-tier, hardware speedup, stronger causal population inference or definitive novelty claim is justified by this correction. Twelve new runs reproduce the original run dictionaries and request/event logs.

Added trusted nonce state and cleanup ownership make the mechanism more credible under the specified synchronous failures. They also introduce unpriced bookkeeping, possible nonce gaps, explicit committed errors and availability loss during cleanup. A failed scrub may leave raw bytes, and logical key retirement is not physical erasure. The correction does not repair pre-promotion corruption in L0/L1, does not authenticate the operating system/caller identity, and does not prevent rollback of trusted state.

## Final evaluation A–H

A. Yes for tested CTR L1 and GCM L2/L3 allocation/write/migration/rotation and injected exception paths: direct input-pair observations show no reused completed key/nonce pair. Full trusted-state rollback remains outside this guarantee.

B. Yes for supported prepublication failures when cleanup operations succeed, including generator registry side effects before ID return. Cleanup failures are explicit fail-stop boundaries; zeroed frames/retired keys are not claimed when their cleanup itself fails.

C. The new generation remains published. COMMITTED_CLEANUP_PENDING retains old-resource ownership, blocks ordinary access/reuse, and permits three supervisor retries. Successful retry scrubs/retires and unblocks; exhaustion stops the controller. No automatic rollback. Residual raw bytes remain observable until scrub succeeds.

D. Tests establish known-content generation coherence, authenticated replay/tamper rejection against current trusted metadata, ownership enforcement, nonce uniqueness in finite supported traces, resource cleanup and bounded recovery/fail-stop behavior. Cryptographic proof, durable anti-rollback, arbitrary exception recovery, physical erasure, concurrent atomicity and crash/power recovery remain unverified.

E. Yes: twelve complete run records and detail logs match the original snapshot; 117 historical non-timing rows and legacy security comparisons match.

F. Added volatile trusted state, Python bookkeeping, exception-path restoration/scrubbing and conservative availability restrictions. Historical cost weights do not price all added work. No modeled cost difference occurred on fault-free benchmark traces.

G. It materially strengthens the bounded implementation claim about transactional page protection, while leaving the policy trade-off, hardware validation gap and novelty uncertainty unchanged.

H. All pre-existing files are checked by before/after SHA-256 manifests, including the original repository, validation evidence, manuscript and audit files. See REPRODUCIBILITY_AND_PRESERVATION_REPORT.md and the final preservation check for the verified result. No manuscript revision was performed.
