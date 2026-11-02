# Security correction design — contract recorded before production edits

17 October 2026, Asia/Kolkata. Source: ../research_validation_2026_10/implementation, verified complete copy in reproducibility/copy_identity.json. Historical findings retained under historical_evidence/. No manuscript changes.

## Scope and assumptions

Serialized, volatile Python controller; trusted controller, Page objects, key registry, monotonic allocator and nonce high-water marks. Supported faults are synchronous Exception failures before/after the specified method and dictionary assignment boundaries, with reliable read-back of trusted dictionaries. No concurrency, cancellation, process crash, arbitrary trusted-memory corruption, durable recovery, or persistent anti-rollback is established. Fresh random 256-bit keys have negligible collision probability, not proven uniqueness. Python reference dropping and registry status changes are logical retirement, never physical erasure.

## A: nonce consumption and write publication

Defect: committed version doubles as nonce and is reused after completed encryption followed by failed storage. It affects CTR as well as GCM. Add a per-key monotonic nonce high-water mark, initially -1, and a separate committed Page nonce sequence. _encode reserves the next sequence BEFORE calling crypto and never rolls it back. Allocation consumes sequence 0; migration/rotation creates a fresh key and consumes 0. Successful write version increments exactly once; failed attempts burn nonce sequence independently of version. A failure before _encode reserves nothing; a failure after reservation may consume a nonce even without completed encryption. Audit reservations, crypto calls started/completed, write attempts/retries/aborts/commits separately from historical accounting.

Nonce is a 96-bit encoding of a bounded 64-bit sequence. CTR appends 32 zero counter bits and page length is bounded below 2^32 AES blocks; GCM is also constrained to its single-invocation length limit. Version/epoch/pid overflow rejects before publication. Nonce exhaustion rejects before crypto and preserves committed state; explicit fresh-key migration may renew the generation. This integer bound is not a quantified safe GCM lifetime or forgery budget.

Writes retain old immutable raw bytes until publication. If metadata still identifies old Page after a fault, restore those exact bytes and rethrow (no new version committed; later retry uses a new reservation). If metadata identifies new Page and record matches, report COMMITTED explicitly; never roll it back. If neither identity matches, or trusted read-back fails, fail-stop with UNKNOWN outcome. Failed restoration is fail-stop with NOT_PUBLISHED outcome and chained errors. Normal success preserves historical write/version behavior.

The nonce obligations are consistent with [cryptography AESGCM](https://cryptography.io/en/stable/hazmat/primitives/aead/) and [NIST SP 800-38A CTR](https://csrc.nist.gov/pubs/sp/800/38/a/final): unique GCM nonces per key and nonoverlapping CTR counter blocks. Source review on 17 October 2026. Tests check completed encryption inputs directly, not only final readability.

## B: preparation ownership

Migration/allocation own their destination and all registry IDs created since a captured monotonic key-ID boundary, even when a key generator raises after registry insertion before returning the ID. Before publication, scrub any staged record and mark every owned key ABORTED, clear staged Page reference, preserve original key/frame. Attempt key cleanup even if scrubbing fails. Any cleanup error causes global fail-stop and a structured NOT_PUBLISHED exception containing both the primary and cleanup failures. Failed scrubbing cannot guarantee absence of raw residual bytes: fail-stop prevents controller reuse/access but cannot retroactively erase an adversary's DRAM view.

## C: publication and cleanup

Read back the mapping after exceptions. Distinguish NOT_PUBLISHED, COMMITTED, UNKNOWN, COMMITTED_CLEANUP_PENDING and completed cleanup. No automatic rollback of a published generation. Pending retirement owns old frame/key; registry marks old key RETIRE_PENDING and the entire controller blocks ordinary API access and allocation/reuse. A supervisor may invoke retry_cleanup, at most three attempts. Success scrubs frame, retires old key, clears old Page key reference, completes accounting once and unblocks the controller. Repeated cleanup failure exhausts the budget and fail-stops. Unknown publication is terminal; no cleanup guessed from uncertain identity. Fail-stop is an availability cost and does not make residual physical bytes inaccessible. Normal cleanup remains immediate.

## Compatibility and boundaries

Costs, workload generation, sizes/distributions, seeds and policy thresholds remain unchanged. Additional Python state/work is reported separately; the old abstract cost model does not price it. Old metadata byte estimates remain historical estimates, with explicit hardening-state reporting alongside them. Failure attempts may legitimately add crypto, memory or key charges. Full regression plus before/after fault evidence and 12 fresh paired-policy runs will test this contract. Earlier negative controls (pre-promotion unauthenticated corruption, trusted-state rollback) remain negative. Release/expiry exception recovery is outside this bounded change.
