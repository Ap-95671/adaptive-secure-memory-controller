# Reproducibility and preservation

Execution date: 17 October 2026, Asia/Kolkata. Final experiment timestamp (UTC): 2026-10-17T08:38:11.408542+00:00. Python: 3.12.14 (main, Aug 25 2026, 13:50:33) [Clang 22.1.3 ]. Executable: `/Users/abhishekprajapati/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/bin/python3`. cryptography 50.0.2; OpenSSL 4.0.3 29 Sep 2026; macOS-27.0.1-arm64-arm-64bit. No dependency installation or hardware/HDL measurement. Exact commands and log names: [COMMANDS.md](reproducibility/COMMANDS.md).

## Controlled source identity

Copied the exact available `research_validation_2026_10/implementation/` into `research_validation_2026_10_hardening/implementation/`, including all 621 files, Git metadata, archived ZIPs and untracked evidence. Before-edit SHA-256 equality is recorded in copy_identity.json. All source hashes match the historical final source manifest. Three copied files changed and two were added; exact hashes and AST scope are recorded in final_identity_checks.json, source_change_scope.json and source_changes.patch. experiments.py and tests/test_controller.py remain byte-identical; all copied results/manuscript/figure assets remain unchanged.

One identity diagnostic initially failed: historical experiment-time environment.json contains the earlier test_controller.py hash. Its actual hash matches source_manifest_final.json, and the historical regression report explicitly describes strengthening that test after the earlier primary experiment. This known test-only provenance difference is recorded in identity_check_diagnostic.log; no historical substitute was used. The final hardened experiment source hashes all match the delivered implementation and tests.

The eight required historical report/JSON paths were located explicitly and hashed in final_identity_checks.json. Original report copies and both original JSON/CSV datasets remain in historical_evidence/. Negative findings, development logs, the intentional original-rejection failures and both intermediate/final corrected datasets are retained.

## Verified preservation

Before and after manifests match for all pre-existing files:

| Protected input | Files verified | Result |
|---|---:|---|
| Documents/ChatGPT/patent, excluding the newly created hardening directory | 881 | unchanged; no additions/removals |
| Original /Users/abhishekprajapati/Desktop/patent repository | 619 | unchanged; no additions/removals |
| Original external Adaptive_secure_Ram.pdf manuscript | 1 | SHA-256 unchanged |

`original_manifest_before.json`, `original_manifest_after.json`, `preservation_check.json`, `copy_identity.json` and `implementation_manifest_after.json` are in reproducibility/. These include ordinary files, Git files, cached/OS files and existing evidence under the protected roots. No manuscript text, title, authors, affiliations or references were edited. Hash equality verifies bytes; no claim about filesystem access timestamps is made.

## Executed validation

77 final regression methods pass with zero failures/errors/skips/expected failures. Original positive security tests fail with 33 assertion failures and zero errors as expected. Corrected direct write probes: 21/21 finish with a valid retry, zero observed nonce reuse; original probes show 11 reuse scenarios. Eighteen allocation cases, fourteen historical migration stages and all sixteen migration level pairs are exercised. Additional negative controls remain explicitly negative.

Final primary experiments: 12 fresh runs, six shared traces, 600 operations each. All original run fields and detailed observations match. Historical compatibility: 117 non-timing performance rows, twelve harness/legacy comparisons, attack and security JSON. JSON/CSV cost reconciliation and source identity assertions pass. Intermediate corrected_run was generated before final refinements and is retained; corrected_final and the top-level CORRECTED files are authoritative final evidence. No old output was edited to obtain equality.

The corrected experiment JSON/CSV are exact copies of fresh generator output. Original raw traces do not expose key material; key equality is evaluated in process. Exception traces can include source snippets and synthetic test payloads, but no serialized secret keys. Runtime/ciphertext equality is neither required nor interpreted as a performance result.

## Limits and reproduction

No cryptographic proof, hardware speedup, secure physical erasure, complete transaction recovery, concurrent atomicity or persistent anti-rollback is established. Fail-stop still permits an external raw-memory observer to see residual data after failed scrub. Volatile nonce state and dictionary ownership require the trusted serialized assumptions in SECURITY_CORRECTION_DESIGN.md.

Use a new output directory for every independent experiment or probe. Both executable evidence modules reject overwriting existing primary results. The fixed-name archival report/recorder scripts describe their output paths in COMMANDS.md; do not use them to overwrite this evidence when reproducing elsewhere. `deliverable_manifest.json` inventories the final delivered files except itself; the recursive manifest cannot hash itself.
