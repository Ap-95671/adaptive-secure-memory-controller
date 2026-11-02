# Context-Aware Adaptive Secure Memory Controller with Transactional Page Protection and Ephemeral Mapping

**PRIVATE · Research in progress · Existing manuscript draft · Disclosure approval pending**

A reproducible Python model investigating how context-dependent page protection can coordinate cryptographic representation, mapping, nonce state and generation publication. The repository preserves the latest available hardened simulator and tests and adds a ten-seed reproduction. It does not implement or validate a physical memory controller.

## Problem and motivation

Changing protection on a live page must keep its key, frame, version and record consistent across success and failure. Selective protection can reduce modeled work relative to an always-protected baseline, while risk-driven migration can add substantial overhead. This research investigates that coordination and trade-off without assuming adaptation is always beneficial.

## Architecture and Python prototype

```mermaid
flowchart TD
    A[Request and asserted owner] --> O[Owner / availability checks]
    O --> P[Trusted sensitivity, context and heuristic risk policy]
    P --> T[Choose protection / renewal]
    T --> S[Verify old record and stage replacement generation]
    S --> N[Reserve nonce; encode; store staged record]
    N --> C[Publish coherent page generation]
    C --> R[Retire key and scrub old modeled frame]
    R --> E[Serve authorized operation]
    R --> F[Pending cleanup / bounded retry / fail-stop]
```

The boundary is serialized volatile software. Four tiers represent plaintext, AES-256-CTR confidentiality, AES-256-GCM authentication and GCM with key/frame renewal. Nonce reservation is separate from committed versions; supported failure paths distinguish unpublished versus committed state. Remapping is not ORAM; Python reference retirement is not physical key erasure. [Threat model](docs/threat-model.md) · [Existing hardening contract](docs/SECURITY_CORRECTION_DESIGN.md)

## Evidence and verification

| Item | Classification |
| --- | --- |
| Hardened Python controller and existing 77 regression methods | Implemented and verified locally |
| Original 18 sensitivity records | Reproduced exactly |
| Ten-seed sensitivity and paired content-checked experiments | Newly executed synthetic simulations |
| Existing manuscript | Actual private draft; no accepted/published paper claimed |
| Formal proof, physical controller, measured hardware costs/energy | Missing evidence; not claimed |
| Public release, final authorship and license | Pending external approval |

Tests include negative characterizations of known limitations; 77 passing tests do not mean 77 independent attacks were prevented. [Historical hardening report](docs/SECURITY_REGRESSION_REPORT.md) · [Source identity](docs/source-provenance.json)

## Experimental methodology and cost model

Each trace has 600 requests, 64 × 4096-byte pages and one spare frame. Paired policies use identical seeded requests. The sensitivity sweep changes crypto weight (3/12/36) and renewal interval (4/16/64) with all other original assumptions fixed. Full uses L3 everywhere; Static-tier preserves sensitivity tiers; Adaptive adds runtime risk evaluation and transitions. Lower protection can explain savings against Full, so this is not a security-equivalent speedup comparison. [Full methodology and exclusions](docs/methodology.md)

## Reproduced results and uncertainty

The original seed-7 sensitivity range is **19.09%–56.68% lower modeled cost than Full** across the nine tested crypto-weight/renewal configurations. This supports the approximate historical 19%–57% wording only with those conditions. It is not a universal saving, measured hardware cost or energy result.

With ten workload seeds, the corresponding configuration means span **18.90%–56.30%**. These are different summaries; configurations are not statistical replicates.

| Ten-seed workload | Static-tier mean total | Adaptive mean total | Paired added cost, mean ± sample SD | t 95% CI for added cost |
| --- | ---: | ---: | ---: | ---: |
| Ordinary-heavy | 2,340,708.8 | 2,342,508.8 | 1,800 ± 0 | [1,800, 1,800] |
| Probing | 2,378,576.0 | 2,987,560.0 | 608,984 ± 31,365.51 | [586,546.47, 631,421.53] |

All numbers are abstract cost units. Ratio-of-means Adaptive overhead is **0.07690%** benign and **25.60288%** probing; mean paired probing overhead is 25.60875% with t 95% CI [24.68403%, 26.53347%]. The benign difference is the deterministic risk-evaluation charge, not evidence of beneficial transitions. Both policies retain owner checks. Prospective stronger protection under probing costs more and does not repair past unauthenticated corruption.

![Reproduced synthetic sensitivity; ten seeds and conditional mean confidence intervals](results/reproduction-20261102/sensitivity.png)

[Per-seed CSV](results/reproduction-20261102/per_seed_sensitivity.csv) · [Summary and intervals](results/reproduction-20261102/summary.json) · [Detailed primary runs](results/reproduction-20261102/primary_runs.json) · [Environment/source manifest](results/reproduction-20261102/manifest.json)

Intervals describe variability over the specified pseudorandom synthetic traces under approximate normality, not real-world population confidence. The seed list is 7,19,41,53,67,79,97,109,127,149. No formal significance or superiority claim is made.

## Reproduction

Python 3.11 was used for this preparation; cryptography is pinned to the prior hardened run's version. No keys, cloud resources or paid APIs are needed.

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-analysis.txt
python -m unittest discover -s tests -v
python experiments/reproduce.py --output results/my-new-reproduction
```

Use a fresh output path. Simulator source is unchanged; source SHA-256 provenance is recorded. The original source repository has no commits; it was not rewritten. Manuscript, disclosure forms and original artifact folders remain preserved locally and were not copied into this repository.

## Security limitations and related work

Trusted identity/metadata and serialized execution are assumptions. No hostile-host isolation, side-channel resistance, persistent anti-rollback, concurrent atomicity, crash recovery, guaranteed physical erasure or hardware timing is established. Prior L0/L1 corruption can be freshly authenticated on escalation. Cost accounting omits several metadata/hardening expenses. [Threat model](docs/threat-model.md) · [Related-work comparison and pending PACE review](docs/related-work.md)

Tier selection, contextual protection, encryption and remapping individually have prior art. The candidate contribution is bounded coordination of policy and generation state, not an established first or new primitive.

## Contributors, manuscript and IP status

The request identifies **Abhishek Prajapati, Aayush Garg, Adarsh Dubey and Akash Rajput**. The existing final LaTeX manuscript additionally lists **Inderjeet Kaur**, in that order. The DOCX drafts also credit Dr. Inderjeet Kaur for guidance. The draft invention-disclosure form lists the four students; it is not an official inventor or filing record. These names/order and guidance statements are document evidence, not agreed paper/software authorship or disclosure consent. See [private authorship evidence](docs/authorship-evidence.md). Final attribution, order, code ownership, contribution permission and official inventor records require confirmation. `CITATION.cff` is provisional private review metadata with that limitation stated explicitly.

**Do not make this repository, source, invention details, figures or manuscript public until co-authors and institutional IP stakeholders approve the exact disclosure scope.** No such approval was found. A processed invention record does not establish a granted patent or safe public disclosure. No patent filing/grant, paper acceptance, DOI or final open-source license is claimed. [Approval tracker](docs/publication-approvals.json)
