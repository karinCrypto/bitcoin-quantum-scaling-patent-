# QRMVL: Bounded-State Hash-Based Signatures for Bitcoin

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Status: research draft v2](https://img.shields.io/badge/Status-Research%20draft%20v2-orange.svg)](#status)

**Author:** Eunji (Karin) Lee, Trillion Volt (Seoul, South Korea)

QRMVL studies how Bitcoin could use **stateful** hash-based signatures (LMS), which are much smaller than the stateless standard SLH-DSA, without the one-time-key reuse that makes stateful schemes dangerous.

## In one paragraph

Each output commits to a two-leaf script tree: a small LMS tree (32 one-time keys) for ordinary spends, and an SLH-DSA leaf as a stateless fallback. Four wallet rules (reserve before signing, never re-sign, a fresh one-time key for every signature, stateless-only after any restore from backup) ensure that no one-time key ever signs two digests. The first two follow the state-reservation guidance of McGrew et al. (2016) and RFC 10033. Under stated assumptions, output unforgeability then reduces to the security of LMS, SLH-DSA and the collision resistance of SHA-256. With the default parameters a post-quantum input costs **408 vB**, about **5× less than an SLH-DSA-128s input** (2,023 vB) and 7.1× a Schnorr input today.

## Key numbers

All figures come from [`analysis/qrmvl_numbers.py`](analysis/qrmvl_numbers.py); full output in [`analysis/results.md`](analysis/results.md).

| Spend path | Signature (B) | Input vsize (vB) | Inputs per block (max) | Verify, upper bound (hash calls) |
|---|---:|---:|---:|---:|
| Schnorr key path (today) | 64 | 57.5 | 17,391 | – |
| **LMS-SHA256/192-H5-W4 (default)** | **1,380** | **408.3** | **2,449** | **758** |
| LMS-SHA256/192-H5-W8 (compact) | 780 | 258.3 | 3,872 | 6,383 |
| SLH-DSA-SHA2-128s (fallback) | 7,856 | 2,023.3 | 494 | 3,831 |

**Why the state rules matter:** if one LM-OTS key signs two messages, the median cost of forging drops from at least 2^128 to between about 2^27 and 2^61 hash evaluations, depending on parameters (§3b of the results).

## Repository

```
paper/qrmvl_v2.tex, .pdf            v2 paper (IEEEtran LaTeX source and compiled PDF)
SPECS/01-output-and-parameters.md   output structure, opcodes, parameter tiers
SPECS/02-wallet-state-discipline.md wallet rules S1–S4 and assumptions
analysis/lms_ref.py                 reference LMS / LM-OTS (RFC 8554, SP 800-208)
analysis/test_lms_ref.py            tests, incl. RFC 8554 Test Case 2 known answers
analysis/test_numbers.py            checks the analysis (forgery DP vs exhaustive enumeration)
analysis/qrmvl_numbers.py           generates every number in the paper
analysis/results.md                 generated output
archive/v1/                         superseded v1 draft and its errata
```

## Reproduce

Python 3.10+ with no third-party packages:

```bash
python -m unittest analysis/test_lms_ref.py analysis/test_numbers.py   # ~3 s
python analysis/qrmvl_numbers.py > analysis/results.md   # ~20 s, deterministic
```

The compiled paper is [`paper/qrmvl_v2.pdf`](paper/qrmvl_v2.pdf). To rebuild it, compile `paper/qrmvl_v2.tex` with Tectonic (`tectonic -X compile paper/qrmvl_v2.tex`) or on Overleaf; it uses the IEEEtran class and the newtx fonts.

## Status

- Research draft. Nothing here is deployable until a soft fork defines LMS and SLH-DSA verification opcodes on BIP 360 (P2MR) outputs and lifts the 520-byte stack-element limit for their signatures.
- The reference implementation is for measurement only: not constant-time, state kept in memory. **Do not use it for real funds.**
- Version 1 (February 2026) contained errors in its core argument and figures. It is kept in [`archive/v1/`](archive/v1/) with a list of corrections.

## Related work

- BIP 360 — Pay-to-Merkle-Root (P2MR), an output type without a key-path spend.
- M. Kudinov, J. Nick, *Hash-based Signature Schemes for Bitcoin*, IACR ePrint 2025/2203.
- RFC 8554 (LMS), NIST SP 800-208 (stateful HBS), FIPS 205 (SLH-DSA), RFC 10033 (HBS state and backup management).

## License

Apache License 2.0, see [LICENSE](LICENSE).
