# QRMVL v1 (February 2026) — superseded

This folder keeps the first draft of QRMVL for the record. **Do not rely on it.** It is replaced by the v2 paper in [`paper/`](../../paper/) and the reproducible analysis in [`analysis/`](../../analysis/).

## Known errors in v1

| v1 claim | Correction |
|---|---|
| Deriving the LMS index from the spent outpoint, `H(txid ‖ vout ‖ …) mod 2^h`, removes the state problem. | An RBF replacement spends the same outpoint, so it re-signs with the same one-time key. Indices also collide by the birthday bound. One reuse lowers the median forgery cost to about 2^27–2^61 hash evaluations. See v2 §IV. |
| Index collision probability ≤ q²/2^(257−h). | The per-pair probability is 2^−h. With h = 20 and 1,000 UTXOs on one key it is 38%. |
| RBF is safe because the replacement has a different txid. | The index comes from the *spent* outpoint, which the replacement shares. |
| 0.011 BTC fee for a 4.2 KB signature at 10 sat/vB. | The signature adds about 1,051 vB, i.e. about 10,510 sat (0.000105 BTC); the whole input is about 1,092 vB. |
| Probability that a 40% attacker catches up from 6 blocks behind, (0.4/0.6)^6 ≈ 0.088%. | 8.8%. |
| 2,500 SLH-DSA transactions per block. | Exceeds the 4,000,000 WU limit; at most 494 SLH-DSA-128s inputs fit. |
| LHT / vectorized Merkle verification: 45–65% faster (README), 8.3× on GPU (benchmarks), 35–42% of the Merkle part (paper). | Not measured; the single-path Merkle verification is sequential and is at most about 1.5% of LMS verification work (6 of ~400 hash calls). Withdrawn. |
| "No consensus changes", "anyone-can-spend but requiring a valid signature". | New signature opcodes are a soft fork, i.e. a consensus change enforced by upgraded nodes. |
| PQC opt-in on Taproot / witness-versioned outputs, without addressing the elliptic-curve key path. | Any output with an elliptic-curve key path is exposed to Shor's algorithm. A key-path-less output type (BIP 360, P2MR) is needed. |
| `benchmarks/qrmvl_performance.md` reports measured speedups. | The harness there calls an undefined `simulate_parallel_hashing`; the figures were not measured. |
