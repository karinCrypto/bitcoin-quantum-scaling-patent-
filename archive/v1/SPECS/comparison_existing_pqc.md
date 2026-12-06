# Comparison to Existing PQC Proposals
Existing PQC Options vs QRMVL

## SPHINCS+
- Statistically secure hash-based scheme
- Large signatures (~3.4–8 KB)
- Deep Merkle paths

## LMS/HSS

- Simpler hash-based scheme
- Smaller per-operation footprint
- Stateful complexities

## ML-DSA / Lattice

- Smaller signatures
- New algebraic assumptions
- Harder to integrate with Bitcoin UTXO semantics

## QRMVL Benefits

- Modular: adaptive tiers
- Soft-fork compatible
- Hybrid signature size reduction
- Verification cost improvements via LHT
