# Aggregated SPHINCS Trees (AST)
Aggregated SPHINCS Trees (AST) — Multisig Alternative
## Problem

MPC-based multi-party PQC signatures are computationally heavy and often 
require trusted dealers. Such designs are challenging to integrate in Bitcoin.

## Solution

**Aggregated SPHINCS Trees (AST)** compress multiple PQC signatures into a
single aggregated Merkle proof.

### Key Ideas

- Combine multiple leaves into a single Merkle structure
- Single proof path verifies N signatures
- Avoids heavy MPC protocols

## Advantages

- No trusted dealer required
- Compatible with Bitcoin Script
- Reduces on-chain witness size for multi-party spends
