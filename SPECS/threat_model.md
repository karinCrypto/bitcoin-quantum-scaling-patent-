# Threat Model for QRMVL (Quantum-Resilient Modular Value Layer)

## 1. Overview
QRMVL provides a long-term migration path to post-quantum security. This document outlines adversarial models, assumptions, and security boundaries relevant to the architecture.

---

## 2. Adversary Classes

### 2.1 Classical Adversary
Capabilities:
- Hash collision/preimage attacks
- Network-level DoS
- Script malleability exploitation
- Fee starvation attacks

QRMVL remains as secure as Bitcoin’s existing hash-based assumptions.

---

### 2.2 Quantum Adversary
Capabilities:
- Shor’s algorithm (ECDSA/Schnorr break)
- Grover’s algorithm (quadratic hash speedup)
- Large-scale quantum side-channel exploitation

QRMVL directly mitigates these through:
- Hash-based PQ signatures
- Strong preimage resistance
- Stateless and stateful layered signature logic

---

## 3. Risk Categories

### 3.1 Private Key Compromise
Mitigated by:
- Stateless SPHINCS+ for identity/HD keys
- Single-use stateful signatures aligned with UTXO semantics

### 3.2 Signature Reuse (Stateful PQ Failure)
Mitigated by:
- Index-embedding in Taproot annex
- Mempool policy validation
- Hardware wallet enforcement

---

### 3.3 Large Signature DoS (Witness Bloat)
QRMVL reduces signature size overhead using:
- Hybrid signature structure
- LHT accelerated validation
- Adaptive P2PQS tiers

---

### 3.4 Consensus Safety
QRMVL makes **no changes** to:
- script semantics
- opcodes
- hashing primitives
- consensus rules

Thus adversarial consensus-splits are out of scope.

---

## 4. Trusted Computing Base (TCB)
QRMVL trusts:
- Standard hash functions
- Deterministic annex parsing
- Wallet-side index management

Everything else is adversarial.

---

## 5. Out-of-Scope Items
- Network-layer eclipse attacks  
- Miner-level censorship  
- Hardware wallet supply-chain compromise  
- Non-witness malleability attacks  

These are Bitcoin-wide issues, not QRMVL-specific.

---

## 6. Conclusion
The QRMVL threat model ensures:
- Quantum robustness  
- Stateful signature safety  
- Backward-compatible enforcement  
- Predictable security boundaries  

This model aligns with conservative Bitcoin engineering standards.
