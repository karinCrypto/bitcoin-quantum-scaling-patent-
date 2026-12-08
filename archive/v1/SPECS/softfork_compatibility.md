# Soft-Fork Compatibility Specification for QRMVL

## 1. Overview
QRMVL introduces new quantum-secure signature modes while preserving full backward compatibility with existing Bitcoin consensus rules. This document describes how witness versioning, Taproot annex fields, and mempool policy updates enable deployment without a hard fork.

---

## 2. Witness Version Extensions
QRMVL uses Taproot’s versioned witness structure:

- **v1** — Existing Schnorr validation
- **v2** — PQC-only hash-based validation
- **v3** — Hybrid Schnorr + PQC validation mode

Legacy nodes interpret v2/v3 outputs as:
> “anyone-can-spend but requiring a valid signature”

Upgraded nodes enforce PQC logic during script evaluation.

---

## 3. Taproot Annex Integration
The Taproot annex field (BIP342) is extended to store:

- Stateful signature index position
- LHT verification metadata
- Version-specific PQC parameters

Legacy nodes ignore annex data as required by BIP342.

---

## 4. Script and Policy Changes
No new opcodes are introduced.

Mempool policy changes include:

- Validation of PQC index non-reuse
- Size limits for P2PQS signatures
- Fee adjustments for large witness data

These are *policy updates*, not consensus changes.

---

## 5. Activation Path
QRMVL supports a standard soft-fork activation mechanism:

- BIP8 or BIP9 signaling
- Taproot-style miner signaling
- User-activated soft fork (UASF) fallback

---

## 6. Legacy Node Behavior
Legacy nodes:

- Accept blocks containing v2/v3 outputs
- Relay transactions following standard size rules
- Remain fully secure under Schnorr-only validation

Thus QRMVL is fully backward compatible.

---

## 7. Conclusion
QRMVL requires **no changes** to Bitcoin’s consensus rules.  
All changes occur in the **witness**, **annex**, and **policy layers**, enabling a smooth, conservative, Bitcoin-aligned upgrade path.
