# Hybrid PQC Model — Stateful + Stateless
Stateful + Stateless Hybrid PQC Architecture

## Overview
QRMVL proposes separating PQC signature roles:

1. **Stateful hash-based signatures** for UTXO level spends
2. **Stateless SPHINCS+ signatures** for hierarchical identity keys

## Motivation

Stateful hash-based signatures (e.g., LMS/XMSS) are smaller, but require index
management. Bitcoin’s UTXO model naturally maps to a “one-time spend” property,
making stateful usage safe if properly abstracted.

Stateless SPHINCS+ is suitable for HD wallet derivation where state is difficult
to manage.

## Benefits

- ~30–48% reduction in average signature size
- Zero key-reuse risk
- Preservation of wallet UX
