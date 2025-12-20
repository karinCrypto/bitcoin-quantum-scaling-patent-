# QRMVL: Quantum-Resilient Modular Value Layer for Bitcoin

**Author:** Karin Lee ([karin.blockdev@gmail.com](mailto:karin.blockdev@gmail.com)) </br>
**Status:** Work-in-Progress (Draft Proposal)</br>
**License:** MIT

QRMVL is a modular, soft-fork compatible upgrade path for Bitcoin, designed to provide long-term resilience against quantum computing threats. By leveraging Taproot's extensibility and a hybrid signature architecture, QRMVL balances security, efficiency, and backward compatibility.

## 🚀 Key Features
- **Witness v2+ Integration:** Seamless opt-in PQC migration without consensus breaks.
- **Hybrid Signature Model:** Optimized use of Stateful (LMS/XMSS) for UTXO spending and Stateless (SPHINCS+) for master/HD keys.
- **LHT (Linear Hash Tree) Optimization:** Parallelized verification achieving ~45-65% reduction in critical-path latency.
- **Adaptive P2PQS Tiers:** User-selectable security levels (128, 192, 256-bit) to manage fee overhead.

## 🛠 Technical Overview
The QRMVL architecture splits responsibilities across the Bitcoin layer to minimize signature bloat while maintaining strict one-time-use semantics for stateful schemes.

### Performance Benchmarks (Draft)
- **Verification Speed:** ~1.2ms (LHT-optimized SPHINCS+ 128)
- **Signature Size Reduction:** ~35% compared to standard stateless implementations.

## 📄 Documentation
- [Full Whitepaper (PDF)](./docs/whitepaper_draft.pdf)
- [BIP Draft Specification](./docs/bip_specification.md)

---
© 2024 Karin Lee. All rights reserved.
