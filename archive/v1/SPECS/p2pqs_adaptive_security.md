
# Adaptive P2PQS Address Family
Adaptive Security Tier Address Family

## Purpose

Bitcoin users and devices require varying security guarantees based on their
operational risk profile. QRMVL defines a family of Post-Quantum Secure (P2PQS)
addresses with increasing security tiers.

## Security Tiers

| Tier | Description | Use Case |
|------|-------------|----------|
| P2PQS-128 | Lightweight, minimal PQC | IoT, mobile, micro-payments |
| P2PQS-192 | Mid-range PQC | Standard wallets |
| P2PQS-256 | High security PQC | Institutional cold storage |

## Rationale

Tiered PQC allows:
- selective adoption without forcing all users into large signatures
- fee cost alignment with actual security needs
- natural mapping to device capabilities
