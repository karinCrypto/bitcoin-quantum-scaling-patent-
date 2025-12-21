# UTXO-Level PQC Signature Range Limiting
UTXO-level PQC Signature Parameter Limiting

## Background
Blockstream’s SPHINCS+ analysis shows that reducing signature range (e.g., from
2^64 to 2^40) can shrink size. QRMVL extends this idea using Bitcoin’s UTXO model.

## Proposal

Associate a PQC signature range with each UTXO class:

| UTXO Class | Signature Range |
|------------|----------------|
| Hot wallet | 2^20 |
| Exchange UTXO | 2^40 |
| Cold vault | 2^60 |

## Benefits

- Smaller signature sizes for most outputs
- Security parameters tailored per use case
- Avoid one-size-fits-all PQC limits
