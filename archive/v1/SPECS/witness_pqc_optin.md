# Witness PQC Opt-In (Taproot Extension)
Witness Version Tag PQC Opt-In

## Overview
Taproot witness versioning (BIP 341/342) provides an extensible mechanism to
introduce new signature logic without consensus break.

## Proposed Versions

- **v1**: Schnorr (current)
- **v2**: PQC-only signatures (hash-based)
- **v3**: Hybrid signatures (Schnorr + PQC)

## Backward Compatibility

Legacy nodes treat v2/v3 as anyone-can-spend, while upgraded nodes validate
new PQC logic. This enables opt-in adoption.
