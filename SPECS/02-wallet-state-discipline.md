# 02 — Wallet state discipline

Security of the LMS leaf depends entirely on these rules. One reuse of a one-time key (same `I`, same index `q`, two different digests) lowers the median cost of forgery from ≥2^128 to about 2^27–2^61 hash evaluations (see `analysis/results.md` §3b).

## Why the ledger cannot hold the state

Deriving the one-time key index from the spent outpoint (QRMVL v1) is insecure:

- **RBF:** a replacement spends the same outpoint → same one-time key → two digests.
- **Re-signing:** LM-OTS picks a random `C` per signature, so even re-signing the identical transaction produces a new digest.
- **Collisions:** `H(outpoint) mod 2^h` collides by the birthday bound (38% for 1,000 UTXOs on one key at h = 20).

## State

Per key index `j`: a durable counter `next_j` and a flag `lms_ok_j`. Each input is signed separately: two inputs locked to the same key use two one-time keys. Terminology: "leaf" below always means a script-tree leaf (`L` or `F`); the LMS one-time keys are indexed by `q`.

## Rules

| Rule | Requirement |
|---|---|
| **S1 Reserve, then sign** | Durably write `next_j ← q + 1` *before* computing the signature with one-time key `q`. A crash wastes a one-time key, never reuses one. This is the reservation approach of McGrew et al. (2016) and RFC 10033. |
| **S2 Never re-sign** | Store each produced witness, keyed by (transaction without witnesses, input index); rebroadcast byte for byte. Signing again counts as a new signature (new one-time key). |
| **S3 One one-time key per signature** | Every RBF replacement or other re-spend uses a new one-time key. When none remains, spend via leaf `F` and send change to a fresh key. |
| **S4 Restore conservatively** | After *any* restore (from the seed or from an older wallet-file backup), for each derivation chain (account, receive/change) let `i*` be the highest index with k-confirmed history. Disable the LMS leaf for every `j ≤ i* + G` (G = gap limit) and hand out new keys from `i* + G + 1`. |

## Assumptions

1. Durable, atomic storage for `next_j`.
2. One signing device per LMS key. Copying a wallet file to a second device breaks this; such setups must disable the LMS leaf.
3. Gap limit, per derivation chain: the wallet never hands out an index more than `G` beyond the highest index with k-confirmed history. This is a BIP 44 recovery convention, not something wallets enforce; merchants and exchanges often exceed it.
4. No reorganization deeper than k blocks.
5. Complete history at restore: the wallet sees all k-confirmed history of its keys (own full node, or several independent servers). A single untrusted server can hide history and make S4 re-enable used one-time keys.

A wallet that cannot meet 3 and 5 must disable the LMS leaf for **every** key derived before the restore.

## Spending procedure

```
sign_input(tx, i, j):                                       # input i, key index j
    if witness stored for (tx, i): return it                  # S2
    if lms_ok_j and next_j < 2^h:
        q = next_j
        durable_write(next_j = q + 1)                       # S1
        w = (LMS.sign(sk_j, q, sighash(tx, i, L)), L, control(L))
    else:
        w = (SLH.sign(sk'_j, sighash(tx, i, F)), F, control(F))
    store((tx, i), w)
    return w
```

The reference implementation `analysis/lms_ref.py` follows S1 inside `LmsKey.sign` (the counter advances before signing) and refuses to sign once the tree is exhausted. It keeps state in memory only and is not for real funds.
