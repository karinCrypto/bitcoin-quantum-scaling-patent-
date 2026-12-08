"""Reproduce every number in the QRMVL v2 paper.

Run:  python analysis/qrmvl_numbers.py > analysis/results.md

Sizes come from RFC 8554 / SP 800-208 (LMS) and FIPS 205 (SLH-DSA) formulas.
LMS verification costs are MEASURED by running lms_ref.lms_verify with a hash
counter. SLH-DSA verification costs are an ANALYTICAL expectation (Monte Carlo
over the WOTS+ digits); no SLH-DSA implementation is included.
Transaction weights follow BIP 141 serialization with a BIP 360 (P2MR) control
block of 1 + 32*depth bytes (BIP 341 P2TR would add 32 bytes).
All randomness comes from one seeded RNG, so the output is reproducible.
"""

from __future__ import annotations

import math
import os
import random
import statistics
import sys

sys.path.insert(0, os.path.dirname(__file__))

from lms_ref import LMS, OTS, HashCounter, LmsKey, lms_pub_len, lms_sig_len, lms_verify  # noqa: E402

RNG = random.Random(20261207)
MAX_BLOCK_WEIGHT = 4_000_000
INPUT_NONWITNESS_BYTES = 32 + 4 + 1 + 4  # outpoint, empty scriptSig, nSequence
FEERATE = 10  # sat/vB, illustrative


def varint_len(n: int) -> int:
    return 1 if n < 0xFD else 3 if n <= 0xFFFF else 5


def witness_bytes(items: list[int]) -> int:
    return varint_len(len(items)) + sum(varint_len(x) + x for x in items)


def push_len(n: int) -> int:
    # direct push (<=75), OP_PUSHDATA1 (<=255), OP_PUSHDATA2
    return 1 + n if n <= 75 else 2 + n if n <= 255 else 3 + n


def script_path_input(sig_len: int, pk_len: int, depth: int = 1) -> dict:
    script = push_len(pk_len) + 1  # <pk> OP_CHECKSIG_<scheme> (hypothetical opcode)
    control = 1 + 32 * depth  # BIP 360 (P2MR) control block
    wit = witness_bytes([sig_len, script, control])
    weight = 4 * INPUT_NONWITNESS_BYTES + wit
    return {"witness": wit, "weight": weight, "vsize": weight / 4}


def schnorr_keypath_input() -> dict:
    wit = witness_bytes([64])
    weight = 4 * INPUT_NONWITNESS_BYTES + wit
    return {"witness": wit, "weight": weight, "vsize": weight / 4}


# ----------------------------------------------------------------- SLH-DSA (FIPS 205)

SLH = {
    # name: (n, h, d, h', a, k)
    "SLH-DSA-SHA2-128s": (16, 63, 7, 9, 12, 14),
    "SLH-DSA-SHA2-192s": (24, 63, 7, 9, 14, 17),
    "SLH-DSA-SHA2-256s": (32, 64, 8, 8, 14, 22),
}
SLH_FIPS205_SIG = {"SLH-DSA-SHA2-128s": 7856, "SLH-DSA-SHA2-192s": 16224, "SLH-DSA-SHA2-256s": 29792}


def slh_len(n: int) -> tuple[int, int]:
    return 2 * n, 3  # lg_w = 4 for every FIPS 205 parameter set


def slh_sig_len(name: str) -> int:
    n, h, d, hp, a, k = SLH[name]
    l1, l2 = slh_len(n)
    return (1 + k * (1 + a) + h + d * (l1 + l2)) * n


for _name, _len in SLH_FIPS205_SIG.items():
    assert slh_sig_len(_name) == _len, _name


def slh_expected_verify_calls(name: str, trials: int = 20000) -> float:
    """Expected tweakable-hash calls in SLH-DSA verification (analytical + Monte Carlo)."""
    n, h, d, hp, a, k = SLH[name]
    l1, l2 = slh_len(n)
    total_steps = 0
    for _ in range(trials):
        digits = [RNG.randrange(16) for _ in range(l1)]
        csum = sum(15 - x for x in digits) << 4
        cdigits = [(csum >> (4 * (l2 - 1 - i))) & 15 for i in range(l2)]
        total_steps += sum(15 - x for x in digits + cdigits)
    wots_steps = total_steps / trials
    fors = k + k * a + 1  # leaf F per tree, a auth-path H per tree, T_k
    per_layer = wots_steps + 1 + hp  # chains, T_len, Merkle path
    return 1 + fors + d * per_layer  # + H_msg


def slh_worst_verify_calls(name: str) -> int:
    """Upper bound: every WOTS+ layer at its maximum chain-step count."""
    n, h, d, hp, a, k = SLH[name]
    l1, l2 = slh_len(n)
    best = 0
    for s in range(l1 * 15 + 1):
        c = s << 4
        cd = [(c >> (4 * (l2 - 1 - i))) & 15 for i in range(l2)]
        best = max(best, s + sum(15 - x for x in cd))
    return 1 + (k + k * a + 1) + d * (best + 1 + hp)


# ----------------------------------------------------------------- LMS measurements


def lms_measure(lname: str, oname: str, trials: int) -> dict:
    lp, op = LMS[lname], OTS[oname]
    def fresh():
        return LmsKey(lp, op, seed=RNG.randbytes(op.n), I=RNG.randbytes(16))

    key = fresh()
    pub = key.public_key()
    calls, comps = [], []
    for t in range(trials):
        if key.remaining == 0:
            key = fresh()
            pub = key.public_key()
        msg = RNG.randbytes(32)
        sig = key.sign(msg, C=RNG.randbytes(op.n))
        H = HashCounter(op.n)
        assert lms_verify(pub, msg, sig, H)
        calls.append(H.calls)
        comps.append(H.compressions)
    return {
        "sig": lms_sig_len(lp, op),
        "pk": lms_pub_len(lp),
        "calls_mean": statistics.mean(calls),
        "calls_max": max(calls),
        "comp_mean": statistics.mean(comps),
        "signatures_per_key": 2**lp.h,
        "calls_worst": lms_worst_verify_calls(lname, oname),
        "calls_grind": lms_grindable_verify_calls(lname, oname, GRIND_LOG2),
    }


def lms_worst_verify_calls(lname: str, oname: str) -> int:
    """Upper bound over ALL digests (max chain steps + fixed hashes). Not reachable in practice."""
    lp, op = LMS[lname], OTS[oname]
    top = 2**op.w - 1
    best = 0
    for s in range(op.u * top + 1):  # s = message-part steps = checksum value
        c = s << op.ls
        cd = [(c >> (16 - op.w * (i + 1))) & top for i in range(op.v)]
        best = max(best, s + sum(top - d for d in cd))
    return 1 + best + 1 + 1 + lp.h  # Q, chains, K, leaf, path


GRIND_LOG2 = 40


def _ck_digits(s: int, op) -> list[int]:
    c = s << op.ls
    top = 2**op.w - 1
    return [(c >> (16 - op.w * (i + 1))) & top for i in range(op.v)]


def _checksum_distribution(lows: list[int], op) -> list[float]:
    """Distribution of S = sum(top - b_i) over message digits b_i uniform on [low_i, top] (unnormalised: each value has mass 2^-w)."""
    top = 2**op.w - 1
    dist = [1.0]
    for lo_digit in lows:
        width = top - lo_digit + 1
        new = [0.0] * (len(dist) + width - 1)
        pref = [0.0]
        for v in dist:
            pref.append(pref[-1] + v)
        for x in range(len(new)):
            lo, hi = max(0, x - width + 1), min(x, len(dist) - 1)
            if lo <= hi:
                new[x] = (pref[hi + 1] - pref[lo]) / 2**op.w
        dist = new
    return dist


def lms_grindable_verify_calls(lname: str, oname: str, log2_tries: int) -> int:
    """Largest verification cost a signer reaches with probability >= 2^-log2_tries per randomizer C."""
    lp, op = LMS[lname], OTS[oname]
    top = 2**op.w - 1
    dist = _checksum_distribution([0] * op.u, op)
    by_total: dict[int, float] = {}
    for x, pr in enumerate(dist):
        t = x + sum(top - d for d in _ck_digits(x, op))
        by_total[t] = by_total.get(t, 0.0) + pr
    tail, best = 0.0, 0
    for t in sorted(by_total, reverse=True):
        tail += by_total[t]
        if tail >= 2.0**-log2_tries:
            best = t
            break
    return 1 + best + 1 + 1 + lp.h


def forge_success_probability(op, m: list[int]) -> float:
    """P[a uniformly random digest dominates m digit-wise, checksum digits included]."""
    msg_min, ck_min = m[: op.u], m[op.u :]
    dist = _checksum_distribution(msg_min, op)
    return sum(pr for x, pr in enumerate(dist) if all(d >= mm for d, mm in zip(_ck_digits(x, op), ck_min)))


def reuse_forgery_log2_tries(oname: str, trials: int) -> list[float]:
    """log2(expected forgery attempts) after ONE LM-OTS key signed two random messages.

    With two signatures the adversary knows chain value min(a_i, a'_i) at every
    position i, so it can sign any digest whose digit vector (message digits AND
    checksum digits) dominates that minimum. Each attempt picks a fresh
    randomizer C (one hash). The success probability per attempt is computed
    exactly by dynamic programming over the checksum value.
    """
    op = OTS[oname]
    out = []
    from lms_ref import cksm, coef

    for _ in range(trials):
        sigs = []
        for _ in range(2):
            q = RNG.randbytes(op.n)
            qc = q + cksm(q, op)
            sigs.append([coef(qc, i, op.w) for i in range(op.p)])
        m = [min(x, y) for x, y in zip(*sigs)]
        p = forge_success_probability(op, m)
        out.append(math.log2(1 / p) if p > 0 else float("inf"))
    return out


def naive_index_collision(q: int, h: int) -> float:
    """P[some two of q UTXOs share an index] when index = H(...) mod 2^h (exact)."""
    if q > 2**h:
        return 1.0
    log_no = sum(math.log1p(-i / 2**h) for i in range(q))
    return -math.expm1(log_no)


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8")
    trials = int(os.environ.get("QRMVL_TRIALS", "300"))
    print("# QRMVL v2 — generated numbers\n")
    print(f"Generated by `analysis/qrmvl_numbers.py` (LMS trials per row: {trials}, seed 20261207).\n")

    print("## 1. Signature and public-key sizes, verification cost\n")
    print("| Scheme | Sig (B) | PK (B) | Sigs per key | Verify hash calls (mean) | Verify hash calls (sampled max) | Grindable (p >= 2^-40) | Upper bound | SHA-256 compressions (mean) | Source |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---|")
    lms_rows = [
        ("LMS_SHA256_M24_H5", "LMOTS_SHA256_N24_W8"),
        ("LMS_SHA256_M24_H5", "LMOTS_SHA256_N24_W4"),
        ("LMS_SHA256_M32_H5", "LMOTS_SHA256_N32_W8"),
        ("LMS_SHA256_M32_H5", "LMOTS_SHA256_N32_W4"),
    ]
    lms_res = {}
    for ln, on in lms_rows:
        r = lms_measure(ln, on, trials)
        lms_res[(ln, on)] = r
        label = f"{ln} / {on.split('_')[-1]}"
        print(f"| {label} | {r['sig']} | {r['pk']} | {r['signatures_per_key']} | {r['calls_mean']:.0f} | {r['calls_max']} | {r['calls_grind']} | {r['calls_worst']} | {r['comp_mean']:.0f} | measured |")
    slh_res = {}
    for name in SLH:
        n = SLH[name][0]
        calls = slh_expected_verify_calls(name)
        worst = slh_worst_verify_calls(name)
        slh_res[name] = {"sig": slh_sig_len(name), "pk": 2 * n, "calls": calls, "calls_worst": worst}
        print(f"| {name} | {slh_sig_len(name)} | {2 * n} | unbounded* | {calls:.0f} | – | – | {worst} | – | analytical |")
    print("\n\\* SLH-DSA is stateless; FIPS 205 parameter sets are rated for up to 2^64 signatures per key.")
    print("'Grindable' = highest LMS verification cost a signer reaches with probability >= 2^-40 per randomizer C. 'Upper bound' = maximum over all digests (LMS) or all WOTS+ layers at maximum (SLH-DSA); neither upper bound is reachable by grinding.\n")

    print("## 2. Per-input transaction weight (script-path spend, 2-leaf tree)\n")
    print(f"Input non-witness part = {INPUT_NONWITNESS_BYTES} B. Control block = 33 B (BIP 360 P2MR, depth 1; P2TR would add 32 B = 8 vB).")
    print(f"Fee column uses an illustrative {FEERATE} sat/vB. 'Inputs/block' = {MAX_BLOCK_WEIGHT:,} WU / input weight (upper bound, ignores outputs).\n")
    print("| Spend path | Witness (B) | Input weight (WU) | Input vsize (vB) | Fee @10 sat/vB (sat) | × Schnorr | Inputs/block (max) |")
    print("|---|---:|---:|---:|---:|---:|---:|")
    base = schnorr_keypath_input()
    rows = [("Schnorr key path (P2TR, today)", base)]
    for ln, on in lms_rows:
        r = lms_res[(ln, on)]
        rows.append((f"{ln} / {on.split('_')[-1]}", script_path_input(r["sig"], r["pk"])))
    for name, r in slh_res.items():
        rows.append((name, script_path_input(r["sig"], r["pk"])))
    for label, r in rows:
        print(
            f"| {label} | {r['witness']} | {r['weight']} | {r['vsize']:.2f} | {r['vsize'] * FEERATE:,.0f} | "
            f"{r['vsize'] / base['vsize']:.1f} | {MAX_BLOCK_WEIGHT // r['weight']:,} |"
        )

    l832 = lms_res[("LMS_SHA256_M32_H5", "LMOTS_SHA256_N32_W8")]["sig"]
    s128 = slh_res["SLH-DSA-SHA2-128s"]["sig"]
    print(f"\nLMS-M32-H5-W8 signature is {100 * (1 - l832 / s128):.1f}% smaller than SLH-DSA-SHA2-128s ({l832} vs {s128} B).")
    for ln, on in lms_rows:
        r = lms_res[(ln, on)]
        print(f"- {ln} / {on.split('_')[-1]}: {100 * (1 - r['sig'] / s128):.1f}% smaller than SLH-DSA-SHA2-128s.")
    print()

    print("## 2b. Validation work for a block filled with one input type (upper bounds)\n")
    print("Hash calls per witness byte and per block (max inputs x calls per input), using the upper bounds of section 1 for both schemes (conservative).\n")
    print("| Spend path | Hash calls / witness byte | Hash calls per full block |")
    print("|---|---:|---:|")
    for ln, on in lms_rows:
        r = lms_res[(ln, on)]
        inp = script_path_input(r["sig"], r["pk"])
        per_block = (MAX_BLOCK_WEIGHT // inp["weight"]) * r["calls_worst"]
        print(f"| {ln} / {on.split('_')[-1]} | {r['calls_worst'] / inp['witness']:.2f} | {per_block / 1e6:.1f} M |")
    for name, r in slh_res.items():
        inp = script_path_input(r["sig"], r["pk"])
        per_block = (MAX_BLOCK_WEIGHT // inp["weight"]) * r["calls_worst"]
        print(f"| {name} | {r['calls_worst'] / inp['witness']:.2f} | {per_block / 1e6:.1f} M |")
    print()

    print("## 3. Naive UTXO-derived index (QRMVL v1) — collision probability\n")
    print("index = H(txid || vout || ...) mod 2^h; probability that at least two of N UTXOs locked to the SAME key get the same index (exact birthday product).\n")
    hs = [10, 15, 20, 25]
    qs = [2, 10, 100, 1000, 10_000]
    print("| N \\ h | " + " | ".join(str(h) for h in hs) + " |")
    print("|---:|" + "---:|" * len(hs))
    for q in qs:
        print(f"| {q:,} | " + " | ".join(f"{naive_index_collision(q, h):.3g}" for h in hs) + " |")
    print()
    print("Independently of collisions, an RBF replacement spends the SAME outpoint, so a deterministic index derived from it signs two different messages with one LM-OTS key with probability 1.\n")

    print("## 3b. Cost of forging after a single reuse of a one-time key\n")
    print("log2 of the expected number of attempts (each = one hash with a fresh randomizer C) to forge on an LM-OTS key that signed two random messages. Exact per pair; distribution over random pairs.\n")
    print("| LM-OTS | median | 10th pct | 90th pct | pairs |")
    print("|---|---:|---:|---:|---:|")
    ftrials = int(os.environ.get("QRMVL_FORGE_TRIALS", "200"))
    for on in ("LMOTS_SHA256_N24_W4", "LMOTS_SHA256_N24_W8", "LMOTS_SHA256_N32_W4", "LMOTS_SHA256_N32_W8"):
        t = ftrials
        xs = sorted(reuse_forgery_log2_tries(on, t))
        q = lambda f: xs[min(len(xs) - 1, int(f * len(xs)))]  # noqa: E731
        print(f"| {on} | 2^{statistics.median(xs):.1f} | 2^{q(0.1):.1f} | 2^{q(0.9):.1f} | {t} |")
    print("\nFor comparison, the intended security of these keys is at least 2^128. A single reuse lowers the median forgery cost to between about 2^27 (seconds on a laptop) and 2^61 (a large but feasible computation).\n")

    print("## 4. Errata for the v1 draft (Feb 2026)\n")
    v1_lms = 4200
    wit = witness_bytes([v1_lms])
    print(f"- v1 fee claim: 0.011 BTC for a 4.2 KB signature at 10 sat/vB. Correct: the signature alone adds ~{wit / 4:.0f} vB, i.e. ~{wit / 4 * FEERATE:,.0f} sat = {wit / 4 * FEERATE / 1e8:.6f} BTC (about 100x less); the whole input is ~{wit / 4 + INPUT_NONWITNESS_BYTES:.0f} vB.")
    print(f"- v1 reorg figure (probability that a 40% attacker catches up from 6 blocks behind): (0.4/0.6)^6 = {(0.4 / 0.6) ** 6:.4f} = {100 * (0.4 / 0.6) ** 6:.1f}%, not 0.088%.")
    print(f"- v1 Theorem 1: the collision probability for one pair is 2^-h, not 2^h/2^256 (see section 3).")
    print(f"- v1 block example: 2,500 x 7.9 KB = 19.75 MB of witness exceeds the 4,000,000 WU limit; at most {MAX_BLOCK_WEIGHT // script_path_input(7856, 32)['weight']} SLH-DSA-128s inputs fit in a block.")


if __name__ == "__main__":
    main()
