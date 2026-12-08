"""Minimal reference implementation of LMS / LM-OTS (RFC 8554, NIST SP 800-208).

Purpose: reproduce the signature sizes and verification hash counts quoted in the
QRMVL paper. It is NOT production code: no constant-time guarantees, no secure
state storage, no HSS. Do not use it to protect real funds.

Supported hash: SHA-256 (n = 32) and SHA-256/192 (n = 24, SP 800-208).
Every call to the hash goes through `HashCounter`, which counts both calls and
SHA-256 compression-function invocations, so verification cost can be reported
independently of hardware.
"""

from __future__ import annotations

import hashlib
import math
import os
from dataclasses import dataclass

D_PBLC = 0x8080
D_MESG = 0x8181
D_LEAF = 0x8282
D_INTR = 0x8383


def u32(x: int) -> bytes:
    return x.to_bytes(4, "big")


def u16(x: int) -> bytes:
    return x.to_bytes(2, "big")


def u8(x: int) -> bytes:
    return x.to_bytes(1, "big")


def sha256_blocks(msg_len: int) -> int:
    """Number of SHA-256 compression calls for a message of msg_len bytes."""
    return (msg_len + 9 + 63) // 64


class HashCounter:
    def __init__(self, n: int):
        self.n = n
        self.calls = 0
        self.compressions = 0

    def reset(self) -> None:
        self.calls = 0
        self.compressions = 0

    def __call__(self, data: bytes) -> bytes:
        self.calls += 1
        self.compressions += sha256_blocks(len(data))
        return hashlib.sha256(data).digest()[: self.n]


# --------------------------------------------------------------------------- LM-OTS


@dataclass(frozen=True)
class OtsParams:
    type_code: int
    n: int
    w: int

    @property
    def u(self) -> int:
        return 8 * self.n // self.w

    @property
    def v(self) -> int:
        return math.ceil((math.floor(math.log2((2**self.w - 1) * self.u)) + 1) / self.w)

    @property
    def p(self) -> int:
        return self.u + self.v

    @property
    def ls(self) -> int:
        return 16 - self.v * self.w

    @property
    def sig_len(self) -> int:
        return 4 + self.n * (self.p + 1)


# RFC 8554 Table 1 (n = 32) and SP 800-208 (n = 24).
OTS = {
    "LMOTS_SHA256_N32_W1": OtsParams(0x01, 32, 1),
    "LMOTS_SHA256_N32_W2": OtsParams(0x02, 32, 2),
    "LMOTS_SHA256_N32_W4": OtsParams(0x03, 32, 4),
    "LMOTS_SHA256_N32_W8": OtsParams(0x04, 32, 8),
    "LMOTS_SHA256_N24_W1": OtsParams(0x05, 24, 1),
    "LMOTS_SHA256_N24_W2": OtsParams(0x06, 24, 2),
    "LMOTS_SHA256_N24_W4": OtsParams(0x07, 24, 4),
    "LMOTS_SHA256_N24_W8": OtsParams(0x08, 24, 8),
}

# Sanity check against the p values listed in RFC 8554 Table 1.
assert [OTS[f"LMOTS_SHA256_N32_W{w}"].p for w in (1, 2, 4, 8)] == [265, 133, 67, 34]
assert [OTS[f"LMOTS_SHA256_N32_W{w}"].ls for w in (1, 2, 4, 8)] == [7, 6, 4, 0]


def coef(s: bytes, i: int, w: int) -> int:
    return (2**w - 1) & (s[(i * w) // 8] >> (8 - (w * (i % (8 // w)) + w)))


def cksm(q: bytes, prm: OtsParams) -> bytes:
    total = 0
    for i in range(prm.n * 8 // prm.w):
        total += (2**prm.w - 1) - coef(q, i, prm.w)
    return u16(total << prm.ls)


def ots_digits(I: bytes, q: int, C: bytes, msg: bytes, prm: OtsParams, H: HashCounter) -> list[int]:
    Q = H(I + u32(q) + u16(D_MESG) + C + msg)
    qc = Q + cksm(Q, prm)
    return [coef(qc, i, prm.w) for i in range(prm.p)]


def ots_private(I: bytes, q: int, seed: bytes, prm: OtsParams) -> list[bytes]:
    # RFC 8554 Appendix A pseudorandom key generation.
    return [
        hashlib.sha256(I + u32(q) + u16(i) + u8(0xFF) + seed).digest()[: prm.n]
        for i in range(prm.p)
    ]


def ots_public_hash(I: bytes, q: int, x: list[bytes], prm: OtsParams, H: HashCounter) -> bytes:
    ys = []
    for i, tmp in enumerate(x):
        for j in range(2**prm.w - 1):
            tmp = H(I + u32(q) + u16(i) + u8(j) + tmp)
        ys.append(tmp)
    return H(I + u32(q) + u16(D_PBLC) + b"".join(ys))


def ots_sign(I: bytes, q: int, x: list[bytes], msg: bytes, prm: OtsParams, H: HashCounter, C: bytes | None = None) -> bytes:
    C = os.urandom(prm.n) if C is None else C
    a = ots_digits(I, q, C, msg, prm, H)
    ys = []
    for i, tmp in enumerate(x):
        for j in range(a[i]):
            tmp = H(I + u32(q) + u16(i) + u8(j) + tmp)
        ys.append(tmp)
    return u32(prm.type_code) + C + b"".join(ys)


def ots_candidate(I: bytes, q: int, sig: bytes, msg: bytes, prm: OtsParams, H: HashCounter) -> bytes:
    if len(sig) != prm.sig_len or int.from_bytes(sig[:4], "big") != prm.type_code:
        raise ValueError("malformed LM-OTS signature")
    n = prm.n
    C = sig[4 : 4 + n]
    a = ots_digits(I, q, C, msg, prm, H)
    zs = []
    for i in range(prm.p):
        tmp = sig[4 + n + i * n : 4 + n + (i + 1) * n]
        for j in range(a[i], 2**prm.w - 1):
            tmp = H(I + u32(q) + u16(i) + u8(j) + tmp)
        zs.append(tmp)
    return H(I + u32(q) + u16(D_PBLC) + b"".join(zs))


# --------------------------------------------------------------------------- LMS


@dataclass(frozen=True)
class LmsParams:
    type_code: int
    m: int
    h: int


LMS = {
    "LMS_SHA256_M32_H5": LmsParams(0x05, 32, 5),
    "LMS_SHA256_M32_H10": LmsParams(0x06, 32, 10),
    "LMS_SHA256_M24_H5": LmsParams(0x0A, 24, 5),
    "LMS_SHA256_M24_H10": LmsParams(0x0B, 24, 10),
}


def lms_sig_len(lp: LmsParams, op: OtsParams) -> int:
    return 4 + op.sig_len + 4 + lp.h * lp.m


def lms_pub_len(lp: LmsParams) -> int:
    return 4 + 4 + 16 + lp.m


class LmsKey:
    """An LMS private key with an explicit, caller-visible leaf counter.

    `sign` refuses to run once all 2^h leaves are used. Persisting `next_q`
    before the signature leaves the device is the caller's job (see the
    wallet state discipline in SPECS/02-wallet-state-discipline.md).
    """

    def __init__(self, lp: LmsParams, op: OtsParams, seed: bytes | None = None, I: bytes | None = None):
        if lp.m != op.n:
            raise ValueError("LMS m must equal LM-OTS n")
        self.lp, self.op = lp, op
        self.seed = os.urandom(op.n) if seed is None else seed
        self.I = os.urandom(16) if I is None else I
        self.next_q = 0
        H = HashCounter(op.n)
        leaves = 2**lp.h
        self.T: dict[int, bytes] = {}
        for q in range(leaves):
            k = ots_public_hash(self.I, q, ots_private(self.I, q, self.seed, op), op, H)
            r = leaves + q
            self.T[r] = H(self.I + u32(r) + u16(D_LEAF) + k)
        for r in range(leaves - 1, 0, -1):
            self.T[r] = H(self.I + u32(r) + u16(D_INTR) + self.T[2 * r] + self.T[2 * r + 1])

    @property
    def remaining(self) -> int:
        return 2**self.lp.h - self.next_q

    def public_key(self) -> bytes:
        return u32(self.lp.type_code) + u32(self.op.type_code) + self.I + self.T[1]

    def sign(self, msg: bytes, C: bytes | None = None) -> bytes:
        if self.remaining <= 0:
            raise RuntimeError("LMS key exhausted: use the stateless (SLH-DSA) path")
        q = self.next_q
        self.next_q += 1  # state advances BEFORE the signature is produced
        H = HashCounter(self.op.n)
        x = ots_private(self.I, q, self.seed, self.op)
        ots_sig = ots_sign(self.I, q, x, msg, self.op, H, C)
        node = 2**self.lp.h + q
        path = b"".join(self.T[(node >> i) ^ 1] for i in range(self.lp.h))
        return u32(q) + ots_sig + u32(self.lp.type_code) + path


def lms_verify(pub: bytes, msg: bytes, sig: bytes, H: HashCounter | None = None) -> bool:
    lms_type = int.from_bytes(pub[0:4], "big")
    ots_type = int.from_bytes(pub[4:8], "big")
    lp = next(p for p in LMS.values() if p.type_code == lms_type)
    op = next(p for p in OTS.values() if p.type_code == ots_type)
    H = HashCounter(op.n) if H is None else H
    I, root = pub[8:24], pub[24:]
    if len(sig) != lms_sig_len(lp, op):
        return False
    q = int.from_bytes(sig[0:4], "big")
    if q >= 2**lp.h:
        return False
    ots_sig = sig[4 : 4 + op.sig_len]
    rest = sig[4 + op.sig_len :]
    if int.from_bytes(rest[0:4], "big") != lp.type_code:
        return False
    path = rest[4:]
    try:
        kc = ots_candidate(I, q, ots_sig, msg, op, H)
    except ValueError:
        return False
    node = 2**lp.h + q
    tmp = H(I + u32(node) + u16(D_LEAF) + kc)
    i = 0
    while node > 1:
        sib = path[i * lp.m : (i + 1) * lp.m]
        if node & 1:
            tmp = H(I + u32(node // 2) + u16(D_INTR) + sib + tmp)
        else:
            tmp = H(I + u32(node // 2) + u16(D_INTR) + tmp + sib)
        node //= 2
        i += 1
    return tmp == root
