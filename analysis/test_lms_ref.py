"""Tests for lms_ref.py. Run: python -m unittest analysis/test_lms_ref.py

The known-answer test uses Test Case 2 of RFC 8554 Appendix F: both LMS trees
are regenerated from the published SEED and I values, and the published
two-level HSS signature is verified level by level.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))

from lms_ref import LMS, OTS, LmsKey, lms_pub_len, lms_sig_len, lms_verify  # noqa: E402

HERE = os.path.dirname(__file__)

TC2_TOP_SEED = bytes.fromhex("558b8966c48ae9cb898b423c83443aae014a72f1b1ab5cc85cf1d892903b5439")
TC2_TOP_I = bytes.fromhex("d08fabd4a2091ff0a8cb4ed834e74534")
TC2_TOP_K = bytes.fromhex("32a58885cd9ba0431235466bff9651c6c92124404d45fa53cf161c28f1ad5a8e")
TC2_L1_SEED = bytes.fromhex("a1c4696e2608035a886100d05cd99945eb3370731884a8235e2fb3d4d71f2547")
TC2_L1_I = bytes.fromhex("215f83b7ccb9acbcd08db97b0d04dc2b")
TC2_MSG = bytes.fromhex(
    "54686520656e756d65726174696f6e20696e2074686520436f6e737469747574"
    "696f6e2c206f66206365727461696e207269676874732c207368616c6c206e6f"
    "7420626520636f6e7374727565642074 6f2064656e79206f7220646973706172"
    "616765206f7468657273207265746169 6e6564206279207468652070656f706c"
    "652e0a".replace(" ", "")
)


class Rfc8554TestCase2(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(HERE, "testdata", "rfc8554_tc2_hss_signature.hex")) as f:
            cls.hss_sig = bytes.fromhex(f.read().strip())

    def split(self):
        top_lp, top_op = LMS["LMS_SHA256_M32_H10"], OTS["LMOTS_SHA256_N32_W4"]
        l1_lp, l1_op = LMS["LMS_SHA256_M32_H5"], OTS["LMOTS_SHA256_N32_W8"]
        s = self.hss_sig
        self.assertEqual(int.from_bytes(s[:4], "big"), 1)  # Nspk
        a = 4
        sig0 = s[a : a + lms_sig_len(top_lp, top_op)]
        a += len(sig0)
        pub1 = s[a : a + lms_pub_len(l1_lp)]
        a += len(pub1)
        sig1 = s[a:]
        self.assertEqual(len(sig1), lms_sig_len(l1_lp, l1_op))
        return sig0, pub1, sig1

    def test_published_signature_verifies(self):
        sig0, pub1, sig1 = self.split()
        top_pub = (6).to_bytes(4, "big") + (3).to_bytes(4, "big") + TC2_TOP_I + TC2_TOP_K
        self.assertTrue(lms_verify(top_pub, pub1, sig0))
        self.assertTrue(lms_verify(pub1, TC2_MSG, sig1))
        self.assertFalse(lms_verify(pub1, TC2_MSG + b"x", sig1))

    def test_keygen_reproduces_published_keys(self):
        _, pub1, _ = self.split()
        l1 = LmsKey(LMS["LMS_SHA256_M32_H5"], OTS["LMOTS_SHA256_N32_W8"], TC2_L1_SEED, TC2_L1_I)
        self.assertEqual(l1.public_key(), pub1)
        top = LmsKey(LMS["LMS_SHA256_M32_H10"], OTS["LMOTS_SHA256_N32_W4"], TC2_TOP_SEED, TC2_TOP_I)
        self.assertEqual(top.public_key()[24:], TC2_TOP_K)


class SignVerify(unittest.TestCase):
    def test_roundtrip_all_small_parameter_sets(self):
        for lname in ("LMS_SHA256_M32_H5", "LMS_SHA256_M24_H5"):
            lp = LMS[lname]
            for w in (4, 8):
                op = OTS[f"LMOTS_SHA256_N{lp.m}_W{w}"]
                key = LmsKey(lp, op)
                pub = key.public_key()
                sig = key.sign(b"tx sighash")
                self.assertEqual(len(sig), lms_sig_len(lp, op))
                self.assertTrue(lms_verify(pub, b"tx sighash", sig))
                self.assertFalse(lms_verify(pub, b"other", sig))
                bad = bytearray(sig)
                bad[-1] ^= 1
                self.assertFalse(lms_verify(pub, b"tx sighash", bytes(bad)))

    def test_key_refuses_after_exhaustion(self):
        key = LmsKey(LMS["LMS_SHA256_M24_H5"], OTS["LMOTS_SHA256_N24_W4"])
        for i in range(32):
            key.sign(i.to_bytes(4, "big"))
        self.assertEqual(key.remaining, 0)
        with self.assertRaises(RuntimeError):
            key.sign(b"one too many")

    def test_each_signature_uses_a_fresh_leaf(self):
        key = LmsKey(LMS["LMS_SHA256_M24_H5"], OTS["LMOTS_SHA256_N24_W4"])
        msg = b"same message, e.g. a rebroadcast"
        qs = [int.from_bytes(key.sign(msg)[:4], "big") for _ in range(3)]
        self.assertEqual(qs, [0, 1, 2])


if __name__ == "__main__":
    unittest.main()
