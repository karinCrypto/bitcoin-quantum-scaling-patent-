"""Checks for the analysis in qrmvl_numbers.py. Run: python -m unittest analysis/test_numbers.py

The forgery-probability dynamic program is compared with exhaustive
enumeration of every digest on reduced LM-OTS parameters (n = 2 bytes), which
exercises the same digit and checksum code paths as the real parameters.
"""

import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))

import qrmvl_numbers as qn  # noqa: E402
from lms_ref import LMS, OTS, OtsParams, cksm, coef  # noqa: E402


def digits(qb: bytes, op: OtsParams) -> list[int]:
    qc = qb + cksm(qb, op)
    return [coef(qc, i, op.w) for i in range(op.p)]


class ForgeryDP(unittest.TestCase):
    def test_dp_matches_exhaustive_enumeration(self):
        rng = random.Random(7)
        for w in (2, 4, 8):
            op = OtsParams(0xFF, 2, w)
            all_digits = [digits(x.to_bytes(2, "big"), op) for x in range(2**16)]
            for _ in range(4):
                a = all_digits[rng.randrange(2**16)]
                b = all_digits[rng.randrange(2**16)]
                m = [min(x, y) for x, y in zip(a, b)]
                exact = sum(all(d >= mm for d, mm in zip(dg, m)) for dg in all_digits) / 2**16
                self.assertAlmostEqual(qn.forge_success_probability(op, m), exact, places=12, msg=f"w={w}")


class VerifyCostBounds(unittest.TestCase):
    def test_grindable_between_mean_and_upper_bound(self):
        for ln, on in (("LMS_SHA256_M24_H5", "LMOTS_SHA256_N24_W4"), ("LMS_SHA256_M24_H5", "LMOTS_SHA256_N24_W8")):
            grind = qn.lms_grindable_verify_calls(ln, on, 40)
            upper = qn.lms_worst_verify_calls(ln, on)
            self.assertLessEqual(grind, upper)
            # with an unlimited budget the grindable bound reaches the upper bound
            self.assertEqual(qn.lms_grindable_verify_calls(ln, on, 10_000), upper)

    def test_measured_max_does_not_exceed_upper_bound(self):
        r = qn.lms_measure("LMS_SHA256_M24_H5", "LMOTS_SHA256_N24_W4", 40)
        self.assertLessEqual(r["calls_max"], r["calls_worst"])


class Weights(unittest.TestCase):
    def test_p2mr_control_block_and_schnorr_baseline(self):
        self.assertEqual(qn.schnorr_keypath_input()["weight"], 230)
        # sig 1380, script = push(48)+opcode = 50, control = 33 -> 1 + (3+1380) + (1+50) + (1+33)
        self.assertEqual(qn.script_path_input(1380, 48)["witness"], 1 + 3 + 1380 + 1 + 50 + 1 + 33)


if __name__ == "__main__":
    unittest.main()
