"""tail1 PRF tests: the three device vectors and structural invariants."""

import unittest

from misuzu import prf

VECTORS = (
    (
        "504757af35065762",
        "3b28f739c3319708347dde1836c1ab6eb66a",
    ),
    (
        "0000000000000000",
        "8b8b4e6a39ef24afd3bd1de82b7c0ccebfd0",
    ),
    (
        "9fb64eb35adb5354",
        "5882bf2b2553a6e777289e7e55eb6e9e0f06",
    ),
)


class Tail1Tests(unittest.TestCase):
    def test_known_vectors(self):
        for device, want in VECTORS:
            with self.subTest(device=device):
                self.assertEqual(prf.derive_tail1(device.encode()).hex(), want)

    def test_is_deterministic_and_sized(self):
        device = b"504757af35065762"
        first = prf.derive_tail1(device)
        self.assertEqual(len(first), 18)
        self.assertEqual(first, prf.derive_tail1(device))

    def test_single_byte_change_avalanches(self):
        base = prf.derive_tail1(b"504757af35065762")
        other = prf.derive_tail1(b"504757af35065763")
        self.assertNotEqual(base, other)
        differing = sum(1 for a, b in zip(base, other) if a != b)
        self.assertGreaterEqual(differing, 9)

    def test_length_affects_output(self):
        self.assertNotEqual(
            prf.derive_tail1(b"0123456789abcdef"),
            prf.derive_tail1(b"0123456789abcde"),
        )


if __name__ == "__main__":
    unittest.main()
