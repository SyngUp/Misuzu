"""Tests for the pure-Python NfcR AES/cbcs replacement."""
from __future__ import annotations

import unittest

from misuzu import video_nfc_fast


class NfcFastTests(unittest.TestCase):
    def test_challenge_static_vector(self) -> None:
        payload = bytes(range(80))
        expected = bytes.fromhex(
            "c4a195842ebbaaa2de22c07969efcd4b"
            "101112131415161718191a1b1c1d1e1f"
            "202122232425262728292a2b2c2d2e2f"
            "303132333435363738393a3b3c3d3e3f"
            "404142434445464748494a4b4c4d4e4f"
        )
        self.assertEqual(video_nfc_fast.solve(payload), expected)

    def test_rejects_bad_payload(self) -> None:
        with self.assertRaises(TypeError):
            video_nfc_fast.solve("not bytes")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            video_nfc_fast.solve(b"short")
        with self.assertRaises(ValueError):
            video_nfc_fast.solve(bytes(33))

    def test_cbcs_decrypts_trailing_full_block(self) -> None:
        region = bytes(range(176))
        out = video_nfc_fast.decrypt_cbcs_region(region)
        vm_out = video_nfc_fast.solve(region)
        self.assertEqual(out[:16], vm_out[:16])
        self.assertEqual(out[16:160], region[16:160])
        self.assertNotEqual(out[160:176], vm_out[160:176])
        self.assertNotEqual(out[160:176], region[160:176])

    def test_custom_key_and_iv_are_used(self) -> None:
        region = bytes(range(32))
        key = bytes(range(16))
        iv = bytes(range(16, 32))
        out = video_nfc_fast.decrypt_cbcs_region(region, key=key, iv=iv)
        self.assertNotEqual(out, video_nfc_fast.decrypt_cbcs_region(region))
        self.assertEqual(len(out), len(region))


if __name__ == "__main__":
    unittest.main()
