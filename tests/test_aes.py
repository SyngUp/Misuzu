"""AES unit tests: FIPS-197 vectors and CBC round trips."""

import unittest

from misuzu import aes

PLAINTEXT = bytes.fromhex("00112233445566778899aabbccddeeff")
KEY128 = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
CIPHER128 = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
KEY192 = bytes.fromhex("000102030405060708090a0b0c0d0e0f1011121314151617")
CIPHER192 = bytes.fromhex("dda97ca4864cdfe06eaf70a0ec0d7191")
KEY256 = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
CIPHER256 = bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")


class AesTests(unittest.TestCase):
    def test_fips197_block_vectors(self):
        for key, want in ((KEY128, CIPHER128), (KEY192, CIPHER192), (KEY256, CIPHER256)):
            with self.subTest(bits=len(key) * 8):
                got = aes.encrypt_block(key, PLAINTEXT)
                self.assertEqual(got, want)
                self.assertEqual(aes.decrypt_block(key, want), PLAINTEXT)

    def test_cbc_round_trip(self):
        iv = bytes(range(16))
        for size in (16, 64, 4096):
            data = bytes((i * 7 + 3) & 0xFF for i in range(size))
            with self.subTest(size=size):
                sealed = aes.cbc_encrypt(KEY128, iv, data)
                self.assertEqual(len(sealed), size)
                self.assertNotEqual(sealed, data)
                self.assertEqual(aes.cbc_decrypt(KEY128, iv, sealed), data)

    def test_class_interface_matches_functions(self):
        engine = aes.AES(KEY128)
        self.assertEqual(engine.encrypt_block(PLAINTEXT), CIPHER128)
        self.assertEqual(engine.decrypt_block(CIPHER128), PLAINTEXT)

    def test_rejects_bad_key_size(self):
        with self.assertRaises(Exception):
            aes.encrypt_block(b"short", PLAINTEXT)


if __name__ == "__main__":
    unittest.main()
