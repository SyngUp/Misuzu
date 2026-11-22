"""Decoder tests: a built template turns ciphertext back into plaintext."""

import unittest

from misuzu import Arena, ContentKey, DeviceIdentity, build_template
from misuzu.decode import (
    decrypt_template,
    header_to_r1_entry,
    split_template,
    st_from_state,
)
from misuzu.template import CTX_LEN, ST_LEN


def synthetic_key(seed=7):
    body = bytes((i * seed + 3) & 0xFF for i in range(448))
    return ContentKey.from_bytes(b"\x00\x05\x01\xc0" + body)


IDENTITY = DeviceIdentity(
    android_id=bytes.fromhex("0011223344556677"),
    device_id=b"TESTSERIAL000001",
    cert_part2=bytes(range(20)),
)

SAMPLE = bytes((i * 13 + 5) & 0xFF for i in range(4096))


class DecoderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        key = synthetic_key()
        arena = Arena.from_content_key(key, identity=IDENTITY)
        cls.result = build_template(key, arena, identity=IDENTITY)
        cls.blob = cls.result.to_bytes()
        cls.ctx, cls.state, cls.header = split_template(cls.blob)

    def test_decrypts_a_whole_sample(self):
        plaintext = decrypt_template(self.blob, SAMPLE)
        self.assertEqual(len(plaintext), len(SAMPLE))
        self.assertNotEqual(plaintext, SAMPLE)

    def test_is_deterministic(self):
        self.assertEqual(
            decrypt_template(self.blob, SAMPLE), decrypt_template(self.blob, SAMPLE)
        )

    def test_template_method_agrees_with_the_function(self):
        self.assertEqual(self.result.decrypt(SAMPLE), decrypt_template(self.blob, SAMPLE))

    def test_rejects_unaligned_ciphertext(self):
        with self.assertRaises(ValueError):
            decrypt_template(self.blob, b"\x00" * 15)

    def test_split_template_matches_the_layout(self):
        self.assertEqual(len(self.ctx), CTX_LEN)
        self.assertEqual(len(self.state), ST_LEN)
        self.assertEqual(self.header, self.result.template.header)
        self.assertEqual(self.ctx, self.result.template.ctx)

    def test_state_is_exposed_as_indexed_slots(self):
        slots = st_from_state(self.state)
        self.assertIsInstance(slots, dict)
        self.assertTrue(slots)
        self.assertTrue(all(isinstance(key, int) for key in slots))

    def test_header_maps_onto_the_round_entry(self):
        entry = header_to_r1_entry(self.header)
        self.assertIsInstance(entry, dict)
        self.assertTrue(entry)


if __name__ == "__main__":
    unittest.main()
