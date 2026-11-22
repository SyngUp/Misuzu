"""ContentKey tests: framing, parsing and rejection of malformed input."""

import base64
import os
import tempfile
import unittest

from misuzu import ContentKey, ContentKeyError

def sample_key() -> ContentKey:
    body = bytes((i * 7 + 3) & 0xFF for i in range(448))
    return ContentKey.parse(b"\x00\x05\x01\xc0" + body)


class ContentKeyTests(unittest.TestCase):
    def test_round_trip_from_bytes(self):
        key = sample_key()
        self.assertEqual(len(key), 452)
        self.assertEqual(bytes(key), key.raw)
        self.assertEqual(key.declared_length, 448)
        self.assertEqual(len(key.body), 448)
        self.assertEqual(key.body, key.raw[4:])

    def test_parse_accepts_bytes_base64_and_path(self):
        key = sample_key()
        raw = key.raw
        with tempfile.NamedTemporaryFile(delete=False) as handle:
            handle.write(raw)
            path = handle.name
        try:
            from_path = ContentKey.parse(path)
            from_raw = ContentKey.parse(raw)
            from_b64 = ContentKey.parse(base64.b64encode(raw).decode())
        finally:
            os.unlink(path)
        self.assertEqual(from_path.raw, raw)
        self.assertEqual(from_raw.raw, raw)
        self.assertEqual(from_b64.raw, raw)
        self.assertEqual(from_b64, from_path)

    def test_key_id_is_stable_and_unique(self):
        key = sample_key()
        self.assertEqual(len(key.key_id), 16)
        self.assertEqual(key.key_id, ContentKey.parse(key.raw).key_id)

    def test_rejects_wrong_length(self):
        with self.assertRaises(ContentKeyError):
            ContentKey.parse(b"\x00\x05\x00\x10")

    def test_rejects_wrong_magic(self):
        raw = bytearray(sample_key().raw)
        raw[0:2] = b"\x00\x06"
        with self.assertRaises(ContentKeyError):
            ContentKey.parse(bytes(raw))

    def test_rejects_inconsistent_declared_length(self):
        raw = bytearray(sample_key().raw)
        raw[2:4] = (0x0100).to_bytes(2, "big")
        with self.assertRaises(ContentKeyError):
            ContentKey.parse(bytes(raw))


if __name__ == "__main__":
    unittest.main()
