"""Tests for the 820-byte extended video persistent-key unwrap."""

import unittest

from misuzu import TagError, aes, tag


class VideoPersistentKeyTests(unittest.TestCase):
    def _build(self, key1: bytes, plain: bytes) -> bytes:
        # Build stage1 = [16B head][enc(key3, IV2B, plain)][key2]
        key2 = bytes(range(0x40, 0x50))
        head = bytes(range(0x10))
        key3 = aes.cbc_decrypt(key2, tag.IV2A, head)
        middle = aes.cbc_encrypt(key3, tag.IV2B, plain)
        stage1 = head + middle + key2
        self.assertEqual(len(stage1), 816)
        body = aes.cbc_encrypt(key1, tag.IV1, stage1)
        return b"\x00\x05\x03\x30" + body

    def test_unwrap_roundtrip_and_skd_uri(self) -> None:
        key1 = bytes(range(0x20, 0x30))
        plain = bytearray(784)
        plain[0:4] = b"\x01\x00\x04\x00"
        uri = b"skd://itunes.apple.com/p828454411/c0"
        plain[64 : 64 + len(uri)] = uri
        blob = self._build(key1, bytes(plain))
        out = tag.unwrap_video_persistent_key(blob, key1)
        self.assertEqual(out.plain, bytes(plain))
        self.assertEqual(out.skd_uri, uri.decode("ascii"))
        self.assertEqual(out.key1, key1)
        self.assertEqual(len(out.stage1), 816)
        self.assertEqual(len(out.key2), 16)
        self.assertEqual(len(out.key3), 16)

    def test_rejects_malformed_lengths(self) -> None:
        with self.assertRaises(TagError):
            tag.unwrap_video_persistent_key(b"\x00\x05\x03\x30" + b"\x00" * 16, bytes(16))
        with self.assertRaises(TagError):
            tag.unwrap_video_persistent_key(b"\x00\x05\x03\x30" + b"\x00" * 816, b"short")
        bad_header = b"\x00\x05\x01\xd0" + b"\x00" * 816
        with self.assertRaises(TagError):
            tag.unwrap_video_persistent_key(bad_header, bytes(16))


if __name__ == "__main__":
    unittest.main()
