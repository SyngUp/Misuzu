"""Pipeline tests: content key + arena -> template, on synthetic input."""

import unittest

from misuzu import (
    Arena,
    ContentKey,
    DeviceIdentity,
    MisuzuError,
    TagError,
    Template,
    build_template,
)
from misuzu.pipeline import build_template_bytes
from misuzu.template import MAGIC, TOTAL_LEN


def synthetic_key(seed=7):
    body = bytes((i * seed + 3) & 0xFF for i in range(448))
    return ContentKey.from_bytes(b"\x00\x05\x01\xc0" + body)


IDENTITY = DeviceIdentity(
    android_id=bytes.fromhex("0011223344556677"),
    device_id=b"TESTSERIAL000001",
    cert_part2=bytes(range(20)),
)


class PipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = synthetic_key()
        cls.arena = Arena.from_content_key(cls.key, identity=IDENTITY)
        cls.result = build_template(cls.key, cls.arena, identity=IDENTITY)
        cls.blob = cls.result.to_bytes()

    def test_build_produces_the_documented_size(self):
        self.assertEqual(len(self.blob), TOTAL_LEN)
        self.assertEqual(len(self.blob), 41264)
        self.assertEqual(self.blob[:8], MAGIC)
        self.assertEqual(len(Template.parse(self.blob)), TOTAL_LEN)

    def test_tag_is_the_first_context_bytes(self):
        self.assertEqual(self.result.tag, self.result.template.ctx[:16])
        self.assertEqual(self.result.tag, self.blob[0x30:0x40])

    def test_build_is_deterministic(self):
        again = build_template(self.key, self.arena, identity=IDENTITY)
        self.assertEqual(again.to_bytes(), self.blob)
        self.assertEqual(again.tag, self.result.tag)

    def test_derived_arena_matches_an_explicit_one(self):
        derived = build_template(self.key, identity=IDENTITY)
        self.assertTrue(derived.derived_arena)
        self.assertFalse(self.result.derived_arena)
        self.assertEqual(derived.to_bytes(), self.blob)

    def test_arena_argument_accepts_raw_bytes(self):
        from_bytes = build_template(self.key, self.arena.raw, identity=IDENTITY)
        self.assertEqual(from_bytes.to_bytes(), self.blob)

    def test_identity_is_mandatory(self):
        with self.assertRaises(TagError):
            build_template(self.key, self.arena)

    def test_explicit_tag_skips_derivation(self):
        tag = bytes(range(16))
        result = build_template(self.key, self.arena, tag=tag)
        self.assertEqual(result.tag, tag)
        self.assertEqual(result.key1, b"")
        self.assertEqual(result.to_bytes()[0x30:0x40], tag)

    def test_explicit_tag_must_be_sixteen_bytes(self):
        with self.assertRaises(MisuzuError):
            build_template(self.key, self.arena, tag=b"\x00" * 8)

    def test_build_template_bytes_matches(self):
        self.assertEqual(
            build_template_bytes(self.key, self.arena, identity=IDENTITY), self.blob
        )


if __name__ == "__main__":
    unittest.main()
