"""State program tests: (context, arena) -> 8,448-byte state."""

import unittest

from misuzu import Arena, ContentKey, DeviceIdentity, build_template
from misuzu.band import CTX_LEN, ST_LEN, run_state
from misuzu.errors import BandError
from misuzu.state import finalize_state


def synthetic_key(seed=7):
    body = bytes((i * seed + 3) & 0xFF for i in range(448))
    return ContentKey.from_bytes(b"\x00\x05\x01\xc0" + body)


IDENTITY = DeviceIdentity(
    android_id=bytes.fromhex("0011223344556677"),
    device_id=b"TESTSERIAL000001",
    cert_part2=bytes(range(20)),
)


class StateProgramTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = synthetic_key()
        cls.arena = Arena.from_content_key(cls.key, identity=IDENTITY)
        cls.result = build_template(cls.key, cls.arena, identity=IDENTITY)
        cls.ctx = cls.result.template.ctx
        cls.band_run = run_state(cls.ctx, cls.arena.raw)

    def test_state_has_the_documented_length(self):
        self.assertEqual(len(self.ctx), CTX_LEN)
        self.assertEqual(len(self.band_run.state), ST_LEN)
        self.assertEqual(len(self.band_run.state), 0x2100)

    def test_v18_is_a_byte(self):
        self.assertGreaterEqual(self.band_run.v18, 0)
        self.assertLessEqual(self.band_run.v18, 0xFF)

    def test_state_is_deterministic(self):
        again = run_state(self.ctx, self.arena.raw)
        self.assertEqual(again.state, self.band_run.state)
        self.assertEqual(again.v18, self.band_run.v18)

    def test_short_context_is_rejected(self):
        with self.assertRaises(BandError):
            run_state(bytes(16), self.arena.raw)

    def test_finalized_state_keeps_the_length(self):
        final = finalize_state(self.band_run.state, self.ctx, self.band_run.v18)
        self.assertEqual(len(final), ST_LEN)
        self.assertEqual(final, self.result.template.state)


if __name__ == "__main__":
    unittest.main()
