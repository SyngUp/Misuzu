"""Deep stage tests: content key -> 10,684-byte arena."""

import sys
import unittest

from misuzu import Arena, ContentKey, DeviceIdentity
from misuzu.deep import DEFAULT_ENGINE, ENGINES, deep_inputs, derive_arena
from misuzu.errors import ArenaError
from misuzu.deep.inputs import C_MAT


def synthetic_key(seed=7):
    body = bytes((i * seed + 3) & 0xFF for i in range(448))
    return ContentKey.from_bytes(b"\x00\x05\x01\xc0" + body)


IDENTITY = DeviceIdentity(
    android_id=bytes.fromhex("0011223344556677"),
    device_id=b"TESTSERIAL000001",
    cert_part2=bytes(range(20)),
)


class DeepStageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = synthetic_key()
        cls.inputs = deep_inputs(cls.key, identity=IDENTITY)
        cls.arena = derive_arena(cls.inputs)

    def test_arena_has_the_documented_size(self):
        self.assertIsInstance(self.arena, bytes)
        self.assertEqual(len(self.arena), 10684)

    def test_inputs_are_deterministic(self):
        again = deep_inputs(self.key, identity=IDENTITY)
        self.assertEqual(again.mat16, self.inputs.mat16)
        self.assertEqual(again.mat16_67, self.inputs.mat16_67)
        self.assertEqual(again.b1, self.inputs.b1)
        self.assertEqual(len(self.inputs.mat16), 16)
        self.assertEqual(len(C_MAT), 16)

    def test_derivation_is_deterministic(self):
        self.assertEqual(derive_arena(deep_inputs(self.key, identity=IDENTITY)), self.arena)

    def test_default_engine_is_the_only_engine(self):
        self.assertEqual(ENGINES, ("aot",))
        self.assertEqual(DEFAULT_ENGINE, "aot")

    def test_unknown_engine_is_rejected(self):
        with self.assertRaises(ArenaError):
            derive_arena(self.inputs, engine="interp")

    def test_arena_wrapper_agrees_with_the_deep_stage(self):
        image = Arena.from_content_key(self.key, identity=IDENTITY)
        self.assertEqual(image.raw, self.arena)
        self.assertEqual(Arena.from_bytes(self.arena).pair, image.pair)

    def test_different_keys_give_different_arenas(self):
        other = derive_arena(deep_inputs(synthetic_key(11), identity=IDENTITY))
        self.assertNotEqual(other, self.arena)

    def test_no_emulator_is_imported(self):
        for name in ("unicorn", "qiling", "capstone"):
            self.assertNotIn(name, sys.modules)


if __name__ == "__main__":
    unittest.main()
