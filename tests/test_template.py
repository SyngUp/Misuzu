"""Template tests: layout, header derivation and serialisation."""

import struct
import unittest

from misuzu import Template, TemplateError
from misuzu.template import CTX_LEN, MAGIC, ST_LEN, TOTAL_LEN


def blob(ctx: bytes, state: bytes) -> Template:
    return Template.build(ctx, state)


class TemplateTests(unittest.TestCase):
    def setUp(self):
        self.ctx = bytearray(CTX_LEN)
        self.ctx[0:16] = bytes(range(16))
        self.ctx[0x2EE0:0x2FE0] = bytes((i * 3) & 0xFF for i in range(0x100))
        self.state = bytearray(ST_LEN)
        self.state[0x1C60:0x1C68] = struct.pack("<Q", 0x1122334455667788)
        self.state[0x1960] = 0x2A
        self.template = blob(bytes(self.ctx), bytes(self.state))

    def test_header_comes_from_state_and_ctx(self):
        self.assertEqual(self.template.header[0], 0x1122334455667788)
        self.assertEqual(self.template.header[1], self.ctx[0x2EE0 + 0x2A])
        self.assertEqual(self.template.header[2:], (0x40, 0, 0))

    def test_serialised_layout(self):
        raw = self.template.to_bytes()
        self.assertEqual(len(raw), TOTAL_LEN)
        self.assertEqual(len(raw), 41264)
        self.assertEqual(raw[0:8], MAGIC)
        self.assertEqual(struct.unpack_from("<5Q", raw, 8), self.template.header)
        self.assertEqual(raw[0x30:0x8030], bytes(self.ctx))
        self.assertEqual(raw[0x8030:], bytes(self.state))

    def test_parse_round_trip(self):
        parsed = Template.parse(self.template.to_bytes())
        self.assertEqual(parsed.to_bytes(), self.template.to_bytes())
        self.assertEqual(parsed.tag, bytes(range(16)))
        self.assertEqual(parsed.header_dict()["rcx"], 0x1122334455667788)

    def test_tag_is_the_ctx_head(self):
        self.assertEqual(self.template.tag, self.ctx[0:16])

    def test_rejects_wrong_length(self):
        with self.assertRaises(TemplateError):
            Template.parse(b"TMPL0001")

    def test_rejects_wrong_magic(self):
        raw = bytearray(self.template.to_bytes())
        raw[0:8] = b"TMPL0002"
        with self.assertRaises(TemplateError):
            Template.parse(bytes(raw))

    def test_rejects_wrong_ctx_or_state_size(self):
        with self.assertRaises(TemplateError):
            Template(ctx=b"\x00" * 16, state=bytes(ST_LEN))
        with self.assertRaises(TemplateError):
            Template(ctx=bytes(CTX_LEN), state=b"\x00" * 16)


if __name__ == "__main__":
    unittest.main()
