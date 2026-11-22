"""CLI tests on synthetic files: build, info, tag, arena, decrypt."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

from misuzu import Arena, ContentKey, DeviceIdentity, build_template, derive_tag

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

IDENTITY_DATA = {
    "android_id": "0011223344556677",
    "device_id": "TESTSERIAL000001",
    "cert_oid": "000102030405060708090a0b0c0d0e0f10111213",
}
IDENTITY = DeviceIdentity.from_json(IDENTITY_DATA)


def synthetic_key_bytes(seed=7):
    body = bytes((i * seed + 3) & 0xFF for i in range(448))
    return b"\x00\x05\x01\xc0" + body


class CliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = ContentKey.from_bytes(synthetic_key_bytes())
        cls.arena = Arena.from_content_key(cls.key, identity=IDENTITY)
        cls.result = build_template(cls.key, cls.arena, identity=IDENTITY)

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="misuzu-cli-")
        self.key_path = os.path.join(self.dir, "probe.key")
        with open(self.key_path, "wb") as handle:
            handle.write(synthetic_key_bytes())
        self.identity_path = os.path.join(self.dir, "identity.json")
        with open(self.identity_path, "w", encoding="utf-8") as handle:
            json.dump(IDENTITY_DATA, handle)
        self.env = dict(os.environ, PYTHONPATH=ROOT)

    def run_cli(self, args):
        return subprocess.run(
            [sys.executable, "-m", "misuzu.cli"] + args,
            capture_output=True,
            text=True,
            env=self.env,
            cwd=self.dir,
        )

    def test_selftest(self):
        done = self.run_cli(["selftest"])
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("selftest ok", done.stdout)

    def test_build_writes_a_template(self):
        out = os.path.join(self.dir, "out.tpl")
        done = self.run_cli(
            ["build", self.key_path, "--identity", self.identity_path, "-o", out]
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(os.path.getsize(out), 41264)

    def test_info_reports_the_tag(self):
        out = os.path.join(self.dir, "out.tpl")
        self.run_cli(["build", self.key_path, "--identity", self.identity_path, "-o", out])
        done = self.run_cli(["info", out])
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn(self.result.tag.hex(), done.stdout)

    def test_tag_matches_the_api(self):
        done = self.run_cli(["tag", self.key_path, "--identity", self.identity_path])
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.strip(), derive_tag(self.key, identity=IDENTITY).hex())

    def test_decrypt_writes_the_plaintext(self):
        out = os.path.join(self.dir, "out.tpl")
        self.run_cli(["build", self.key_path, "--identity", self.identity_path, "-o", out])
        sample_path = os.path.join(self.dir, "sample.bin")
        sample = bytes((i * 13 + 5) & 0xFF for i in range(4096))
        with open(sample_path, "wb") as handle:
            handle.write(sample)
        plain_path = os.path.join(self.dir, "out.bin")
        done = self.run_cli(["decrypt", out, sample_path, "-o", plain_path])
        self.assertEqual(done.returncode, 0, done.stderr)
        with open(plain_path, "rb") as handle:
            plaintext = handle.read()
        self.assertEqual(plaintext, self.result.decrypt(sample))

    def test_arena_command_writes_an_arena(self):
        out = os.path.join(self.dir, "out.arena")
        done = self.run_cli(
            ["arena", self.key_path, "--identity", self.identity_path, "-o", out]
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(os.path.getsize(out), 10684)

    def test_identity_is_required(self):
        done = self.run_cli(["build", self.key_path])
        self.assertEqual(done.returncode, 2)
        self.assertIn("identity", done.stderr)

    def test_verify_command_is_gone(self):
        done = self.run_cli(["verify"])
        self.assertEqual(done.returncode, 2)

    def test_removed_engine_option_is_rejected(self):
        done = self.run_cli(["build", self.key_path, "--engine", "interp"])
        self.assertEqual(done.returncode, 2)


if __name__ == "__main__":
    unittest.main()
