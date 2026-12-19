"""Tests for the pure-Python lifted video KD VM (requires local data bundle)."""
import os
import unittest
from pathlib import Path

from misuzu import video_vm


@unittest.skipUnless(
    os.environ.get("MISUZU_VIDEO_VM_SLOW") == "1"
    and (video_vm.DATA_DIR / "insns.z").exists(),
    "slow VM run; set MISUZU_VIDEO_VM_SLOW=1 with the local data bundle",
)
class VideoVmSlowTests(unittest.TestCase):
    def test_kd_process_success_and_ksa(self):
        video_vm._load_data()
        def rd(addr, n):
            out = bytearray()
            while n:
                page = addr & ~0xFFF
                off = addr & 0xFFF
                take = min(n, 0x1000 - off)
                out += video_vm.PAGES[page][off:off + take]
                addr += take
                n -= take
            return bytes(out)
        pk = rd(video_vm.PK_PTR, 820)
        at = 0x9A79EB32FBD50C9E
        res = video_vm.run_kd_process(pk, at, video_vm.DEFAULT_SESSION_FILES)
        self.assertEqual(res.status, 0)
        self.assertEqual(len(res.ksa_context), video_vm.KSA_LEN)
        # small KSA tables are stable for this key/device across sessions.
        base = video_vm.KSA_BASE
        tables = [res.ksa_context[o:o + 0x100] for o in
                  (0x1060, 0x1600, 0x1710, 0x1c40, 0x22b0, 0x23c0, 0x24d0, 0x2a10)]
        self.assertTrue(all(len(set(t)) == 256 for t in tables))


if __name__ == "__main__":
    unittest.main()
