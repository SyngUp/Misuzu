"""Unit tests for the pure-Python HLS video sample adapter."""
from __future__ import annotations

import unittest
from unittest import mock

from misuzu import video_hls


class VideoHlsAdapterTests(unittest.TestCase):
    def test_pack_unpack_roundtrip(self):
        samples = [b"", b"abc", bytes(range(256))]
        self.assertEqual(video_hls.unpack_samples(video_hls.pack_samples(samples)), samples)

    def test_unpack_rejects_truncated_and_trailing(self):
        with self.assertRaises(ValueError):
            video_hls.unpack_samples(b"\x04\x00\x00\x00ab")
        with self.assertRaises(ValueError):
            video_hls.unpack_samples(b"\x01\x00\x00\x00aX")

    def test_fake_buffer_and_reassembly(self):
        raw = bytes(range(90))
        sample = video_hls.HlsSample(raw, ((10, 80),))
        fake = video_hls.build_hls_fake_buffer(sample)
        self.assertEqual(len(fake), 36 + 80)
        self.assertEqual(fake[:4], (32 + 80).to_bytes(4, "big"))
        self.assertEqual(fake[4], 0x21)
        # Simulate NfcR modifying exactly the 16-byte encrypted blocks of the
        # protected range (1:9 cbcs pattern) while leaving the prefix alone.
        changed = bytearray(fake)
        for offset in range(0, 80, 160):
            for index in range(offset, min(offset + 16, 80)):
                changed[36 + index] ^= 0x5A
        restored = video_hls.apply_hls_decrypted(sample, bytes(changed))
        self.assertEqual(restored[:10], raw[:10])
        self.assertEqual(restored[10:26], bytes(b ^ 0x5A for b in raw[10:26]))
        self.assertEqual(restored[26:90], raw[26:90])

    def test_multiple_subsamples_scatter(self):
        raw = bytes(range(60))
        sample = video_hls.HlsSample(raw, ((5, 20), (3, 32)))
        fake = video_hls.build_hls_fake_buffer(sample)
        self.assertEqual(fake[36:36 + 52], raw[5:25] + raw[28:60])
        out = bytearray(fake)
        out[36:36 + 52] = bytes(b ^ 0xFF for b in fake[36:36 + 52])
        restored = video_hls.apply_hls_decrypted(sample, bytes(out))
        self.assertEqual(restored[:5], raw[:5])
        self.assertEqual(restored[5:25], bytes(b ^ 0xFF for b in raw[5:25]))
        self.assertEqual(restored[25:28], raw[25:28])
        self.assertEqual(restored[28:], bytes(b ^ 0xFF for b in raw[28:]))

    def test_decrypt_hls_samples_uses_fake_buffers(self):
        sample = video_hls.HlsSample(bytes(range(20)), ((4, 16),))
        fake = video_hls.build_hls_fake_buffer(sample)
        echoed = bytearray(fake)
        echoed[36:36 + 16] = bytes(b ^ 0x33 for b in fake[36:36 + 16])
        with mock.patch.object(video_hls, "decrypt_samples", return_value=[bytes(echoed)]) as called:
            result = video_hls.decrypt_hls_samples(
                [sample], session_dir="/tmp/session", adam_id="1", key_uri="skd://x/c0"
            )
        called.assert_called_once()
        self.assertEqual(result[0][:4], bytes(range(4)))
        self.assertEqual(result[0][4:], bytes(b ^ 0x33 for b in sample.sample[4:]))

    def test_subsample_buffer_pads_trailing_encrypted_block(self):
        sample = video_hls.HlsSample(b"a" * 176, ((0, 176),))
        buffers = video_hls._subsample_buffers(sample)
        self.assertEqual(len(buffers), 1)
        start, length, fake = buffers[0]
        self.assertEqual((start, length), (0, 176))
        self.assertEqual(len(fake), 36 + 176 + 16)
        self.assertEqual(fake[-16:], b"\x00" * 16)

    def test_decrypt_hls_samples_isolates_each_subsample(self):
        raw = bytes(range(60))
        sample = video_hls.HlsSample(raw, ((5, 20), (3, 32)))
        calls = []

        def fake_decrypt(buffers, **kwargs):
            calls.append(list(buffers))
            out = []
            for buf in buffers:
                changed = bytearray(buf)
                changed[36:] = bytes(b ^ 0xFF for b in buf[36:])
                out.append(bytes(changed))
            return out

        with mock.patch.object(video_hls, "decrypt_samples", side_effect=fake_decrypt):
            result = video_hls.decrypt_hls_samples(
                [sample], session_dir="/tmp/session", adam_id="1", key_uri="skd://x/c0"
            )
        self.assertEqual(len(calls[0]), 2)
        self.assertEqual(result[0][:5], raw[:5])
        self.assertEqual(result[0][5:25], bytes(b ^ 0xFF for b in raw[5:25]))
        self.assertEqual(result[0][25:28], raw[25:28])
        self.assertEqual(result[0][28:], bytes(b ^ 0xFF for b in raw[28:]))

    def test_parallel_workers_preserve_order(self):
        items = [b"a", b"b", b"c", b"d", b"e"]

        class FakePool:
            def __init__(self, *args, **kwargs):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def map(self, func, payloads):
                return [func(payload) for payload in payloads]

        with mock.patch.object(video_hls, "_run_vm_batch", side_effect=lambda chunk, **kw: chunk), \
             mock.patch.object(video_hls, "_run_vm_chunk", side_effect=lambda payload: [x.upper() for x in payload[1]]), \
             mock.patch.object(video_hls.concurrent.futures, "ProcessPoolExecutor", FakePool), \
             mock.patch.object(video_hls.multiprocessing, "get_all_start_methods", return_value=["fork"]), \
             mock.patch.object(video_hls.multiprocessing, "get_context", return_value=None):
            out = video_hls.decrypt_samples(
                items,
                session_dir="/tmp",
                adam_id="1",
                key_uri="skd://x/c0",
                workers=2,
            )
        self.assertEqual(out, [b"A", b"B", b"C", b"D", b"E"])

    def test_validate_rejects_bad_subsample_sum(self):
        sample = video_hls.HlsSample(b"abc", ((1, 1),))
        with self.assertRaises(ValueError):
            sample.validate()


if __name__ == "__main__":
    unittest.main()
