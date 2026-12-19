"""Tests for the fast pure-Python video KD table-block derivation."""
from __future__ import annotations

import hashlib
import unittest

from misuzu import video_kd_fast, solve_video_state


_BASE_PK_HEX = "00050330bfbd16db8bcffeb5ba7b8b367a0f229faa8e0737873064fb096b38b606983da30a01b3174760f8f25008df381dce377eece9fc11449d3f07c2a73938d6476e86ab867ffccf4a1e29b7cb06d6cf88a4d1254c78e6a6ea71567368876b54656b31f1b9261035092554b49778628a46151a1921803c18735dc30c7bff5b55f2e4d16fb9461c28fc9798208aadd0c8135e584393d49d574727deb242e041fe6de33b7f5fc25cfd67a2f263d37edd790297013ae79a137d84741a47eb4af056469d0e306a897c64f9a3b3f0f84edc754edae9dc942f888f57647cf54e223408f89cee082fdd89749bc053598ffe6de750508e5698900d978055c679c6b8a33a145169875d24106dc9f073f75efb4955d65c509b84f7c572312ea745bdd4d60beec14c314a814c3f73516e5b9070204a86a121bb56e1c49adb0dc6dec89cc0495dfaba8509b02b93e794768377b12b013d8b4066f1ded3d328c005d4214364fa2b02af9544ef838ea3e03f33080bf27f59cb6c67e963d463e85e31a5f747c921a49c0ff6b33447d6f0effe8ef1a43d2824d3738bce72e8a1f1dcfa7717edc3af473ebba06a4f55f56fd6b03af77adef93b3babaf7e1bc3a97e96571594dcb496ac392c122bb97d625bc9cadbf84501a2b5cfcf0e57e7b24328eae900708335dff940ff1927e105c42b0bbbff6de3448b7b07fda0969eeb36e572af50d629c5089c066872757ac1bfaf559a73d1870f3217f6025ae00c053195be9d4e048e948ea2bde9549737c2bcf77c59de600d256c2e5fa6954cd9a01e992d2474960e537dcfdb78f579b3b3cb6b66c6e4050d138adbe22850abec6aab5f1efba3f6f2ae4b3f511d6e162837a921e33dad017da3fd7af0006ef1392967395493492a2110c23242f4d1f6b8ab381928a8981c10bd37e78a4954755bfac9d5c94d1b4cceb5b1074a7f2c818316b1c6d63aca11176ad2a49706e82248a945c13b7502b11dd5b46fcc7e87a64a54cbb1237c9931da9a435f55577fac1cb088840ab6b8abb51ef2ce8300d4cbfa48b5fc53c445acc8113dfcb35d8ea50652551edfe77450df31733e7ddf45ec213b4864c5f6de9f1a4e028f91177ea249cb85f75cc7dc8bb42a113903ddf0db0f3aefbf5e6e2d89227860c28276"
_BASE_STATE_SHA256 = "a282814894545fdad6921116374c98bef5feaf961cd530260732eaaa7ce58e9b"


class VideoKdFastTests(unittest.TestCase):
    def test_static_vector(self) -> None:
        pk = bytes.fromhex(_BASE_PK_HEX)
        status, token, state = video_kd_fast.solve(pk)
        self.assertEqual(status, 0)
        self.assertEqual(token, 0x63EC0DB7)
        self.assertEqual(len(state), 0x12000)
        self.assertEqual(hashlib.sha256(state).hexdigest(), _BASE_STATE_SHA256)
        self.assertEqual(solve_video_state(pk), (status, token, state))

    def test_rejects_invalid_input(self) -> None:
        with self.assertRaises(TypeError):
            video_kd_fast.solve("not bytes")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            video_kd_fast.solve(b"\x00" * 819)
        with self.assertRaises(ValueError):
            video_kd_fast.solve(bytes.fromhex(_BASE_PK_HEX), extended_payload=b"short")
        with self.assertRaises(ValueError):
            video_kd_fast.solve(bytes.fromhex(_BASE_PK_HEX), key1=b"short")
