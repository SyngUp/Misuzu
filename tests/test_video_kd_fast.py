"""Tests for the fast pure-Python video KD table-block derivation."""
from __future__ import annotations

import hashlib
import unittest

from misuzu import derive_video_key, video_kd_fast, solve_video_state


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

class VideoKeyDerivationTests(unittest.TestCase):
    _C0_PAYLOAD_HEX = "c1b051be302ef95b90c55944105674d740c18c36af75c6d36f45d8a5968dead47d5156236a482a0c7a8a52ec9389dd78637a943d3955d13193ab0a0eaf4996002dbff790d98cf8cac278b6ad2d2db504979be370aaf47b3689b11498603471c61c966bc59e4a339e591868ba88e1dff261dcc2cd4d621d56290a933e17c99df7506d242e492c73de113d41148673a1c9c1814e3a50840d6a17437c3ee123b2a25edca46f571f69d48cd52947760ce740f99c398e25bac7d2cb097beddedc555fb44c9de874149966bf27735e847a050f011c5c4a4257058533393c5ca6dfbb04a36fd698816f67a717ce7e826480f3250828dc3061df8fd4df70eacfdd172e68d215129da64dcbc0191383984ca561c7224e9624fe5b1230b15cf6dd2f906010bb3bf63cd1fb25bfad30e6347ed3a0af36df88275d557ce36f5d0671c3833d78445d60b073489cf98e223bd71f8265e943d7b3f9fb57b503fa31d7f144b6de655a5dd94725ee79240bb324f71b256e1f19e8eb260d6726de4e8e207b448c7ee54dc5e0d3d7394ac5489397d5f2f685a1b6ddf8b466c6a318b778e4affa9e2d36b64e21116ebf546a4a14353fcc25787928492fa45a5a50638eda724f5aac2b67"
    _C1_PAYLOAD_HEX = "7bdfbe7b2d0cd9f996b6e60e0bb86f6d40f0b41fcc776018da872a690f181b5c21b008dafb8a71987a0f155cdff30864baf8e2d0873c79dd4e952efb4a0de5590cd858166f4e6db8c160ad95aa46749bc57fea0fc810d7c6aeef14869cc985d0e4e2820384a8da40049134531ce68e26b7ce85f76946395f9ba08c3c8177dec4c0dd8ff52eb086e0d7428d6323911bef80f314227e734f8cc946a6ee0c8d782c1788acaa25d8b76c4f6f09ad92518a5cecebddf512719c813e2c11865edbb498ee3a7580eab82eb65afdf429f3a84c254c4430746411f6958d3a95f8012f945d385620596b220180ec13798e0cd173689887428ea1c03f3a844f201c3d748f816cad1f04c232a092b1d1605daafd19beae5362643d2cc8a47b80a966fd215bbaa4b7f38b090a596ff35099458d8704746f14a5b948c2156e52c0d3e2ac0bbcf446a8ddb156aa65656a5d4c6d7165ab66da07b3eba0969099058f2c1e227828f655aee590e2dd5ed23cc9eb743756c8a81b5ff699ee90ac0bdec5c8a3e6c8cb33f377b19b5394df3bb50172fd3923748ea6be78b5ec4860b4a57bebde433a4a634a6ec01666213aa9ba74990a305ebd3557279195fb45375becc82268c72c3eeb"

    def test_derive_video_key_from_extended_payload(self) -> None:
        c0 = bytes.fromhex(self._C0_PAYLOAD_HEX)
        c1 = bytes.fromhex(self._C1_PAYLOAD_HEX)
        self.assertEqual(derive_video_key(c0), bytes.fromhex("7dba0311ee31b98e0ea8c804862a9020"))
        self.assertEqual(derive_video_key(c1), bytes.fromhex("279e560dbe116562bc1eda4707061c23"))
        # The payload alone determines the key; any valid wrapper yields the same key.
        self.assertEqual(derive_video_key(c0, persistent_key=bytes(820)), derive_video_key(c0))

    def test_derive_video_key_rejects_bad_payload(self) -> None:
        with self.assertRaises(TypeError):
            derive_video_key("not bytes")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            derive_video_key(b"short")
