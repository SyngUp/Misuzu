"""Command line interface for Misuzu."""

from __future__ import annotations

import argparse
import hashlib
import sys

from . import aes, prf
from .arena import Arena
from .contentkey import ContentKey
from .ctx import pair_from_arena
from .deep import deep_inputs, derive_arena
from .errors import MisuzuError
from .pipeline import build_template
from .tag import DeviceIdentity, derive_key1, derive_tag
from .template import MAGIC, Template

__all__ = ["main"]


def _identity_args(parser: argparse.ArgumentParser, suppress: bool = False) -> None:
    default = argparse.SUPPRESS if suppress else None
    parser.add_argument(
        "--identity",
        default=default,
        metavar="FILE",
        help="JSON file with key1_salt / device_id / cert_oid",
    )
    parser.add_argument("--key1-salt", default=default, help="8-byte KEY1 salt, bytes 16..23 of the KEY1 SHA-1 input (16 hex chars)")
    parser.add_argument("--device-id", default=default, help="device_infos string (8..80 bytes)")
    parser.add_argument("--cert", default=default, help="FairPlay leaf certificate (DER)")
    parser.add_argument("--cert-oid", default=default, help="20-byte hex cert OID payload")


def _identity_from(a) -> DeviceIdentity:
    """Assemble the device identity from arguments; there is no built-in one."""
    path = getattr(a, "identity", None)
    if path:
        return DeviceIdentity.from_json(path)
    raw_oid = getattr(a, "cert_oid", None)
    cert = getattr(a, "cert", None)
    missing = []
    if not getattr(a, "key1_salt", None):
        missing.append("--key1-salt")
    if not getattr(a, "device_id", None):
        missing.append("--device-id")
    if not (raw_oid or cert):
        missing.append("--cert or --cert-oid")
    if missing:
        raise MisuzuError(
            "device identity required: pass --identity FILE, or supply %s "
            "(no built-in default)" % ", ".join(missing)
        )
    return DeviceIdentity.load(
        key1_salt=a.key1_salt,
        device_id=a.device_id,
        cert_part2=bytes.fromhex(raw_oid) if raw_oid else None,
        cert_path=cert,
    )


def _arena_from(a) -> Arena:
    if a.arena:
        return Arena.from_file(a.arena)
    if a.seed:
        return Arena.from_seed_hex(a.seed)
    if a.pair:
        parts = [p.strip() for p in a.pair.split(",")]
        if len(parts) != 2:
            raise MisuzuError("--pair expects two integers: A,B")
        return Arena.from_pair(int(parts[0], 0), int(parts[1], 0))
    # None asks build_template to derive the arena from the content key.
    return None


def _read_bytes(arg: str) -> bytes:
    """Read a file path, or decode the argument itself as hex."""
    try:
        with open(arg, "rb") as handle:
            return handle.read()
    except OSError:
        return bytes.fromhex(arg.strip())


def _write_stdout_bytes(data: bytes) -> None:
    """Write raw bytes, falling back to text when stdout has no buffer."""
    buffer = getattr(sys.stdout, "buffer", None)
    if buffer is None:
        sys.stdout.write(data.decode("latin-1"))
        return
    buffer.write(data)
    buffer.flush()


def cmd_build(a) -> int:
    ck = ContentKey.parse(a.content_key)
    arena = _arena_from(a)
    tag = bytes.fromhex(a.tag) if a.tag else None
    result = build_template(
        ck,
        arena,
        tag=tag,
        identity=None if tag is not None else _identity_from(a),
    )
    blob = result.to_bytes()
    if a.output:
        with open(a.output, "wb") as handle:
            handle.write(blob)
        print("wrote %s (%d bytes)" % (a.output, len(blob)))
    else:
        _write_stdout_bytes(blob)
    if a.verbose:
        print(result.summary(), file=sys.stderr)
    return 0


def cmd_arena(a) -> int:
    inputs = deep_inputs(ContentKey.parse(a.content_key), identity=_identity_from(a))
    arena = derive_arena(inputs)
    print("size     %d" % len(arena))
    print("md5      %s" % hashlib.md5(arena).hexdigest())
    image = Arena.from_bytes(arena)
    print("words    a=0x%08x b=0x%08x" % (image.slot_a, image.slot_b))
    print("selector (%d,%d)" % pair_from_arena(image.slot_a, image.slot_b))
    if a.compare:
        with open(a.compare, "rb") as handle:
            expected = handle.read()
        if len(arena) != len(expected):
            print("compare  %s: length %d != %d" % (a.compare, len(arena), len(expected)))
        else:
            diff = sum(1 for x, y in zip(arena, expected) if x != y)
            print(
                "compare  %s: %s"
                % (a.compare, "identical" if diff == 0 else "%d differing bytes" % diff)
            )
    if a.output:
        with open(a.output, "wb") as handle:
            handle.write(arena)
        print("wrote %s (%d bytes)" % (a.output, len(arena)))
    if a.verbose:
        print("tag      %s" % inputs.tag.hex(), file=sys.stderr)
        print("mat16    %s" % inputs.mat16.hex(), file=sys.stderr)
        print("b1       %s" % inputs.b1.hex(), file=sys.stderr)
    return 0


def cmd_tag(a) -> int:
    ck = ContentKey.parse(a.content_key)
    identity = _identity_from(a)
    tag = derive_tag(ck, identity=identity)
    print(tag.hex())
    if a.verbose:
        device = identity.device_id.decode("ascii", "replace")
        print("device_id %s" % device, file=sys.stderr)
        print("tail1     %s" % prf.derive_tail1(identity.device_id).hex(), file=sys.stderr)
        print("key1      %s" % derive_key1(identity).hex(), file=sys.stderr)
    return 0


def cmd_decrypt(a) -> int:
    template = Template.from_file(a.template)
    plaintext = template.decrypt(_read_bytes(a.sample))
    if a.output:
        with open(a.output, "wb") as handle:
            handle.write(plaintext)
        print("wrote %s (%d bytes)" % (a.output, len(plaintext)))
    else:
        _write_stdout_bytes(plaintext)
    if a.verbose:
        digest = hashlib.sha256(plaintext).hexdigest()
        print("plaintext %d bytes sha256 %s" % (len(plaintext), digest), file=sys.stderr)
    return 0


def cmd_info(a) -> int:
    tpl = Template.from_file(a.template)
    print("magic    %s" % MAGIC.decode())
    print("size     %d" % len(tpl))
    print("tag      %s" % tpl.tag.hex())
    for name, value in tpl.header_dict().items():
        print("%-8s 0x%016x" % (name, value))
    print("ctx      %d bytes" % len(tpl.ctx))
    print("state    %d bytes" % len(tpl.state))
    print("state[0x1de0:0x1de8] %s" % tpl.state[0x1DE0:0x1DE8].hex())
    print("state[0x1bf0]       0x%02x" % tpl.state[0x1BF0])
    print("state[0x1e78]       0x%02x" % tpl.state[0x1E78])
    return 0


FIPS197_PLAINTEXT = bytes.fromhex("00112233445566778899aabbccddeeff")
FIPS197_KEY = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
FIPS197_CIPHER = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
TAIL1_DEVICE = b"0000000000000000"
TAIL1_WANT = bytes.fromhex("8b8b4e6a39ef24afd3bd1de82b7c0ccebfd0")


def cmd_selftest(a) -> int:
    failures = []
    got = aes.encrypt_block(FIPS197_KEY, FIPS197_PLAINTEXT)
    if got != FIPS197_CIPHER:
        failures.append("AES-128 FIPS-197 encrypt: got %s" % got.hex())
    if aes.decrypt_block(FIPS197_KEY, FIPS197_CIPHER) != FIPS197_PLAINTEXT:
        failures.append("AES-128 inverse round trip")
    iv = bytes(range(16))
    data = bytes(range(64))
    if aes.cbc_decrypt(FIPS197_KEY, iv, aes.cbc_encrypt(FIPS197_KEY, iv, data)) != data:
        failures.append("AES-128-CBC round trip")
    tail = prf.derive_tail1(TAIL1_DEVICE)
    if tail != TAIL1_WANT:
        failures.append("tail1 PRF vector: got %s" % tail.hex())
    if failures:
        for item in failures:
            print("FAIL %s" % item)
        return 1
    print("selftest ok: AES-128 FIPS-197, CBC round trip, tail1 PRF")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="misuzu",
        description="Derive Apple KD decryption templates from a content key",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_build = sub.add_parser("build", help="content key + arena -> template")
    p_build.add_argument("content_key", help="452-byte content key (raw, base64 or path)")
    p_build.add_argument(
        "--arena",
        help="arena image (10684 bytes); omit to derive it from the content key",
    )
    p_build.add_argument("--seed", help="8-byte hex device seed")
    p_build.add_argument("--pair", help="two arena words, e.g. 1234,5678")
    p_build.add_argument("--tag", help="16-byte hex tag (skips derivation)")
    p_build.add_argument("-o", "--output", help="output .tpl path")
    p_build.add_argument("-v", "--verbose", action="store_true")
    _identity_args(p_build)
    p_build.set_defaults(func=cmd_build)

    p_arena = sub.add_parser("arena", help="content key -> 10684-byte arena")
    p_arena.add_argument("content_key", help="452-byte content key (raw, base64 or path)")
    p_arena.add_argument("-o", "--output", help="output .arena path")
    p_arena.add_argument("--compare", help="compare with an existing .arena file")
    p_arena.add_argument("-v", "--verbose", action="store_true")
    _identity_args(p_arena)
    p_arena.set_defaults(func=cmd_arena)

    p_tag = sub.add_parser("tag", help="content key -> 16-byte album tag")
    p_tag.add_argument("content_key", help="452-byte content key (raw, base64 or path)")
    p_tag.add_argument("-v", "--verbose", action="store_true")
    _identity_args(p_tag)
    p_tag.set_defaults(func=cmd_tag)

    p_dec = sub.add_parser("decrypt", help="template + sample -> plaintext")
    p_dec.add_argument("template", help="path to a 41264-byte .tpl")
    p_dec.add_argument("sample", help="hex ciphertext or a file holding it")
    p_dec.add_argument("-o", "--output", help="output path")
    p_dec.add_argument("-v", "--verbose", action="store_true")
    p_dec.set_defaults(func=cmd_decrypt)

    p_info = sub.add_parser("info", help="inspect an existing template")
    p_info.add_argument("template", help="path to a 41264-byte .tpl")
    p_info.set_defaults(func=cmd_info)

    p_self = sub.add_parser("selftest", help="run the built-in crypto vectors")
    p_self.set_defaults(func=cmd_selftest)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (MisuzuError, FileNotFoundError, OSError) as exc:
        print("misuzu: %s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
