#!/usr/bin/env python3
"""End-to-end demo: content key -> arena -> template -> plaintext.

    python3 examples/demo.py probe.key --identity identity.json
    python3 examples/demo.py probe.key --identity identity.json --sample sample.bin

The arena is derived from the content key unless --arena points at an existing
one. The device identity comes from --identity (a JSON file holding android_id,
device_id and cert_oid) or from the MISUZU_IDENTITY environment variable.
"""

import argparse
import hashlib
import os
import sys

import misuzu


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="build a KD template and optionally decrypt a sample"
    )
    parser.add_argument("content_key", help="452-byte content key (raw, base64 or path)")
    parser.add_argument(
        "--identity",
        default=os.environ.get("MISUZU_IDENTITY"),
        help="identity JSON; defaults to $MISUZU_IDENTITY",
    )
    parser.add_argument("--arena", help="existing 10684-byte arena (derived when omitted)")
    parser.add_argument("--sample", help="ciphertext file to decrypt")
    parser.add_argument("-o", "--output", help="write the template here")
    args = parser.parse_args(argv)

    if not args.identity:
        parser.error("an identity is required: pass --identity FILE or set MISUZU_IDENTITY")

    key = misuzu.ContentKey.parse(args.content_key)
    identity = misuzu.DeviceIdentity.from_json(args.identity)
    if args.arena:
        arena = misuzu.Arena.from_file(args.arena)
    else:
        arena = misuzu.Arena.from_content_key(key, identity=identity)
    result = misuzu.build_template(key, arena, identity=identity)
    blob = result.to_bytes()

    print("device      %s" % identity.device_id.decode("ascii", "replace"))
    print("arena       %d bytes%s" % (len(arena), "" if args.arena else " (derived)"))
    print("tag         %s" % result.tag.hex())
    print("pair        (%d, %d)" % result.pair)
    print("template    %d bytes" % len(blob))
    header = " ".join("%s=0x%x" % item for item in result.template.header_dict().items())
    print("header      %s" % header)

    if args.output:
        with open(args.output, "wb") as handle:
            handle.write(blob)
        print("wrote       %s" % args.output)

    if args.sample:
        with open(args.sample, "rb") as handle:
            sample = handle.read()
        plaintext = result.decrypt(sample)
        print("sample      %d bytes -> %d bytes" % (len(sample), len(plaintext)))
        print("sha256      %s" % hashlib.sha256(plaintext).hexdigest())
        print("plaintext   %s ..." % plaintext[:24].hex())
    return 0


if __name__ == "__main__":
    sys.exit(main())
