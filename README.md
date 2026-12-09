# Misuzu

Misuzu rebuilds the Apple KD decryption pipeline in pure Python. From a content
key it derives the album tag, the 10,684-byte arena and the 41,264-byte template
a stock decoder expects; given that template and a ciphertext sample it returns
the plaintext. No native libraries, no emulator, no subprocesses.

```
content key --+--> tag --> kdContext --> state --> template --> plaintext
               +--> arena ------^
```

The arena can be supplied (a capture, a device seed, two slot words) or derived
from the content key, so a content key alone is enough to walk the whole chain.

The project is named after [Misuzu Hataya(秦谷美鈴)](https://bangumi.tv/character/156519).

## Install

```sh
python3 -m pip install .
misuzu selftest
```

Python 3.10 or newer. There are no runtime dependencies.

## Quickstart

```python
import misuzu

key = misuzu.ContentKey.parse("probe.key")        # 452 bytes, raw or base64

identity = misuzu.DeviceIdentity.from_json("identity.json")

result = misuzu.build_template(key, identity=identity)         # arena derived from the key
result = misuzu.build_template(key, arena, identity=identity)  # or pass a known arena

blob = result.to_bytes()                          # 41264-byte template
plaintext = result.decrypt(sample)                # decrypt anything with it
```

Deriving the arena takes about 4 ms; the first call in a process adds a few
milliseconds while the kernel is compiled. Nothing else is needed.

If the album tag is already known, skip its derivation:

```python
misuzu.build_template(key, arena, tag=bytes.fromhex("..."))
```

A device can also be described by its eight-byte seed, which is the two
significant arena words, or by the pair itself:

```python
arena = misuzu.Arena.from_seed_hex("0011223344556677")  # any eight-byte seed
arena = misuzu.Arena.from_pair(0x4B3B6997, 0x9ACB3438)  # raw slot words
arena = misuzu.Arena.from_content_key(key, identity=identity)  # same as build_template(key)
```

## Command line

```sh
misuzu selftest                                # built-in crypto vectors
misuzu tag    probe.key --identity identity.json -v
misuzu arena  probe.key --identity identity.json -o dev.arena
misuzu build  probe.key --identity identity.json -o album.tpl -v
misuzu build  probe.key --identity identity.json --arena dev.arena -o album.tpl
misuzu build  probe.key --identity identity.json --seed 0011223344556677 -o album.tpl
misuzu build  probe.key --identity identity.json --pair 183,947 -o album.tpl
misuzu info   album.tpl                        # header, tag, state fields
misuzu decrypt album.tpl sample.bin -o out.bin -v
```

## Device identity

Tag derivation needs device key material, and there is no built-in default:
every command that produces or checks a tag takes `--identity FILE`, and
`build_template()` takes `identity=`. If you hold the pieces separately, the
individual `--key1-salt`, `--device-id`, `--cert` and `--cert-oid` flags still
work. The JSON keys are `key1_salt`, `device_id` and either `cert_oid` or a
`cert_path` to a DER certificate.

## Arena derivation

The arena is not captured data: the content key determines it. Derivation runs a
kernel that lives inside the package, so it is offline, deterministic and needs
no external file.

## Stages

| stage | module | input | output |
| --- | --- | --- | --- |
| tail1 PRF | `misuzu.prf` | device_infos string (8..80 bytes) | 18-byte tail1 |
| tag | `misuzu.tag` | content key + device identity | 16-byte tag |
| arena | `misuzu.deep` | content key | 10,684-byte arena |
| context | `misuzu.ctx` | tag + arena pair | 32 KiB kdContext |
| state | `misuzu.band` | context + arena | 8448-byte state |
| template | `misuzu.template` | context + state | 41264-byte blob |
| decode | `misuzu.decode` | template + ciphertext | plaintext |

## Layouts

Content key, 452 bytes: two format bytes `00 05`, a big-endian payload length of
448, then 28 AES blocks of wrapped key material.

Arena, 10,684 bytes: an opaque image whose significant words follow from the
content key, which is why it can be derived instead of supplied.

Template, 41,264 bytes:

| offset | size | contents |
| --- | --- | --- |
| 0x0000 | 8 | magic `TMPL0001` |
| 0x0008 | 40 | five little-endian u64 words: rcx, rax, rdx, r9, rbp |
| 0x0030 | 32768 | kdContext, whose first 16 bytes are the album tag |
| 0x8030 | 8448 | decryption state |

## Tests

```sh
PYTHONPATH=. python3 -m unittest discover -s tests   # 59 tests
```

The suite is self-contained: it builds its own content key and device identity
and checks structure and determinism (template length and magic, tag placement,
derived arena against an explicitly supplied arena, absence of a default
identity, state length, decryption round trips). No sample data is needed, so
nothing has to ship with the package to run it.

## Documentation

| file | contents |
| --- | --- |
| `README.zh-CN.md` | Chinese version of this file |
| `docs/ARCHITECTURE.zh-CN.md` | stage-by-stage overview and guarantees (Chinese) |

## License

MIT. See `LICENSE`. This implementation targets format interoperability and
security research; check that your use is permitted where you are.
