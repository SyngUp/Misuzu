"""Pure-Python HLS music-video sample decryption through the lifted video VM.

The lifted VM in :mod:`misuzu.video_vm_full` runs the FairPlay Android
``getPersistentKey -> KDProcessPersistentKeyWithAT -> NfcR`` chain entirely in
Python.  This module is the small public adapter used by callers such as Hiro:

* :func:`pack_samples` / :func:`unpack_samples` frame a batch of NAL buffers
  for the VM driver.
* :func:`decrypt_samples` runs the lifted NfcR sample transform over a batch of
  prepared NAL buffers.
* :class:`HlsSample` + :func:`decrypt_hls_samples` handle the extra detail of
  CMAF/cbcs HLS video: NfcR expects a length-prefixed NAL buffer whose first
  32 NAL bytes are clear, while an HLS sample carries ``senc`` subsample
  clear/protected ranges.  A synthetic 36-byte prefix maps the protected range
  to NfcR's first encrypted block; the decrypted protected bytes are then
  scattered back into the original sample.
"""
from __future__ import annotations

import concurrent.futures
import contextlib
import io
import multiprocessing
import os
import runpy
import struct
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence

__all__ = [
    "HlsSample",
    "pack_samples",
    "unpack_samples",
    "build_hls_fake_buffer",
    "apply_hls_decrypted",
    "decrypt_samples",
    "decrypt_hls_samples",
]

# NfcR selector 4 treats the first 32 bytes after the 4-byte NAL length as
# clear.  Prepending this synthetic NAL prefix lets it decrypt a raw protected
# range exactly like a standalone slice NAL.
_NFC_PREFIX = struct.pack(">I", 0) + b"\x21" + b"\x00" * 31
_NFC_PREFIX_LEN = 36


@dataclass(frozen=True)
class HlsSample:
    """One encrypted HLS video sample and its ``senc`` subsample ranges.

    ``subsamples`` contains ``(clear_bytes, protected_bytes)`` pairs in sample
    order, exactly as stored in the ``senc`` box.  The protected bytes include
    both the encrypted blocks and the skipped blocks of the cbcs pattern, just
    like the ISO/IEC 23001-7 subsample table.
    """

    sample: bytes
    subsamples: tuple[tuple[int, int], ...]

    def validate(self) -> None:
        raw = bytes(self.sample)
        if len(raw) != sum(clear + protected for clear, protected in self.subsamples):
            raise ValueError("senc subsample ranges do not cover the sample")
        if not self.subsamples:
            raise ValueError("HLS sample needs at least one subsample range")


def pack_samples(samples: Iterable[bytes]) -> bytes:
    """Encode buffers as a sequence of little-endian ``<u32 length><bytes>``."""
    out = bytearray()
    for sample in samples:
        raw = bytes(sample)
        out += struct.pack("<I", len(raw))
        out += raw
    return bytes(out)


def unpack_samples(blob: bytes) -> list[bytes]:
    """Decode the framing produced by :func:`pack_samples`."""
    raw = bytes(blob)
    pos = 0
    samples: list[bytes] = []
    while pos + 4 <= len(raw):
        (length,) = struct.unpack_from("<I", raw, pos)
        pos += 4
        if pos + length > len(raw):
            raise ValueError("truncated sample batch")
        samples.append(raw[pos:pos + length])
        pos += length
    if pos != len(raw):
        raise ValueError("trailing bytes in sample batch")
    return samples


def _protected_ranges(sample: HlsSample) -> tuple[list[tuple[int, int]], bytes]:
    sample.validate()
    raw = bytes(sample.sample)
    spans: list[tuple[int, int]] = []
    protected = bytearray()
    cursor = 0
    for clear, length in sample.subsamples:
        cursor += clear
        spans.append((cursor, length))
        protected += raw[cursor:cursor + length]
        cursor += length
    return spans, bytes(protected)


def build_hls_fake_buffer(sample: HlsSample) -> bytes:
    """Build the synthetic NfcR buffer that decrypts ``sample``'s protected data."""
    _spans, protected = _protected_ranges(sample)
    prefix = struct.pack(">I", 32 + len(protected)) + b"\x21" + b"\x00" * 31
    return prefix + protected


def _subsample_buffers(sample: HlsSample) -> list[tuple[int, int, bytes]]:
    """Return one ``(offset, length, fake_buffer)`` per protected subsample range.

    CBCS resets the pattern/CBC chain at each subsample boundary, so each
    protected range needs its own NfcR invocation with the constant IV.
    """
    spans, _protected = _protected_ranges(sample)
    raw = bytes(sample.sample)
    out: list[tuple[int, int, bytes]] = []
    for start, length in spans:
        if length <= 0:
            continue
        region = raw[start:start + length]
        # NfcR's final-block loop stops one byte early when a 16-byte encrypted
        # block ends exactly at the buffer end (protected_len % 160 == 16).
        # Append one trailing clear block so the final encrypted block is complete.
        pad = b"\x00" * 16 if length % 160 == 16 else b""
        prefix = struct.pack(">I", 32 + len(region) + len(pad)) + b"\x21" + b"\x00" * 31
        out.append((start, length, prefix + region + pad))
    return out


def apply_hls_decrypted(sample: HlsSample, fake_output: bytes) -> bytes:
    """Scatter the decrypted protected range from an NfcR output back into ``sample``."""
    spans, protected = _protected_ranges(sample)
    raw = bytes(sample.sample)
    out = bytearray(raw)
    if len(fake_output) < _NFC_PREFIX_LEN:
        raise ValueError("short NfcR output")
    decrypted = bytes(fake_output[_NFC_PREFIX_LEN:])
    if len(decrypted) != len(protected):
        raise ValueError("NfcR output length does not match protected data")
    cursor = 0
    for start, length in spans:
        out[start:start + length] = decrypted[cursor:cursor + length]
        cursor += length
    return bytes(out)


def _run_vm_batch(
    items: list[bytes],
    *,
    session: Path,
    adam_id: str,
    key_uri: str,
    data_dir: str | None,
    runtime_dir: str | None,
    resume_snapshot: str | None,
    tmp_path: Path,
    tag: str,
    log_file: Path | None,
) -> list[bytes]:
    script = Path(__file__).with_name("video_vm_full.py")
    in_path = tmp_path / f"{tag}.in"
    out_path = tmp_path / f"{tag}.out"
    in_path.write_bytes(pack_samples(items))
    env = {
        "MISUZU_VIDEO_VM_SESSION": str(session),
        "MISUZU_VIDEO_VM_ADAM": str(adam_id),
        "MISUZU_VIDEO_VM_URI": str(key_uri),
        "MISUZU_VIDEO_VM_SAMPLE_BATCH": str(in_path),
        "MISUZU_VIDEO_VM_OUT_BATCH": str(out_path),
    }
    if data_dir is not None:
        env["MISUZU_VIDEO_VM_DATA"] = str(Path(data_dir).expanduser())
    if runtime_dir is not None:
        env["MISUZU_VIDEO_VM_RUNTIME"] = str(Path(runtime_dir).expanduser())
    if resume_snapshot is not None:
        env["RESUME_DRIVER"] = str(Path(resume_snapshot).expanduser())
    old_env = {key: os.environ.get(key) for key in env}
    os.environ.update(env)
    sink = log_file.open("w", encoding="utf-8", errors="replace") if log_file is not None else io.StringIO()
    try:
        with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
            runpy.run_path(str(script), run_name="__main__")
    except Exception:
        if isinstance(sink, io.StringIO):
            tail = sink.getvalue()[-4000:]
            if tail:
                import sys

                sys.stderr.write(tail + "\n")
        raise
    finally:
        if log_file is not None:
            sink.close()
        for key, value in old_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
    if not out_path.exists():
        detail = ""
        if log_file is not None and log_file.exists():
            detail = log_file.read_text(encoding="utf-8", errors="replace")[-1000:]
        raise RuntimeError(
            "video VM produced no decrypted sample batch" + (": " + detail if detail else "")
        )
    result = unpack_samples(out_path.read_bytes())
    if len(result) != len(items):
        raise RuntimeError(f"video VM returned {len(result)} buffers for {len(items)} inputs")
    return result


def _run_vm_chunk(payload):
    env, items, tag, log_path = payload
    script = Path(__file__).with_name("video_vm_full.py")
    with tempfile.TemporaryDirectory(prefix="misuzu_video_hls_") as tmp:
        tmp_path = Path(tmp)
        session = Path(env["session"])
        log_file = Path(log_path) if log_path else None
        return _run_vm_batch(
            items,
            session=session,
            adam_id=env["adam_id"],
            key_uri=env["key_uri"],
            data_dir=env.get("data_dir"),
            runtime_dir=env.get("runtime_dir"),
            resume_snapshot=env.get("resume_snapshot"),
            tmp_path=tmp_path,
            tag=tag,
            log_file=log_file,
        )


def decrypt_samples(
    samples: Sequence[bytes],
    *,
    session_dir: str | os.PathLike[str],
    adam_id: str,
    key_uri: str,
    data_dir: str | os.PathLike[str] | None = None,
    runtime_dir: str | os.PathLike[str] | None = None,
    resume_snapshot: str | os.PathLike[str] | None = None,
    log_path: str | os.PathLike[str] | None = None,
    workers: int | None = None,
) -> list[bytes]:
    """Run prepared NfcR buffers through the lifted pure-Python VM.

    ``session_dir`` must contain the native FairPlay session files consumed by
    the VM (``ANDROID_ID``, ``MUSIC_TOKEN``, ``DEV_TOKEN``, ``IC-Info.sids``,
    ``adi.pb``, ``fsi.pdat`` and ``mpl_db/``).  ``adam_id`` and ``key_uri``
    select the asset and key context (for example ``skd://.../c0``).

    The VM is loaded once per process.  Passing an optional decrypt-stage
    snapshot skips the key-acquisition prefix; when omitted the complete
    device-independent chain is executed from the loaded image.  Set
    ``workers`` (or ``MISUZU_VIDEO_HLS_WORKERS``) to split large batches across
    independent pure-Python VM processes.
    """
    items = [bytes(sample) for sample in samples]
    if not items:
        return []
    session = Path(session_dir).expanduser()
    if not session.is_dir():
        raise FileNotFoundError(f"video VM session directory not found: {session}")
    if workers is None:
        try:
            workers = int(os.environ.get("MISUZU_VIDEO_HLS_WORKERS", "1") or "1")
        except ValueError:
            workers = 1
    workers = max(1, min(int(workers), len(items)))
    if workers == 1:
        with tempfile.TemporaryDirectory(prefix="misuzu_video_hls_") as tmp:
            tmp_path = Path(tmp)
            log_file = Path(log_path) if log_path is not None else None
            if log_file is not None:
                log_file.parent.mkdir(parents=True, exist_ok=True)
            return _run_vm_batch(
                items,
                session=session,
                adam_id=str(adam_id),
                key_uri=str(key_uri),
                data_dir=str(data_dir) if data_dir is not None else None,
                runtime_dir=str(runtime_dir) if runtime_dir is not None else None,
                resume_snapshot=str(resume_snapshot) if resume_snapshot is not None else None,
                tmp_path=tmp_path,
                tag="samples",
                log_file=log_file,
            )
    # Split into contiguous chunks; each worker independently runs the VM.
    chunks: list[list[bytes]] = [[] for _ in range(workers)]
    for index, item in enumerate(items):
        chunks[index % workers].append(item)
    base_env = {
        "session": str(session),
        "adam_id": str(adam_id),
        "key_uri": str(key_uri),
        "data_dir": str(data_dir) if data_dir is not None else None,
        "runtime_dir": str(runtime_dir) if runtime_dir is not None else None,
        "resume_snapshot": str(resume_snapshot) if resume_snapshot is not None else None,
    }
    payloads = []
    for index, chunk in enumerate(chunks):
        log_file = None
        if log_path is not None:
            base_log = Path(log_path)
            log_file = str(base_log.with_name(f"{base_log.name}.{index}"))
            log_file_parent = Path(log_file).parent
            log_file_parent.mkdir(parents=True, exist_ok=True)
        payloads.append((base_env, chunk, f"samples_{index}", log_file))
    ctx = multiprocessing.get_context("fork") if "fork" in multiprocessing.get_all_start_methods() else None
    with concurrent.futures.ProcessPoolExecutor(max_workers=workers, mp_context=ctx) as pool:
        results = list(pool.map(_run_vm_chunk, payloads))
    out: list[bytes] = [b""] * len(items)
    for chunk_index, chunk_results in enumerate(results):
        for sub_index, result in enumerate(chunk_results):
            out[chunk_index + sub_index * workers] = result
    return out

def decrypt_hls_samples(
    samples: Sequence[HlsSample],
    *,
    session_dir: str | os.PathLike[str],
    adam_id: str,
    key_uri: str,
    data_dir: str | os.PathLike[str] | None = None,
    runtime_dir: str | os.PathLike[str] | None = None,
    resume_snapshot: str | os.PathLike[str] | None = None,
    log_path: str | os.PathLike[str] | None = None,
    workers: int | None = None,
) -> list[bytes]:
    """Decrypt encrypted HLS video samples using ``senc`` subsample ranges."""
    items = [sample.sample if isinstance(sample.sample, bytes) else bytes(sample.sample) for sample in samples]
    if not items:
        return []
    flat_buffers: list[bytes] = []
    plans: list[list[tuple[int, int, int]]] = []
    for sample in samples:
        sample.validate()
        ranges = _subsample_buffers(sample)
        plan: list[tuple[int, int, int]] = []
        for start, length, buffer in ranges:
            plan.append((start, length, len(flat_buffers)))
            flat_buffers.append(buffer)
        plans.append(plan)
    if not flat_buffers:
        return items
    fake_outputs = decrypt_samples(
        flat_buffers,
        session_dir=session_dir,
        adam_id=adam_id,
        key_uri=key_uri,
        data_dir=data_dir,
        runtime_dir=runtime_dir,
        resume_snapshot=resume_snapshot,
        log_path=log_path,
        workers=workers,
    )
    results: list[bytes] = []
    for raw, plan in zip(items, plans):
        out = bytearray(raw)
        for start, length, output_index in plan:
            fake = fake_outputs[output_index]
            if len(fake) < _NFC_PREFIX_LEN:
                raise ValueError("short NfcR output")
            decrypted = fake[_NFC_PREFIX_LEN:_NFC_PREFIX_LEN + length]
            if len(decrypted) != length:
                raise ValueError("NfcR output length does not match protected data")
            out[start:start + length] = decrypted
        results.append(bytes(out))
    return results
