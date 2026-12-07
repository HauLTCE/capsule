"""Binary and JSON serializer for .capsule files with SHA-256 and HMAC verification."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
import struct
from typing import Any, Dict, Optional, Tuple, Union
import zlib

from .models import (
    CapsuleBundle,
    CapsuleFormatError,
    CapsuleIntegrityError,
    CapsulePackError,
)


class CapsuleSerializer:
    """Packs and unpacks CapsuleBundle objects into compact, integrity-checked .capsule files.

    Binary Layout:
      - Magic bytes: 8 bytes (`b"CAPSULE\\x00"`)
      - Version: uint8 (`1`)
      - Flags: uint8 (bit 0 = zlib compressed, bit 1 = HMAC-SHA256 signed)
      - Reserved: uint16 (`0`)
      - Payload length: uint32 (big-endian length of payload bytes)
      - SHA-256 digest: 32 bytes (digest of uncompressed canonical JSON bytes)
      - HMAC-SHA256 signature: 32 bytes (all zeros if unsigned, or HMAC of header+digest+payload)
      - Payload: zlib-compressed (or raw) UTF-8 JSON bytes
    """

    MAGIC = b"CAPSULE\x00"
    VERSION = 1
    FLAG_COMPRESSED = 0b0000_0001
    FLAG_SIGNED = 0b0000_0010
    KNOWN_FLAGS_MASK = FLAG_COMPRESSED | FLAG_SIGNED
    HEADER_STRUCT = struct.Struct(">8sBBHI32s32s")  # Total = 80 bytes
    MAX_ARCHIVE_BYTES = 100 * 1024 * 1024  # 100 MiB safety limit
    MAX_DECOMPRESSED_BYTES = 200 * 1024 * 1024  # 200 MiB zip-bomb guard
    MAX_UINT32 = 0xFFFFFFFF

    @classmethod
    def _dumps_with_meta(
        cls,
        bundle: CapsuleBundle,
        compress: bool = True,
        sign_key: Optional[str] = None,
        raw_json: bool = False,
    ) -> Tuple[bytes, Dict[str, Any]]:
        bundle_dict = bundle.to_dict()

        if raw_json:
            if sign_key:
                raise CapsulePackError(
                    "HMAC signing is only supported for binary .capsule format, not raw JSON"
                )
            raw_bytes = json.dumps(bundle_dict, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8")
            meta = {
                "format": "json",
                "version": cls.VERSION,
                "compressed": False,
                "signed": False,
                "compressed_size": len(raw_bytes),
                "uncompressed_size": len(raw_bytes),
                "compression_ratio": 1.0,
                "sha256": hashlib.sha256(raw_bytes).hexdigest(),
            }
            return raw_bytes, meta

        canonical_json = json.dumps(
            bundle_dict,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")

        sha256_digest = hashlib.sha256(canonical_json).digest()
        flags = 0
        if compress:
            flags |= cls.FLAG_COMPRESSED
            payload = zlib.compress(canonical_json, level=9)
        else:
            payload = canonical_json

        if len(payload) > cls.MAX_UINT32:
            raise CapsulePackError(
                f"Serialized payload too large ({len(payload)} bytes; max {cls.MAX_UINT32})"
            )

        is_signed = bool(sign_key)
        if sign_key:
            flags |= cls.FLAG_SIGNED
            sig_input = (
                cls.MAGIC
                + struct.pack(">BBHI", cls.VERSION, flags, 0, len(payload))
                + sha256_digest
                + payload
            )
            signature = hmac.new(
                sign_key.encode("utf-8"), sig_input, hashlib.sha256
            ).digest()
        else:
            signature = b"\x00" * 32

        header = cls.HEADER_STRUCT.pack(
            cls.MAGIC,
            cls.VERSION,
            flags,
            0,
            len(payload),
            sha256_digest,
            signature,
        )
        raw_bytes = header + payload
        meta = {
            "format": "binary",
            "version": cls.VERSION,
            "compressed": bool(compress),
            "signed": is_signed,
            "compressed_size": len(raw_bytes),
            "uncompressed_size": len(canonical_json),
            "compression_ratio": round(len(raw_bytes) / max(1, len(canonical_json)), 4),
            "sha256": sha256_digest.hex(),
        }
        return raw_bytes, meta

    @classmethod
    def dumps_bytes(
        cls,
        bundle: CapsuleBundle,
        compress: bool = True,
        sign_key: Optional[str] = None,
        raw_json: bool = False,
    ) -> bytes:
        """Serializes a CapsuleBundle to bytes."""
        raw_bytes, _ = cls._dumps_with_meta(
            bundle, compress=compress, sign_key=sign_key, raw_json=raw_json
        )
        return raw_bytes

    @classmethod
    def _safe_decompress(cls, payload: bytes) -> bytes:
        decompressor = zlib.decompressobj()
        try:
            out = decompressor.decompress(payload, cls.MAX_DECOMPRESSED_BYTES + 1)
            if len(out) > cls.MAX_DECOMPRESSED_BYTES or not decompressor.eof:
                raise CapsuleIntegrityError(
                    f"Decompressed payload exceeds safety limit ({cls.MAX_DECOMPRESSED_BYTES} bytes)"
                )
            tail = decompressor.flush()
            if len(out) + len(tail) > cls.MAX_DECOMPRESSED_BYTES:
                raise CapsuleIntegrityError(
                    f"Decompressed payload exceeds safety limit ({cls.MAX_DECOMPRESSED_BYTES} bytes)"
                )
            return out + tail
        except zlib.error as exc:
            raise CapsuleIntegrityError(f"Decompression failed (corrupted payload): {exc}") from exc

    @classmethod
    def loads_bytes(
        cls,
        data: bytes,
        sign_key: Optional[str] = None,
        verify_integrity: bool = True,
    ) -> Tuple[CapsuleBundle, Dict[str, Any]]:
        """Deserializes bytes into a CapsuleBundle and returns (bundle, format_metadata)."""
        if not data:
            raise CapsuleFormatError("Empty .capsule file")
        if len(data) > cls.MAX_ARCHIVE_BYTES:
            raise CapsuleFormatError(
                f"Archive exceeds maximum allowed size ({cls.MAX_ARCHIVE_BYTES} bytes)"
            )

        # Check if raw JSON format
        stripped = data.lstrip()
        if stripped.startswith(b"{") and not data.startswith(cls.MAGIC):
            if verify_integrity and sign_key:
                raise CapsuleIntegrityError(
                    "Verification key provided, but raw JSON capsule is unsigned"
                )
            try:
                parsed = json.loads(data.decode("utf-8"))
                bundle = CapsuleBundle.from_dict(parsed)
                meta = {
                    "format": "json",
                    "version": cls.VERSION,
                    "compressed": False,
                    "signed": False,
                    "compressed_size": len(data),
                    "uncompressed_size": len(data),
                    "compression_ratio": 1.0,
                    "sha256": hashlib.sha256(data).hexdigest(),
                }
                return bundle, meta
            except CapsuleFormatError:
                raise
            except Exception as exc:
                raise CapsuleFormatError(f"Invalid JSON .capsule file: {exc}") from exc

        if len(data) < cls.HEADER_STRUCT.size:
            raise CapsuleFormatError(
                f"File too short ({len(data)} bytes) to be a valid binary .capsule archive"
            )

        magic, version, flags, reserved, payload_len, sha256_digest, signature = (
            cls.HEADER_STRUCT.unpack(data[: cls.HEADER_STRUCT.size])
        )

        if magic != cls.MAGIC:
            raise CapsuleFormatError(f"Invalid magic header: {magic!r}")

        if version != cls.VERSION:
            raise CapsuleFormatError(f"Unsupported .capsule binary version: {version}")

        if flags & ~cls.KNOWN_FLAGS_MASK:
            raise CapsuleFormatError(f"Unsupported .capsule header flags: 0x{flags:02x}")

        if reserved != 0:
            raise CapsuleFormatError(f"Non-zero reserved header field: {reserved}")

        payload = data[cls.HEADER_STRUCT.size :]
        if len(payload) != payload_len:
            raise CapsuleIntegrityError(
                f"Payload length mismatch: header expected {payload_len} bytes, got {len(payload)} bytes"
            )

        is_compressed = bool(flags & cls.FLAG_COMPRESSED)
        is_signed = bool(flags & cls.FLAG_SIGNED)

        if verify_integrity:
            if is_signed and not sign_key:
                raise CapsuleIntegrityError(
                    "Capsule is HMAC-signed; provide --sign-key (or CAPSULE_SIGN_KEY) to verify"
                )
            if is_signed and sign_key:
                sig_input = (
                    cls.MAGIC
                    + struct.pack(">BBHI", version, flags, reserved, len(payload))
                    + sha256_digest
                    + payload
                )
                expected_sig = hmac.new(
                    sign_key.encode("utf-8"), sig_input, hashlib.sha256
                ).digest()
                if not hmac.compare_digest(signature, expected_sig):
                    raise CapsuleIntegrityError("HMAC-SHA256 signature verification failed")
            elif sign_key and not is_signed:
                raise CapsuleIntegrityError("Verification key provided, but capsule is unsigned")

        if is_compressed:
            raw_json_bytes = cls._safe_decompress(payload)
        else:
            if len(payload) > cls.MAX_DECOMPRESSED_BYTES:
                raise CapsuleIntegrityError("Payload exceeds maximum allowed size")
            raw_json_bytes = payload

        if verify_integrity:
            actual_digest = hashlib.sha256(raw_json_bytes).digest()
            if not hmac.compare_digest(sha256_digest, actual_digest):
                raise CapsuleIntegrityError(
                    f"SHA-256 digest mismatch: expected {sha256_digest.hex()}, got {actual_digest.hex()}"
                )

        try:
            parsed_dict = json.loads(raw_json_bytes.decode("utf-8"))
        except Exception as exc:
            raise CapsuleFormatError(f"Decoded payload is not valid JSON: {exc}") from exc

        bundle = CapsuleBundle.from_dict(parsed_dict)
        meta = {
            "format": "binary",
            "version": version,
            "compressed": is_compressed,
            "signed": is_signed,
            "compressed_size": len(data),
            "uncompressed_size": len(raw_json_bytes),
            "compression_ratio": round(len(data) / max(1, len(raw_json_bytes)), 4),
            "sha256": sha256_digest.hex(),
        }
        return bundle, meta

    @classmethod
    def save(
        cls,
        bundle: CapsuleBundle,
        path: Union[str, Path],
        compress: bool = True,
        sign_key: Optional[str] = None,
        raw_json: bool = False,
    ) -> Dict[str, Any]:
        """Writes a CapsuleBundle to disk and returns metadata about the written file."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        raw_bytes, meta = cls._dumps_with_meta(
            bundle, compress=compress, sign_key=sign_key, raw_json=raw_json
        )
        target.write_bytes(raw_bytes)
        meta["path"] = str(target.resolve())
        return meta

    @classmethod
    def load(
        cls,
        path: Union[str, Path],
        sign_key: Optional[str] = None,
        verify_integrity: bool = True,
    ) -> Tuple[CapsuleBundle, Dict[str, Any]]:
        """Reads and verifies a .capsule file from disk."""
        target = Path(path)
        if not target.exists():
            raise FileNotFoundError(f"Capsule file not found: {target}")
        if target.stat().st_size > cls.MAX_ARCHIVE_BYTES:
            raise CapsuleFormatError(
                f"Capsule file exceeds maximum allowed size ({cls.MAX_ARCHIVE_BYTES} bytes)"
            )
        raw_bytes = target.read_bytes()
        bundle, meta = cls.loads_bytes(
            raw_bytes, sign_key=sign_key, verify_integrity=verify_integrity
        )
        meta["path"] = str(target.resolve())
        return bundle, meta
