"""Binary and JSON serializer for .capsule files with SHA-256 and HMAC verification."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
import struct
from typing import Any, Dict, Optional, Tuple, Union
import zlib

from .models import CapsuleBundle, CapsuleFormatError, CapsuleIntegrityError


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
    HEADER_STRUCT = struct.Struct(">8sBBHI32s32s")  # Total = 8 + 1 + 1 + 2 + 4 + 32 + 32 = 80 bytes

    @classmethod
    def dumps_bytes(
        cls,
        bundle: CapsuleBundle,
        compress: bool = True,
        sign_key: Optional[str] = None,
        raw_json: bool = False,
    ) -> bytes:
        """Serializes a CapsuleBundle to bytes."""
        canonical_json = json.dumps(
            bundle.to_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")

        if raw_json:
            return json.dumps(bundle.to_dict(), indent=2, sort_keys=True).encode("utf-8")

        sha256_digest = hashlib.sha256(canonical_json).digest()
        flags = 0
        if compress:
            flags |= cls.FLAG_COMPRESSED
            payload = zlib.compress(canonical_json, level=9)
        else:
            payload = canonical_json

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
        return header + payload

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

        # Check if raw JSON format
        stripped = data.lstrip()
        if stripped.startswith(b"{") and not data.startswith(cls.MAGIC):
            try:
                parsed = json.loads(data.decode("utf-8"))
                bundle = CapsuleBundle.from_dict(parsed)
                meta = {
                    "format": "json",
                    "version": 1,
                    "compressed": False,
                    "signed": False,
                    "compressed_size": len(data),
                    "uncompressed_size": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                }
                return bundle, meta
            except Exception as exc:
                raise CapsuleFormatError(f"Invalid JSON .capsule file: {exc}") from exc

        if len(data) < cls.HEADER_STRUCT.size:
            raise CapsuleFormatError(
                f"File too short ({len(data)} bytes) to be a valid binary .capsule archive"
            )

        magic, version, flags, _reserved, payload_len, sha256_digest, signature = (
            cls.HEADER_STRUCT.unpack(data[: cls.HEADER_STRUCT.size])
        )

        if magic != cls.MAGIC:
            raise CapsuleFormatError(f"Invalid magic header: {magic!r}")

        if version != cls.VERSION:
            raise CapsuleFormatError(f"Unsupported .capsule binary version: {version}")

        payload = data[cls.HEADER_STRUCT.size :]
        if len(payload) != payload_len:
            raise CapsuleIntegrityError(
                f"Payload length mismatch: header expected {payload_len} bytes, got {len(payload)} bytes"
            )

        is_compressed = bool(flags & cls.FLAG_COMPRESSED)
        is_signed = bool(flags & cls.FLAG_SIGNED)

        if verify_integrity and is_signed and sign_key:
            sig_input = (
                cls.MAGIC
                + struct.pack(">BBHI", version, flags, 0, len(payload))
                + sha256_digest
                + payload
            )
            expected_sig = hmac.new(
                sign_key.encode("utf-8"), sig_input, hashlib.sha256
            ).digest()
            if not hmac.compare_digest(signature, expected_sig):
                raise CapsuleIntegrityError("HMAC-SHA256 signature verification failed")
        elif verify_integrity and sign_key and not is_signed:
            raise CapsuleIntegrityError("Verification key provided, but capsule is unsigned")

        if is_compressed:
            try:
                raw_json_bytes = zlib.decompress(payload)
            except zlib.error as exc:
                raise CapsuleIntegrityError(f"Decompression failed (corrupted payload): {exc}") from exc
        else:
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
        raw_bytes = cls.dumps_bytes(
            bundle, compress=compress, sign_key=sign_key, raw_json=raw_json
        )
        target.write_bytes(raw_bytes)
        _, meta = cls.loads_bytes(raw_bytes, sign_key=sign_key)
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
        raw_bytes = target.read_bytes()
        bundle, meta = cls.loads_bytes(
            raw_bytes, sign_key=sign_key, verify_integrity=verify_integrity
        )
        meta["path"] = str(target.resolve())
        return bundle, meta

    @classmethod
    def verify(
        cls,
        file_path: Union[str, Path],
        sign_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Verifies a .capsule file's format, SHA-256 digest, and optional HMAC signature."""
        try:
            bundle, meta = cls.load(file_path, sign_key=sign_key, verify_integrity=True)
            return {
                "valid": True,
                "capsule_id": bundle.capsule_id,
                "format": meta.get("format"),
                "signed": meta.get("signed", False),
                "sha256": meta.get("sha256"),
                "compressed_size": meta.get("compressed_size"),
                "uncompressed_size": meta.get("uncompressed_size"),
                "error": None,
            }
        except Exception as exc:
            return {
                "valid": False,
                "capsule_id": None,
                "format": None,
                "signed": False,
                "sha256": None,
                "compressed_size": 0,
                "uncompressed_size": 0,
                "error": f"{type(exc).__name__}: {exc}",
            }
