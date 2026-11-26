"""
RFC 9106 Argon2id Password Hashing & Constant-Time Verification Engine.
"""

from __future__ import annotations

import base64
import hmac
import os
import time
from typing import Tuple

from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from argon2id_auth_bench.models import Argon2Profile, KdfTelemetry


def _b64_nopad_encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii").rstrip("=")


def _b64_nopad_decode(text: str) -> bytes:
    pad = "=" * ((4 - (len(text) % 4)) % 4)
    return base64.b64decode(text + pad)


class Argon2idKdfEngine:
    """
    Production Argon2id KDF wrapper using OpenSSL/cryptography C backend,
    PHC string encoding ($argon2id$v=19$...), and constant-time verification.
    """

    def __init__(self, profile: Argon2Profile):
        self.profile = profile

    def derive_raw(self, password: str | bytes, salt: bytes) -> bytes:
        """Derive raw Argon2id tag bytes for a given password and salt."""
        pw_bytes = password.encode("utf-8") if isinstance(password, str) else password
        kdf = Argon2id(
            salt=salt,
            length=self.profile.length,
            iterations=self.profile.iterations,
            lanes=self.profile.lanes,
            memory_cost=self.profile.memory_cost_kib,
        )
        return kdf.derive(pw_bytes)

    def hash_password(self, password: str | bytes, salt: bytes | None = None) -> Tuple[str, KdfTelemetry]:
        """
        Hash a password into PHC-formatted string `$argon2id$v=19$m=...,t=...,p=...$salt$digest`
        and return `(encoded_hash, KdfTelemetry)`.
        """
        actual_salt = salt if salt is not None else os.urandom(self.profile.salt_length)
        t0 = time.perf_counter()
        digest = self.derive_raw(password, actual_salt)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        encoded = (
            f"$argon2id$v=19$m={self.profile.memory_cost_kib},"
            f"t={self.profile.iterations},p={self.profile.lanes}"
            f"${_b64_nopad_encode(actual_salt)}${_b64_nopad_encode(digest)}"
        )
        telemetry = KdfTelemetry(
            profile_name=self.profile.name,
            memory_cost_kib=self.profile.memory_cost_kib,
            iterations=self.profile.iterations,
            lanes=self.profile.lanes,
            latency_ms=elapsed_ms,
            verified=True,
        )
        return encoded, telemetry

    @staticmethod
    def parse_phc(encoded: str) -> Tuple[Argon2Profile, bytes, bytes]:
        """Parse a PHC-formatted Argon2id string into `(Argon2Profile, salt, digest)`."""
        parts = encoded.split("$")
        if len(parts) != 6 or parts[1] != "argon2id":
            raise ValueError(f"Unsupported or malformed Argon2id PHC string: {encoded!r}")

        version_part = parts[2]
        if version_part != "v=19":
            raise ValueError(f"Unsupported Argon2id version: {version_part!r}")

        params = {}
        for item in parts[3].split(","):
            k, v = item.split("=", 1)
            params[k] = int(v)

        salt = _b64_nopad_decode(parts[4])
        digest = _b64_nopad_decode(parts[5])
        profile = Argon2Profile(
            name=f"phc_m{params['m']}_t{params['t']}_p{params['p']}",
            memory_cost_kib=params["m"],
            iterations=params["t"],
            lanes=params["p"],
            length=len(digest),
            salt_length=len(salt),
        )
        return profile, salt, digest

    @classmethod
    def verify_password(cls, password: str | bytes, encoded: str) -> Tuple[bool, KdfTelemetry]:
        """
        Verify a candidate password against a PHC-formatted Argon2id hash using
        constant-time comparison (`hmac.compare_digest`).
        """
        profile, salt, expected_digest = cls.parse_phc(encoded)
        engine = cls(profile)
        t0 = time.perf_counter()
        computed = engine.derive_raw(password, salt)
        ok = hmac.compare_digest(computed, expected_digest)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        telemetry = KdfTelemetry(
            profile_name=profile.name,
            memory_cost_kib=profile.memory_cost_kib,
            iterations=profile.iterations,
            lanes=profile.lanes,
            latency_ms=elapsed_ms,
            verified=ok,
        )
        return ok, telemetry
