"""
Comparative Baseline KDF Engines: PBKDF2-HMAC-SHA256 (RFC 8018) and
Scrypt (RFC 7914), plus Unified Multi-Algorithm PHC Verifier.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import math
import os
import time
from typing import Tuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from argon2id_auth_bench.blue_engine.kdf_engine import Argon2idKdfEngine
from argon2id_auth_bench.models import (
    KdfAlgorithm,
    KdfTelemetry,
    Pbkdf2Profile,
    ScryptProfile,
)


def _b64_nopad_encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii").rstrip("=")


def _b64_nopad_decode(text: str) -> bytes:
    pad = "=" * ((4 - (len(text) % 4)) % 4)
    return base64.b64decode(text + pad)


class Pbkdf2Sha256Engine:
    """
    RFC 8018 PBKDF2-HMAC-SHA256 wrapper backed by OpenSSL/cryptography C primitives.
    Uses PHC format: `$pbkdf2-sha256$i=<iterations>$<salt_b64>$<digest_b64>`.
    """

    def __init__(self, profile: Pbkdf2Profile):
        self.profile = profile

    def derive_raw(self, password: str | bytes, salt: bytes) -> bytes:
        pw_bytes = password.encode("utf-8") if isinstance(password, str) else password
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=self.profile.length,
            salt=salt,
            iterations=self.profile.iterations,
        )
        return kdf.derive(pw_bytes)

    def hash_password(self, password: str | bytes, salt: bytes | None = None) -> Tuple[str, KdfTelemetry]:
        actual_salt = salt if salt is not None else os.urandom(self.profile.salt_length)
        t0 = time.perf_counter()
        digest = self.derive_raw(password, actual_salt)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        encoded = (
            f"$pbkdf2-sha256$i={self.profile.iterations}"
            f"${_b64_nopad_encode(actual_salt)}${_b64_nopad_encode(digest)}"
        )
        telemetry = KdfTelemetry(
            profile_name=self.profile.name,
            memory_cost_kib=self.profile.memory_cost_kib,
            iterations=self.profile.iterations,
            lanes=1,
            latency_ms=elapsed_ms,
            verified=True,
            algorithm=KdfAlgorithm.PBKDF2_SHA256,
        )
        return encoded, telemetry

    @staticmethod
    def parse_phc(encoded: str) -> Tuple[Pbkdf2Profile, bytes, bytes]:
        parts = encoded.split("$")
        if len(parts) != 5 or parts[1] != "pbkdf2-sha256":
            raise ValueError(f"Unsupported or malformed PBKDF2-SHA256 PHC string: {encoded!r}")
        param_items = dict(item.split("=", 1) for item in parts[2].split(","))
        if "i" not in param_items:
            raise ValueError(f"Missing iteration parameter 'i' in PBKDF2 PHC string: {encoded!r}")
        iterations = int(param_items["i"])
        salt = _b64_nopad_decode(parts[3])
        digest = _b64_nopad_decode(parts[4])
        profile = Pbkdf2Profile(
            name=f"pbkdf2_i{iterations}",
            iterations=iterations,
            length=len(digest),
            salt_length=len(salt),
        )
        return profile, salt, digest

    @classmethod
    def verify_password(cls, password: str | bytes, encoded: str) -> Tuple[bool, KdfTelemetry]:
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
            lanes=1,
            latency_ms=elapsed_ms,
            verified=ok,
            algorithm=KdfAlgorithm.PBKDF2_SHA256,
        )
        return ok, telemetry


class ScryptKdfEngine:
    """
    RFC 7914 Scrypt wrapper backed by OpenSSL `EVP_PBE_scrypt` (`hashlib.scrypt`)
    with explicit `maxmem` sizing above the default 32 MiB OpenSSL cap.
    Uses PHC format: `$scrypt$ln=<log2(N)>,r=<r>,p=<p>$<salt_b64>$<digest_b64>`.
    """

    def __init__(self, profile: ScryptProfile):
        self.profile = profile

    def derive_raw(self, password: str | bytes, salt: bytes) -> bytes:
        pw_bytes = password.encode("utf-8") if isinstance(password, str) else password
        # OpenSSL EVP_PBE_scrypt enforces maxmem >= 128 * N * r + 128 * p * r + overhead
        required_bytes = 128 * self.profile.n * self.profile.r + 128 * self.profile.r * self.profile.p
        maxmem = max(33554432, required_bytes + 4194304)
        return hashlib.scrypt(
            pw_bytes,
            salt=salt,
            n=self.profile.n,
            r=self.profile.r,
            p=self.profile.p,
            maxmem=maxmem,
            dklen=self.profile.length,
        )

    def hash_password(self, password: str | bytes, salt: bytes | None = None) -> Tuple[str, KdfTelemetry]:
        actual_salt = salt if salt is not None else os.urandom(self.profile.salt_length)
        t0 = time.perf_counter()
        digest = self.derive_raw(password, actual_salt)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        log_n = int(round(math.log2(self.profile.n)))
        encoded = (
            f"$scrypt$ln={log_n},r={self.profile.r},p={self.profile.p}"
            f"${_b64_nopad_encode(actual_salt)}${_b64_nopad_encode(digest)}"
        )
        telemetry = KdfTelemetry(
            profile_name=self.profile.name,
            memory_cost_kib=self.profile.memory_cost_kib,
            iterations=self.profile.n,
            lanes=self.profile.p,
            latency_ms=elapsed_ms,
            verified=True,
            algorithm=KdfAlgorithm.SCRYPT,
        )
        return encoded, telemetry

    @staticmethod
    def parse_phc(encoded: str) -> Tuple[ScryptProfile, bytes, bytes]:
        parts = encoded.split("$")
        if len(parts) != 5 or parts[1] != "scrypt":
            raise ValueError(f"Unsupported or malformed Scrypt PHC string: {encoded!r}")
        params = {}
        for item in parts[2].split(","):
            k, v = item.split("=", 1)
            params[k] = int(v)
        if not {"ln", "r", "p"}.issubset(params):
            raise ValueError(f"Missing Scrypt parameters in PHC string: {encoded!r}")

        n = 1 << params["ln"]
        salt = _b64_nopad_decode(parts[3])
        digest = _b64_nopad_decode(parts[4])
        profile = ScryptProfile(
            name=f"scrypt_ln{params['ln']}_r{params['r']}_p{params['p']}",
            n=n,
            r=params["r"],
            p=params["p"],
            length=len(digest),
            salt_length=len(salt),
        )
        return profile, salt, digest

    @classmethod
    def verify_password(cls, password: str | bytes, encoded: str) -> Tuple[bool, KdfTelemetry]:
        profile, salt, expected_digest = cls.parse_phc(encoded)
        engine = cls(profile)
        t0 = time.perf_counter()
        computed = engine.derive_raw(password, salt)
        ok = hmac.compare_digest(computed, expected_digest)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        telemetry = KdfTelemetry(
            profile_name=profile.name,
            memory_cost_kib=profile.memory_cost_kib,
            iterations=profile.n,
            lanes=profile.p,
            latency_ms=elapsed_ms,
            verified=ok,
            algorithm=KdfAlgorithm.SCRYPT,
        )
        return ok, telemetry


class MultiKdfVerifier:
    """
    Dispatches PHC-formatted hashes ($argon2id$, $scrypt$, $pbkdf2-sha256$)
    to the corresponding OpenSSL/C KDF verifier and extracts memory budgets.
    """

    @staticmethod
    def extract_memory_kib(encoded: str) -> Tuple[KdfAlgorithm, int]:
        if encoded.startswith("$argon2id$"):
            profile, _, _ = Argon2idKdfEngine.parse_phc(encoded)
            return KdfAlgorithm.ARGON2ID, profile.memory_cost_kib
        if encoded.startswith("$scrypt$"):
            profile, _, _ = ScryptKdfEngine.parse_phc(encoded)
            return KdfAlgorithm.SCRYPT, profile.memory_cost_kib
        if encoded.startswith("$pbkdf2-sha256$"):
            profile, _, _ = Pbkdf2Sha256Engine.parse_phc(encoded)
            return KdfAlgorithm.PBKDF2_SHA256, profile.memory_cost_kib
        raise ValueError(f"Unsupported PHC algorithm prefix: {encoded!r}")

    @staticmethod
    def verify_any(password: str | bytes, encoded: str) -> Tuple[bool, KdfTelemetry]:
        if encoded.startswith("$argon2id$"):
            return Argon2idKdfEngine.verify_password(password, encoded)
        if encoded.startswith("$scrypt$"):
            return ScryptKdfEngine.verify_password(password, encoded)
        if encoded.startswith("$pbkdf2-sha256$"):
            return Pbkdf2Sha256Engine.verify_password(password, encoded)
        raise ValueError(f"Unsupported PHC algorithm prefix: {encoded!r}")
