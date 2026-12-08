"""Exact 64-Byte (512-bit) Cryptographic Risk Token codec with HMAC-SHA256 & anti-replay."""

from __future__ import annotations

import base64
import hashlib
import hmac
import math
import struct
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any

# Big-Endian network byte order: 1 + 1 + 2 + 4 + 4 + 16 + 8 + 12 + 16 = 64 bytes
TOKEN_STRUCT = struct.Struct("!BBHII16s8s12s16s")
BODY_STRUCT = struct.Struct("!BBHII16s8s12s")
GRAPH_SKETCH_STRUCT = struct.Struct("!HHHH")

if TOKEN_STRUCT.size != 64 or BODY_STRUCT.size != 48 or GRAPH_SKETCH_STRUCT.size != 8:
    raise RuntimeError("Invalid Risk Token struct sizes")

TOKEN_VERSION = 1
MIN_HSM_KEY_BYTES = 16

# Byte 0 lower-nibble flags
FLAG_SHADOW = 0b0001
FLAG_SIMO_HIT = 0b0010
FLAG_KYB_WHITE = 0b0100
FLAG_REVOKED = 0b1000

_FLAG_NAMES: tuple[tuple[int, str], ...] = (
    (FLAG_SHADOW, "SHADOW_MODE"),
    (FLAG_SIMO_HIT, "SIMO_HIT"),
    (FLAG_KYB_WHITE, "KYB_WHITELISTED"),
    (FLAG_REVOKED, "REVOKED"),
)

# Byte 1 lower-nibble pattern mask
PAT_SUB10M = 0b0001
PAT_SUB20M_DAY = 0b0010
PAT_FAST_TURN = 0b0100
PAT_FRESH_MULE = 0b1000

_PATTERN_NAMES: tuple[tuple[int, str], ...] = (
    (PAT_SUB10M, "SUB_10M_SPLIT"),
    (PAT_SUB20M_DAY, "SUB_20M_DAY"),
    (PAT_FAST_TURN, "FAST_TURNAROUND"),
    (PAT_FRESH_MULE, "FRESH_MULE"),
)

_LINEAR_MAX_SEC = 127
_MAX_DELTA_SEC = 86_400


class TokenError(Exception):
    """Base error for 64-Byte Risk Token operations."""

    code: str = "TOKEN_ERROR"
    status_code: int = 422


class TokenFormatError(TokenError):
    """Raised when token byte length, encoding, or version is invalid."""

    code = "TOKEN_INVALID_FORMAT"
    status_code = 422


class TokenIntegrityError(TokenError):
    """Raised when Trunc128(HMAC-SHA256) verification fails."""

    code = "TOKEN_TAMPERED"
    status_code = 422


class TokenReplayError(TokenError):
    """Raised when anti-replay tx_binding mismatches, token expired, or already consumed."""

    code = "TOKEN_REPLAY_DETECTED"
    status_code = 409


@dataclass(frozen=True)
class GraphSketch:
    """8-byte compact neighborhood sketch embedded inside the 64B Risk Token."""

    ancestor_ema_risk: float  # 0.0 .. 1.0
    fanout_15m: int           # 0 .. 65535
    split24h_vnd: int         # encoded in 100k VND buckets (up to ~6.55B VND)
    account_age_days: int     # 0 .. 32767
    biometric_verified: bool  # 1-bit Decision 2345 flag

    def pack(self) -> bytes:
        ema_q16 = max(0, min(65535, int(round(self.ancestor_ema_risk * 65535))))
        fanout_u16 = max(0, min(65535, int(self.fanout_15m)))
        split_bucket = max(0, min(65535, int(self.split24h_vnd // 100_000)))
        age_clamped = max(0, min(32767, int(self.account_age_days)))
        age_bio = (age_clamped << 1) | (1 if self.biometric_verified else 0)
        return GRAPH_SKETCH_STRUCT.pack(ema_q16, fanout_u16, split_bucket, age_bio)

    @classmethod
    def unpack(cls, raw_8b: bytes) -> GraphSketch:
        if len(raw_8b) != 8:
            raise TokenFormatError("graph_sketch_8b must be exactly 8 bytes")
        ema_q16, fanout_u16, split_bucket, age_bio = GRAPH_SKETCH_STRUCT.unpack(raw_8b)
        return cls(
            ancestor_ema_risk=round(ema_q16 / 65535.0, 4),
            fanout_15m=fanout_u16,
            split24h_vnd=split_bucket * 100_000,
            account_age_days=age_bio >> 1,
            biometric_verified=bool(age_bio & 1),
        )


class ReplayGuard:
    """O(1)-amortized bounded anti-replay registry rejecting duplicate token presentation."""

    def __init__(self, ttl_sec: int = 900, max_entries: int = 100_000) -> None:
        self._ttl_sec = ttl_sec
        self._max_entries = max_entries
        self._seen: OrderedDict[bytes, float] = OrderedDict()

    @property
    def ttl_sec(self) -> int:
        return self._ttl_sec

    def check_and_record(self, fingerprint: bytes, now: float | None = None) -> None:
        ts = time.time() if now is None else now
        # Constant TTL guarantees entries expire strictly in insertion order -> O(1) amortized
        while self._seen:
            _, oldest_exp = next(iter(self._seen.items()))
            if oldest_exp <= ts:
                self._seen.popitem(last=False)
            else:
                break

        if fingerprint in self._seen:
            raise TokenReplayError("Risk token has already been consumed (replay blocked)")
        if len(self._seen) >= self._max_entries:
            raise TokenReplayError("Replay registry capacity exceeded")
        self._seen[fingerprint] = ts + self._ttl_sec

    def clear(self) -> None:
        self._seen.clear()


def encode_delta_t_log8(delta_t_sec: float | int) -> int:
    """Encode inter-hop delay in seconds into 8 bits: exact 0..127s, log-scale 128..86400s."""
    sec = max(0.0, min(float(_MAX_DELTA_SEC), float(delta_t_sec)))
    if sec <= _LINEAR_MAX_SEC:
        return int(round(sec))
    ratio = math.log(sec / _LINEAR_MAX_SEC) / math.log(_MAX_DELTA_SEC / _LINEAR_MAX_SEC)
    code = _LINEAR_MAX_SEC + int(round(ratio * (255 - _LINEAR_MAX_SEC)))
    return max(_LINEAR_MAX_SEC + 1, min(255, code))


def decode_delta_t_log8(code: int) -> int:
    """Decode 8-bit encoded delta_t back into seconds."""
    c = max(0, min(255, int(code)))
    if c <= _LINEAR_MAX_SEC:
        return c
    frac = (c - _LINEAR_MAX_SEC) / (255 - _LINEAR_MAX_SEC)
    return int(round(_LINEAR_MAX_SEC * ((_MAX_DELTA_SEC / _LINEAR_MAX_SEC) ** frac)))


def compute_tx_binding(tx_ref: str, amount_vnd: int, recv_pseudonym: bytes) -> bytes:
    """Compute 12-byte Trunc96(SHA-256) anti-replay digest bound to one exact transaction."""
    payload = f"NG-BIND-V1|{tx_ref}|{amount_vnd}|".encode() + recv_pseudonym
    return hashlib.sha256(payload).digest()[:12]


def token_to_base64url(token_64b: bytes) -> str:
    """Encode exact 64-byte token into 86-char padding-free Base64url ASCII string."""
    if len(token_64b) != 64:
        raise TokenFormatError(f"Expected 64 bytes, got {len(token_64b)}")
    encoded = base64.urlsafe_b64encode(token_64b).rstrip(b"=").decode("ascii")
    if len(encoded) != 86:
        raise TokenFormatError("Unexpected Base64url output length")
    return encoded


def base64url_to_token(b64_token: str) -> bytes:
    """Decode strict 86-char padding-free Base64url string back into exact 64 bytes."""
    if len(b64_token) != 86:
        raise TokenFormatError(f"Expected 86 Base64url chars, got {len(b64_token)}")
    try:
        raw = base64.b64decode(b64_token + "==", altchars=b"-_", validate=True)
    except Exception as exc:
        raise TokenFormatError("Malformed Base64url token") from exc
    if len(raw) != 64 or token_to_base64url(raw) != b64_token:
        raise TokenFormatError("Non-canonical Base64url token encoding")
    return raw


def _validate_hsm_key(hsm_epoch_key: bytes) -> None:
    if len(hsm_epoch_key) < MIN_HSM_KEY_BYTES:
        raise TokenFormatError(f"hsm_epoch_key must be at least {MIN_HSM_KEY_BYTES} bytes")


def _validate_origin_ts_freshness(
    origin_ts_mod24h: int, *, now: float, max_age_sec: int, max_future_skew_sec: int = 5
) -> None:
    """Verify origin_ts_mod24h falls within [-max_future_skew_sec, +max_age_sec] modulo 86,400."""
    now_mod = int(now) % 86_400
    age = (now_mod - origin_ts_mod24h) % 86_400
    # Treat wrap-around values near 86,400 as slight future clock skew
    if age > 43_200:
        future_skew = 86_400 - age
        if future_skew > max_future_skew_sec:
            raise TokenReplayError("Risk token timestamp is too far in the future")
    elif age > max_age_sec:
        raise TokenReplayError("Risk token has exceeded freshness window")


def pack_risk_token(
    *,
    flags: int,
    hop_count: int,
    pattern_mask: int,
    risk_score: float,
    origin_ts_mod24h: int,
    delta_t_log8: int,
    issuer_bank_id: int,
    hsm_key_id: int,
    trace_cluster_id: bytes,
    graph_sketch_8b: bytes,
    tx_binding_12b: bytes,
    hsm_epoch_key: bytes,
) -> bytes:
    """Pack and HMAC-SHA256 sign an exact 64-byte Risk Token."""
    _validate_hsm_key(hsm_epoch_key)
    if len(trace_cluster_id) != 16:
        raise TokenFormatError("trace_cluster_id must be exactly 16 bytes")
    if len(graph_sketch_8b) != 8:
        raise TokenFormatError("graph_sketch_8b must be exactly 8 bytes")
    if len(tx_binding_12b) != 12:
        raise TokenFormatError("tx_binding_12b must be exactly 12 bytes")

    b0 = (TOKEN_VERSION << 4) | (flags & 0x0F)
    b1 = ((max(0, min(hop_count, 15)) & 0x0F) << 4) | (pattern_mask & 0x0F)
    score_q16 = max(0, min(65535, int(round(risk_score * 65535))))
    ts_delta = ((origin_ts_mod24h & 0xFFFFFF) << 8) | (delta_t_log8 & 0xFF)
    issuer_kid = ((issuer_bank_id & 0xFFFF) << 16) | (hsm_key_id & 0xFFFF)

    body_48b = BODY_STRUCT.pack(
        b0,
        b1,
        score_q16,
        ts_delta,
        issuer_kid,
        trace_cluster_id,
        graph_sketch_8b,
        tx_binding_12b,
    )
    mac_16b = hmac.new(hsm_epoch_key, body_48b, hashlib.sha256).digest()[:16]
    token = body_48b + mac_16b
    if len(token) != 64:
        raise TokenFormatError("Packed token did not equal 64 bytes")
    return token


def verify_and_decode(
    token_64b: bytes,
    *,
    expected_tx_binding: bytes,
    hsm_epoch_key: bytes,
    replay_guard: ReplayGuard | None = None,
    check_freshness: bool = False,
    now: float | None = None,
) -> dict[str, Any]:
    """Verify HMAC-SHA256 & anti-replay binding, then decode to Token64Decoded dict."""
    _validate_hsm_key(hsm_epoch_key)
    if len(token_64b) != 64:
        raise TokenFormatError(f"Risk token must be exactly 64 bytes, got {len(token_64b)}")

    body_48b = token_64b[:48]
    actual_mac = token_64b[48:]
    expected_mac = hmac.new(hsm_epoch_key, body_48b, hashlib.sha256).digest()[:16]
    if not hmac.compare_digest(actual_mac, expected_mac):
        raise TokenIntegrityError("HMAC-SHA256 verification failed: token tampered or wrong key")

    (
        b0,
        b1,
        score_q16,
        ts_delta,
        issuer_kid,
        trace_cluster_id,
        _graph_sketch_8b,
        tx_binding_12b,
        mac_16b,
    ) = TOKEN_STRUCT.unpack(token_64b)

    version = (b0 >> 4) & 0x0F
    if version != TOKEN_VERSION:
        raise TokenFormatError(f"Unsupported risk token version: {version}")

    if not hmac.compare_digest(tx_binding_12b, expected_tx_binding):
        raise TokenReplayError("Anti-replay tx_binding mismatch: token bound to another transfer")

    origin_ts_mod24h = (ts_delta >> 8) & 0xFFFFFF
    if check_freshness:
        ts_now = time.time() if now is None else now
        max_age = replay_guard.ttl_sec if replay_guard is not None else 900
        _validate_origin_ts_freshness(origin_ts_mod24h, now=ts_now, max_age_sec=max_age)

    if replay_guard is not None:
        replay_guard.check_and_record(tx_binding_12b + mac_16b, now=now)

    flags_bits = b0 & 0x0F
    hop_count = (b1 >> 4) & 0x0F
    pattern_bits = b1 & 0x0F
    delta_t_code = ts_delta & 0xFF
    issuer_bank_id = (issuer_kid >> 16) & 0xFFFF
    hsm_key_id = issuer_kid & 0xFFFF

    return {
        "byte_length": 64,
        "base64url": token_to_base64url(token_64b),
        "hex": token_64b.hex(),
        "pii_contained": False,
        "fields": {
            "version": version,
            "flags": [name for mask, name in _FLAG_NAMES if flags_bits & mask],
            "hop_count": hop_count,
            "patterns": [name for mask, name in _PATTERN_NAMES if pattern_bits & mask],
            "risk_score": round(score_q16 / 65535.0, 4),
            "delta_t_sec": decode_delta_t_log8(delta_t_code),
            "issuer_bank_id": issuer_bank_id,
            "hsm_key_id": hsm_key_id,
            "trace_cluster_id": f"0x{trace_cluster_id.hex().upper()}",
            "anti_replay_digest_hex": tx_binding_12b.hex(),
            "hmac_tag_hex": mac_16b.hex(),
        },
    }
