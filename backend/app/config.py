"""Centralized regulatory, SLA, and cryptographic configuration for NexusGuard MVP."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

# Regulatory & Risk Thresholds (SBV Decision 2345, Decree 52 Art. 11, Circular 17 Art. 13)
RISK_GATE_THRESHOLD: float = 0.85
RISK_HIGH_THRESHOLD: float = 0.70
RISK_MEDIUM_THRESHOLD: float = 0.45

QD2345_SINGLE_TX_LIMIT_VND: int = 10_000_000
QD2345_DAILY_LIMIT_VND: int = 20_000_000
SUB10M_BAND_MIN_VND: int = 5_000_000
SUB10M_BAND_MAX_VND: int = 9_990_000

EARMARK_TTL_SEC: int = 900          # 15-minute Tagged-Tranche outbound gate
COOLING_OFF_SEC: int = 60           # Hop-0 SIMO 2.0 cooling-off warning timer
FAIL_OPEN_TIMEOUT_MS: int = 120     # Consortium relay hard circuit-breaker SLA
CLOCK_SKEW_MAX_MS: int = 500        # Max allowed clock drift before Fail-Open
DEFAULT_WAN_DELAY_MS: int = 15      # Healthy simulated consortium RTT
SIMO_INSTITUTIONS_COUNT: int = 147  # Participating SBV SIMO credit institutions
HSM_KEY_ID: int = 104               # Active rotating consortium HSM session key ID

OPERATING_FPR_CAP: float = 0.005    # Strict <= 0.5% False Positive Rate benchmark cap

BACKEND_ROOT = Path(__file__).resolve().parent.parent
FRONTEND_DIST_DIR = BACKEND_ROOT.parent / "frontend" / "dist"
MODELS_DIR = BACKEND_ROOT / "models"
ONNX_MODEL_PATH = MODELS_DIR / "tgn_int8.onnx"
SCALER_META_PATH = MODELS_DIR / "scaler_meta.json"
BENCHMARK_METRICS_PATH = MODELS_DIR / "benchmark_metrics.json"


def _load_hex_secret(env_var: str, length: int = 32) -> bytes:
    raw = os.getenv(env_var, "").strip()
    if raw:
        decoded = bytes.fromhex(raw)
        if len(decoded) != length:
            raise ValueError(f"{env_var} must be exactly {length * 2} hex characters")
        return decoded
    return secrets.token_bytes(length)


def _load_cors_origins() -> list[str]:
    raw = os.getenv(
        "NEXUSGUARD_CORS_ORIGINS",
        (
            "http://localhost:5173,http://127.0.0.1:5173,"
            "http://localhost:8000,http://127.0.0.1:8000,"
            "http://localhost:3000,http://127.0.0.1:3000"
        ),
    )
    return [origin.strip() for origin in raw.split(",") if origin.strip()]


@dataclass
class Settings:
    """Runtime settings for the NexusGuard FastAPI service."""

    cors_origins: list[str] = field(default_factory=_load_cors_origins)
    default_wan_delay_ms: int = field(
        default_factory=lambda: int(
            os.getenv("NEXUSGUARD_DEFAULT_WAN_DELAY_MS", str(DEFAULT_WAN_DELAY_MS))
        )
    )
    fail_open_timeout_ms: int = field(
        default_factory=lambda: int(
            os.getenv("NEXUSGUARD_FAIL_OPEN_TIMEOUT_MS", str(FAIL_OPEN_TIMEOUT_MS))
        )
    )
    hsm_epoch_key: bytes = field(
        default_factory=lambda: _load_hex_secret("NEXUSGUARD_HSM_EPOCH_KEY_HEX", 32)
    )
    voprf_epoch_secret: bytes = field(
        default_factory=lambda: _load_hex_secret("NEXUSGUARD_VOPRF_EPOCH_SECRET_HEX", 32)
    )
    epoch_id: str = field(default_factory=lambda: datetime.now(UTC).strftime("%Y-%m-%d"))
    hsm_key_id: int = HSM_KEY_ID
    model_version: str = "fed-tgn-int8-v1.0"
