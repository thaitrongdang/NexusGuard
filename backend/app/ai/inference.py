"""CPU risk inference engine: INT8 ONNX Runtime + batched SHAP with deterministic fallback."""

from __future__ import annotations

import json
import math
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import numpy as np

from app.config import (
    ONNX_MODEL_PATH,
    QD2345_DAILY_LIMIT_VND,
    RISK_GATE_THRESHOLD,
    RISK_HIGH_THRESHOLD,
    RISK_MEDIUM_THRESHOLD,
    SCALER_META_PATH,
    SUB10M_BAND_MAX_VND,
    SUB10M_BAND_MIN_VND,
)
from app.crypto.token64 import PAT_FAST_TURN, PAT_FRESH_MULE, PAT_SUB10M, PAT_SUB20M_DAY

FEATURE_NAMES: tuple[str, ...] = (
    "amount_vnd_log",
    "is_sub10m_band",
    "cum_24h_outbound_ratio_20m",
    "turnaround_dt_sec_log",
    "fan_out_15m_count",
    "fan_in_15m_count",
    "account_age_days_log",
    "incoming_token_hop",
    "incoming_token_risk",
    "incoming_simo_flag",
    "token_ema_decay",
    "kyb_merchant_score",
)


@dataclass(frozen=True)
class RiskFeatures:
    """12 strict causal temporal features (computed exclusively from events < t_tx)."""

    amount_vnd_log: float
    is_sub10m_band: float
    cum_24h_outbound_ratio_20m: float
    turnaround_dt_sec_log: float
    fan_out_15m_count: float
    fan_in_15m_count: float
    account_age_days_log: float
    incoming_token_hop: float
    incoming_token_risk: float
    incoming_simo_flag: float
    token_ema_decay: float
    kyb_merchant_score: float

    # Raw metadata for readable SHAP labels (not fed as extra model inputs)
    amount_vnd: int = 0
    delta_t_sec: int = 0
    account_age_days: int = 365
    recipient_simo_watchlist: bool = False

    def to_vector(self) -> np.ndarray:
        return np.array(
            [
                self.amount_vnd_log,
                self.is_sub10m_band,
                self.cum_24h_outbound_ratio_20m,
                self.turnaround_dt_sec_log,
                self.fan_out_15m_count,
                self.fan_in_15m_count,
                self.account_age_days_log,
                self.incoming_token_hop,
                self.incoming_token_risk,
                self.incoming_simo_flag,
                self.token_ema_decay,
                self.kyb_merchant_score,
            ],
            dtype=np.float32,
        )


@dataclass(frozen=True)
class RiskPrediction:
    risk_score: float
    risk_level: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    pattern_mask: int
    pattern_label: str
    shap_attributions: list[dict[str, Any]]
    inference_ms: float


def build_risk_features(
    *,
    amount_vnd: int,
    cum_24h_outbound_vnd: int,
    delta_t_sec: int,
    fan_out_15m: int,
    fan_in_15m: int,
    account_age_days: int,
    incoming_token_hop: int,
    incoming_token_risk: float,
    incoming_simo_flag: bool,
    kyb_merchant_score: float,
    recipient_simo_watchlist: bool = False,
) -> RiskFeatures:
    """Construct the 12-dim causal temporal feature vector strictly from past state."""
    is_sub10m = 1.0 if SUB10M_BAND_MIN_VND <= amount_vnd <= SUB10M_BAND_MAX_VND else 0.0
    cum_ratio = (cum_24h_outbound_vnd + amount_vnd) / float(QD2345_DAILY_LIMIT_VND)
    dt_clamped = max(0, delta_t_sec)
    ema_decay = (
        incoming_token_risk * math.exp(-dt_clamped / 300.0) if incoming_token_risk > 0 else 0.0
    )
    return RiskFeatures(
        amount_vnd_log=math.log10(max(0, amount_vnd) + 1.0),
        is_sub10m_band=is_sub10m,
        cum_24h_outbound_ratio_20m=min(10.0, cum_ratio),
        turnaround_dt_sec_log=math.log10(dt_clamped + 1.0),
        fan_out_15m_count=float(fan_out_15m),
        fan_in_15m_count=float(fan_in_15m),
        account_age_days_log=math.log10(max(0, account_age_days) + 1.0),
        incoming_token_hop=float(incoming_token_hop),
        incoming_token_risk=float(incoming_token_risk),
        incoming_simo_flag=1.0 if incoming_simo_flag else 0.0,
        token_ema_decay=float(ema_decay),
        kyb_merchant_score=float(kyb_merchant_score),
        amount_vnd=amount_vnd,
        delta_t_sec=dt_clamped,
        account_age_days=account_age_days,
        recipient_simo_watchlist=recipient_simo_watchlist,
    )


def classify_risk_level(score: float) -> Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]:
    if score >= RISK_GATE_THRESHOLD:
        return "CRITICAL"
    if score >= RISK_HIGH_THRESHOLD:
        return "HIGH"
    if score >= RISK_MEDIUM_THRESHOLD:
        return "MEDIUM"
    return "LOW"


def detect_patterns(features: RiskFeatures) -> tuple[int, str]:
    """Compute the 4-bit Token64 pattern mask and human-readable label."""
    mask = 0
    if features.is_sub10m_band > 0.5:
        mask |= PAT_SUB10M
    if 0.85 <= features.cum_24h_outbound_ratio_20m <= 1.05 or (
        features.is_sub10m_band > 0.5 and features.cum_24h_outbound_ratio_20m >= 0.90
    ):
        mask |= PAT_SUB20M_DAY
    if features.delta_t_sec <= 60 and (
        features.incoming_token_risk > 0.0 or features.fan_in_15m_count > 0
    ):
        mask |= PAT_FAST_TURN
    if features.account_age_days <= 30:
        mask |= PAT_FRESH_MULE

    if (mask & PAT_SUB10M) and (mask & PAT_FAST_TURN):
        label = "Sub-10M Smurfing (Peel-Chain + Star)"
    elif mask & PAT_SUB20M_DAY:
        label = "Sub-20M Daily Threshold Structuring"
    elif features.recipient_simo_watchlist:
        label = "SIMO 2.0 Watchlist Counterparty"
    elif (mask & PAT_FAST_TURN) and features.incoming_token_risk >= 0.5:
        label = "Rapid Interbank Contagion Relay"
    elif mask & PAT_FRESH_MULE:
        label = "Fresh Mule Account Activity"
    else:
        label = "Normal Retail / SME Flow"
    return mask, label


class RiskInferenceEngine:
    """Runs INT8 ONNX CPU inference + fast SHAP when model exists, else causal fallback."""

    def __init__(
        self,
        model_path: Path | None = None,
        scaler_path: Path | None = None,
    ) -> None:
        self._model_path = model_path or ONNX_MODEL_PATH
        self._scaler_path = scaler_path or SCALER_META_PATH
        self.onnx_loaded: bool = False
        self.cpu_provider: str = "CPUExecutionProvider"
        self.model_version: str = "rule-fallback-v1.0"
        self._session: Any = None
        self._input_name: str = "features"
        self._mean: np.ndarray | None = None
        self._scale: np.ndarray | None = None
        self._baseline_norm: np.ndarray | None = None
        self._try_load_onnx()

    def _try_load_onnx(self) -> None:
        if not (self._model_path.exists() and self._scaler_path.exists()):
            return
        import onnxruntime as ort

        sess_opts = ort.SessionOptions()
        sess_opts.intra_op_num_threads = 2
        sess_opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        self._session = ort.InferenceSession(
            str(self._model_path),
            sess_options=sess_opts,
            providers=["CPUExecutionProvider"],
        )
        self._input_name = self._session.get_inputs()[0].name
        meta = json.loads(self._scaler_path.read_text(encoding="utf-8"))
        self._mean = np.array(meta["mean"], dtype=np.float32)
        self._scale = np.array(meta["scale"], dtype=np.float32)
        self._baseline_norm = np.array(
            meta.get("baseline_norm", [0.0] * len(FEATURE_NAMES)), dtype=np.float32
        )
        self.model_version = str(meta.get("model_version", "fed-tgn-int8-v1.0"))
        self.onnx_loaded = True

    def _sigmoid(self, x: np.ndarray) -> np.ndarray:
        return 1.0 / (1.0 + np.exp(-np.clip(x, -20.0, 20.0)))

    def _predict_onnx(self, features: RiskFeatures) -> tuple[float, list[dict[str, Any]]]:
        assert self._session is not None
        assert self._mean is not None and self._scale is not None
        assert self._baseline_norm is not None

        vec = features.to_vector()
        x_norm = (vec - self._mean) / np.where(self._scale == 0, 1.0, self._scale)
        n_feat = len(FEATURE_NAMES)

        # Single vectorized ONNX batch (26 x 12) for symmetric 2-point Log-Odds Shapley:
        # row 0: x_actual
        # rows 1..12: leave-one-out x_{-i} (replace feature i with baseline)
        # row 13: baseline b
        # rows 14..25: add-one-in b_{+i} (replace baseline feature i with x_i)
        batch = np.empty((2 * n_feat + 2, n_feat), dtype=np.float32)
        batch[0] = x_norm
        batch[1 : n_feat + 1] = x_norm
        batch[n_feat + 1] = self._baseline_norm
        batch[n_feat + 2 :] = self._baseline_norm
        for idx in range(n_feat):
            batch[1 + idx, idx] = self._baseline_norm[idx]
            batch[n_feat + 2 + idx, idx] = x_norm[idx]

        raw_logits = self._session.run(None, {self._input_name: batch})[0]
        logits = raw_logits.reshape(-1).astype(np.float64)
        logit_actual = float(logits[0])
        logit_base = float(logits[n_feat + 1])

        model_prob = float(self._sigmoid(np.array([logit_actual]))[0])
        prob_base = float(self._sigmoid(np.array([logit_base]))[0])

        # Symmetric Shapley in logit space (immune to sigmoid saturation at risk=0.99!)
        logit_contribs: list[float] = []
        for idx in range(n_feat):
            loo_delta = logit_actual - float(logits[1 + idx])
            aoi_delta = float(logits[n_feat + 2 + idx]) - logit_base
            logit_contribs.append(0.5 * (loo_delta + aoi_delta))

        # Scale strictly by model probability span (never distort with post-model watchlist clamp)
        total_abs = sum(abs(c) for c in logit_contribs)
        prob_span = max(0.05, abs(model_prob - prob_base))
        if total_abs > 1e-6:
            scaled = [c * (prob_span / total_abs) for c in logit_contribs]
        else:
            scaled = logit_contribs

        attributions = self._group_shap_attributions(features, scaled)

        # Explicit post-model SIMO 2.0 watchlist floor with its own clean attribution entry
        final_prob = model_prob
        if features.recipient_simo_watchlist and model_prob < 0.62:
            boost = round(0.62 - model_prob, 2)
            final_prob = 0.62
            attributions.insert(
                0,
                {
                    "feature": "SIMO 2.0 Watchlist Counterparty",
                    "contribution": max(0.05, boost),
                    "direction": "risk",
                },
            )
            attributions = attributions[:4]

        return round(min(0.99, max(0.01, final_prob)), 4), attributions

    def _predict_rule_fallback(
        self, features: RiskFeatures
    ) -> tuple[float, list[dict[str, Any]]]:
        """Deterministic causal risk scorer used before Slice 3 ONNX export."""
        smurf_c = 0.0
        if features.is_sub10m_band > 0.5:
            smurf_c += 0.28
        if features.cum_24h_outbound_ratio_20m >= 0.85 and features.is_sub10m_band > 0.5:
            smurf_c += 0.14
        elif features.amount_vnd >= 30_000_000 and features.recipient_simo_watchlist:
            smurf_c += 0.14

        velocity_c = 0.0
        if features.incoming_token_risk > 0.0 or features.fan_in_15m_count > 0:
            if features.delta_t_sec <= 30:
                velocity_c += 0.26
            elif features.delta_t_sec <= 120:
                velocity_c += 0.16
        if features.fan_out_15m_count >= 2:
            velocity_c += 0.08

        lineage_c = 0.0
        if features.incoming_token_risk > 0.0:
            lineage_c += 0.34 * features.incoming_token_risk + 0.05 * min(
                features.incoming_token_hop, 3.0
            )
        if features.incoming_simo_flag > 0.5:
            lineage_c += 0.12
        if features.recipient_simo_watchlist:
            lineage_c += 0.44

        mule_c = 0.0
        if features.account_age_days <= 30:
            mule_c += 0.16
        elif features.account_age_days <= 90:
            mule_c += 0.06

        kyb_offset = (
            -0.32 * features.kyb_merchant_score
            if features.incoming_token_risk < 0.85
            else -0.06 * features.kyb_merchant_score
        )

        raw_score = 0.06 + smurf_c + velocity_c + lineage_c + mule_c + kyb_offset
        score = round(min(0.98, max(0.02, raw_score)), 4)

        factors: list[dict[str, Any]] = []
        if smurf_c > 0.01:
            label = (
                f"Sub-10M Split ({features.amount_vnd / 1_000_000:.1f}M VND)"
                if features.is_sub10m_band > 0.5
                else "High-Value Structuring Signal"
            )
            factors.append(
                {"feature": label, "contribution": round(smurf_c, 2), "direction": "risk"}
            )
        if velocity_c > 0.01:
            factors.append(
                {
                    "feature": f"Velocity dt = {features.delta_t_sec}s",
                    "contribution": round(velocity_c, 2),
                    "direction": "risk",
                }
            )
        if lineage_c > 0.01:
            hop_lbl = int(features.incoming_token_hop)
            lbl = (
                "SIMO 2.0 Watchlist Signal"
                if features.recipient_simo_watchlist and hop_lbl == 0
                else f"Interbank Contagion Lineage (Hop {hop_lbl})"
            )
            factors.append(
                {"feature": lbl, "contribution": round(lineage_c, 2), "direction": "risk"}
            )
        if mule_c > 0.01:
            factors.append(
                {
                    "feature": f"Fresh Mule Profile ({features.account_age_days}d)",
                    "contribution": round(mule_c, 2),
                    "direction": "risk",
                }
            )
        if kyb_offset < -0.02:
            factors.append(
                {
                    "feature": "KYB Merchant Trust Profile",
                    "contribution": round(abs(kyb_offset), 2),
                    "direction": "safe",
                }
            )

        if not factors:
            factors.append(
                {"feature": "Normal Account Baseline", "contribution": 0.06, "direction": "safe"}
            )
        factors.sort(key=lambda item: item["contribution"], reverse=True)
        return score, factors[:4]

    def _group_shap_attributions(
        self, features: RiskFeatures, raw_contribs: list[float]
    ) -> list[dict[str, Any]]:
        # Group the 12 feature attributions into 4 interpretable SOC labels
        smurf = raw_contribs[0] + raw_contribs[1] + raw_contribs[2]
        velocity = raw_contribs[3] + raw_contribs[4] + raw_contribs[5]
        lineage = raw_contribs[7] + raw_contribs[8] + raw_contribs[9] + raw_contribs[10]
        mule = raw_contribs[6]
        kyb = raw_contribs[11]

        grouped = [
            (
                f"Sub-10M / Sub-20M Smurfing ({features.amount_vnd / 1_000_000:.1f}M)",
                smurf,
            ),
            (f"Velocity dt = {features.delta_t_sec}s", velocity),
            (f"Interbank Contagion Lineage (Hop {int(features.incoming_token_hop)})", lineage),
            (f"Fresh Mule Profile ({features.account_age_days}d)", mule),
            ("KYB Merchant Trust Profile", kyb),
        ]

        factors: list[dict[str, Any]] = []
        for name, val in grouped:
            if abs(val) < 0.005:
                continue
            factors.append(
                {
                    "feature": name,
                    "contribution": round(abs(val), 2),
                    "direction": "risk" if val >= 0 else "safe",
                }
            )
        if not factors:
            factors.append(
                {"feature": "Baseline Behavior", "contribution": 0.05, "direction": "safe"}
            )
        factors.sort(key=lambda item: item["contribution"], reverse=True)
        return factors[:4]

    def predict(self, features: RiskFeatures) -> RiskPrediction:
        start = time.perf_counter()
        if self.onnx_loaded:
            score, shap_items = self._predict_onnx(features)
        else:
            score, shap_items = self._predict_rule_fallback(features)
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
        pattern_mask, pattern_label = detect_patterns(features)
        return RiskPrediction(
            risk_score=score,
            risk_level=classify_risk_level(score),
            pattern_mask=pattern_mask,
            pattern_label=pattern_label,
            shap_attributions=shap_items,
            inference_ms=elapsed_ms,
        )
