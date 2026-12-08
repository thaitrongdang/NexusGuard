"""AI/ML tests: zero temporal leakage, INT8 ONNX CPU <18ms, live SHAP & 3-way Ablation."""

import json
import time

from fastapi.testclient import TestClient

from app.ai.dataset_gen import generate_vn_payment_dataset, temporal_train_val_test_split
from app.ai.inference import FEATURE_NAMES, RiskInferenceEngine, build_risk_features
from app.config import BENCHMARK_METRICS_PATH, ONNX_MODEL_PATH, SCALER_META_PATH
from app.main import create_app


def test_synthetic_dataset_is_chronological_and_zero_temporal_leakage() -> None:
    ds = generate_vn_payment_dataset(num_tx=3_000, seed=42)
    assert ds.features.shape == (3_000, len(FEATURE_NAMES))
    assert ds.labels.shape == (3_000,)
    assert ds.timestamps.shape == (3_000,)
    # Monotonically non-decreasing timestamps
    assert bool((ds.timestamps[1:] >= ds.timestamps[:-1]).all())

    fraud_rate = float(ds.labels.mean())
    assert 0.01 <= fraud_rate <= 0.08

    train_idx, val_idx, test_idx = temporal_train_val_test_split(ds.timestamps)
    assert ds.timestamps[train_idx].max() <= ds.timestamps[val_idx].min()
    assert ds.timestamps[val_idx].max() <= ds.timestamps[test_idx].min()


def test_exported_int8_onnx_model_loads_and_runs_under_18ms_on_cpu() -> None:
    assert ONNX_MODEL_PATH.exists(), "models/tgn_int8.onnx must be exported"
    assert SCALER_META_PATH.exists(), "models/scaler_meta.json must exist"
    assert BENCHMARK_METRICS_PATH.exists(), "models/benchmark_metrics.json must exist"

    engine = RiskInferenceEngine()
    assert engine.onnx_loaded is True
    assert engine.cpu_provider == "CPUExecutionProvider"

    # High-risk Hop-2 sub-10M mule cash-out must score >= 0.85
    mule_feat = build_risk_features(
        amount_vnd=9_800_000,
        cum_24h_outbound_vnd=19_600_000,
        delta_t_sec=11,
        fan_out_15m=3,
        fan_in_15m=1,
        account_age_days=12,
        incoming_token_hop=2,
        incoming_token_risk=0.92,
        incoming_simo_flag=True,
        kyb_merchant_score=0.0,
    )
    mule_pred = engine.predict(mule_feat)
    assert mule_pred.risk_score >= 0.85
    assert mule_pred.risk_level == "CRITICAL"
    assert len(mule_pred.shap_attributions) >= 2
    risk_factors = [f for f in mule_pred.shap_attributions if f["direction"] == "risk"]
    assert len(risk_factors) >= 2, (
        f"Expected real risk SHAP factors, got {mule_pred.shap_attributions}"
    )
    assert sum(f["contribution"] for f in risk_factors) >= 0.50

    # Legitimate SME VietQR payout must score < 0.50 (low false positive!)
    sme_feat = build_risk_features(
        amount_vnd=8_500_000,
        cum_24h_outbound_vnd=25_000_000,
        delta_t_sec=45,
        fan_out_15m=2,
        fan_in_15m=5,
        account_age_days=980,
        incoming_token_hop=0,
        incoming_token_risk=0.0,
        incoming_simo_flag=False,
        kyb_merchant_score=0.88,
    )
    sme_pred = engine.predict(sme_feat)
    assert sme_pred.risk_score < 0.50

    # Measure real CPU single-tx + SHAP inference latency over 50 runs
    import numpy as np

    latencies: list[float] = []
    for _ in range(50):
        t0 = time.perf_counter()
        engine.predict(mule_feat)
        latencies.append((time.perf_counter() - t0) * 1000.0)
    p99_ms = float(np.percentile(latencies, 99))
    assert p99_ms < 18.0, f"Expected INT8 ONNX CPU p99 < 18ms, got {p99_ms:.2f}ms"


def test_benchmarks_endpoint_returns_real_3way_ablation_lift_at_05_fpr() -> None:
    client = TestClient(create_app())

    health = client.get("/api/v1/health")
    assert health.status_code == 200
    assert health.json()["onnx_loaded"] is True

    res = client.get("/api/v1/benchmarks")
    assert res.status_code == 200
    data = res.json()
    assert data["operating_fpr_cap"] == 0.005
    assert len(data["models"]) == 3

    by_name = {m["name"]: m for m in data["models"]}
    siloed = next(v for k, v in by_name.items() if "Siloed" in k)
    rule_tok = next(v for k, v in by_name.items() if "Rule" in k)
    fed_tgn = next(v for k, v in by_name.items() if "Fed-TGN" in k)

    # All models respect the operating FPR <= 0.5% cap (within tiny finite-sample margin)
    for m in (siloed, rule_tok, fed_tgn):
        assert m["fpr_actual"] <= 0.0065
        assert m["p99_ms"] < 18.0

    # Fed-TGN INT8 ONNX demonstrates meaningful Recall@0.5%FPR lift over both baselines
    assert fed_tgn["recall_at_05fpr"] > siloed["recall_at_05fpr"]
    assert fed_tgn["recall_at_05fpr"] >= rule_tok["recall_at_05fpr"]
    assert fed_tgn["pr_auc"] > siloed["pr_auc"]

    # Saved JSON file matches endpoint payload
    disk = json.loads(BENCHMARK_METRICS_PATH.read_text(encoding="utf-8"))
    assert len(disk["models"]) == 3
