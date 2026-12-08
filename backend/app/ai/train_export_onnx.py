"""Train 5-bank FedAvg TemporalAttentionMLP, export INT8 ONNX CPU model & run 3-way Ablation."""

from __future__ import annotations

import copy
import json
import math
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np
import onnxruntime as ort
import torch
import torch.nn as nn
from onnxruntime.quantization import QuantType, quantize_dynamic
from sklearn.metrics import average_precision_score, precision_score, recall_score
from sklearn.preprocessing import StandardScaler

from app.ai.dataset_gen import generate_vn_payment_dataset, temporal_train_val_test_split
from app.ai.inference import FEATURE_NAMES
from app.config import (
    BENCHMARK_METRICS_PATH,
    MODELS_DIR,
    ONNX_MODEL_PATH,
    OPERATING_FPR_CAP,
    SCALER_META_PATH,
)


class TemporalAttentionMLP(nn.Module):
    """Lightweight Temporal Feature-Gated MLP (~26K params) optimized for INT8 CPU inference."""

    def __init__(self, in_features: int = 12) -> None:
        super().__init__()
        self.attn_gate = nn.Sequential(
            nn.Linear(in_features, in_features),
            nn.Sigmoid(),
        )
        self.net = nn.Sequential(
            nn.Linear(in_features, 128),
            nn.ReLU(),
            nn.Linear(128, 128),
            nn.ReLU(),
            nn.Linear(128, 64),
            nn.ReLU(),
            nn.Linear(64, 1),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        gated = x * self.attn_gate(x)
        return self.net(gated).squeeze(-1)


def _calibrate_threshold_at_fpr(
    y_val: np.ndarray, scores_val: np.ndarray, fpr_cap: float = OPERATING_FPR_CAP
) -> float:
    """Find threshold strictly satisfying FPR <= fpr_cap on validation set (tie-safe)."""
    neg_scores = np.sort(scores_val[y_val == 0].astype(np.float64))
    if len(neg_scores) == 0:
        return 0.5
    # Allow at most floor(fpr_cap * 0.90 * N_neg) false positives on validation split
    max_fp = max(1, int(math.floor(fpr_cap * 0.90 * len(neg_scores))))
    idx = max(0, len(neg_scores) - max_fp - 1)
    return float(neg_scores[idx])


def _evaluate_scores(
    y_test: np.ndarray, scores_test: np.ndarray, threshold: float
) -> dict[str, float]:
    preds = (scores_test.astype(np.float64) > threshold).astype(np.int64)
    neg_mask = y_test == 0
    fp = int(((preds == 1) & neg_mask).sum())
    tn = int(((preds == 0) & neg_mask).sum())
    fpr_actual = fp / max(1, fp + tn)
    return {
        "recall_at_05fpr": round(float(recall_score(y_test, preds, zero_division=0)), 4),
        "precision": round(float(precision_score(y_test, preds, zero_division=0)), 4),
        "pr_auc": round(float(average_precision_score(y_test, scores_test)), 4),
        "fpr_actual": round(float(fpr_actual), 5),
    }


def _train_local_epochs(
    model: nn.Module,
    x_bank: np.ndarray,
    y_bank: np.ndarray,
    *,
    epochs: int = 2,
    lr: float = 2e-3,
    batch_size: int = 256,
    pos_weight: float = 8.0,
) -> dict[str, torch.Tensor]:
    model.train()
    opt = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=1e-4)
    loss_fn = nn.BCEWithLogitsLoss(pos_weight=torch.tensor([pos_weight], dtype=torch.float32))
    n = len(x_bank)
    x_t = torch.from_numpy(x_bank)
    y_t = torch.from_numpy(y_bank.astype(np.float32))

    for _ in range(epochs):
        perm = torch.randperm(n)
        for start in range(0, n, batch_size):
            idx = perm[start : start + batch_size]
            opt.zero_grad()
            logits = model(x_t[idx])
            loss = loss_fn(logits, y_t[idx])
            loss.backward()
            opt.step()

    return {k: v.detach().clone() for k, v in model.state_dict().items()}


def _train_fedavg_model(
    x_train: np.ndarray,
    y_train: np.ndarray,
    banks_train: np.ndarray,
    *,
    rounds: int = 8,
    local_epochs: int = 2,
    seed: int = 42,
) -> TemporalAttentionMLP:
    """5-Bank FedAvg simulation: local bank updates averaged without sharing raw bank rows."""
    torch.manual_seed(seed)
    global_model = TemporalAttentionMLP(in_features=x_train.shape[1])
    unique_banks = sorted(int(b) for b in np.unique(banks_train))

    for _round_idx in range(rounds):
        global_state = copy.deepcopy(global_model.state_dict())
        client_states: list[tuple[int, dict[str, torch.Tensor]]] = []

        for bank_id in unique_banks:
            mask = banks_train == bank_id
            if mask.sum() < 16:
                continue
            local_model = TemporalAttentionMLP(in_features=x_train.shape[1])
            local_model.load_state_dict(global_state)
            updated = _train_local_epochs(
                local_model,
                x_train[mask],
                y_train[mask],
                epochs=local_epochs,
                lr=2e-3,
            )
            client_states.append((int(mask.sum()), updated))

        total_samples = sum(n for n, _ in client_states)
        if total_samples == 0:
            continue
        avg_state: dict[str, torch.Tensor] = {}
        for key in global_state:
            weighted = sum(
                (n / total_samples) * st[key].float() for n, st in client_states
            )
            avg_state[key] = weighted.to(global_state[key].dtype)
        global_model.load_state_dict(avg_state)

    global_model.eval()
    return global_model


def _rule_based_token_scores(raw_features: np.ndarray) -> np.ndarray:
    """Baseline (B): Deterministic static rule score using 64B Token + local thresholds."""
    is_sub10m = raw_features[:, 1]
    cum_ratio = np.clip(raw_features[:, 2], 0.0, 2.0) / 2.0
    fast_turn = (raw_features[:, 3] <= np.log10(61.0)).astype(np.float32)
    fresh_mule = (raw_features[:, 6] <= np.log10(31.0)).astype(np.float32)
    in_hop = np.clip(raw_features[:, 7], 0.0, 3.0) / 3.0
    in_risk = raw_features[:, 8]
    in_simo = raw_features[:, 9]
    ema_decay = raw_features[:, 10]

    score = (
        0.16 * is_sub10m
        + 0.08 * cum_ratio
        + 0.14 * fast_turn
        + 0.14 * fresh_mule
        + 0.12 * in_hop
        + 0.22 * in_risk
        + 0.06 * in_simo
        + 0.14 * ema_decay
    )
    return np.clip(score, 0.0, 1.0)


def _predict_torch_logits(model: nn.Module, x: np.ndarray) -> np.ndarray:
    model.eval()
    with torch.no_grad():
        return model(torch.from_numpy(x.astype(np.float32))).numpy().astype(np.float64)


def _export_and_quantize_int8(model: TemporalAttentionMLP, out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fp32_tmp = out_path.with_suffix(".fp32.tmp.onnx")
    dummy = torch.randn(1, len(FEATURE_NAMES), dtype=torch.float32)

    try:
        torch.onnx.export(
            model,
            (dummy,),
            str(fp32_tmp),
            input_names=["features"],
            output_names=["logit"],
            dynamic_axes={"features": {0: "batch"}, "logit": {0: "batch"}},
            opset_version=17,
            dynamo=False,
        )
        quantize_dynamic(
            model_input=str(fp32_tmp),
            model_output=str(out_path),
            weight_type=QuantType.QInt8,
        )
    finally:
        if fp32_tmp.exists():
            fp32_tmp.unlink()


def _benchmark_torch_cpu_p99(model: nn.Module, x_sample: np.ndarray, n_runs: int = 500) -> float:
    """Measure genuine warmed single-sample CPU p99 latency for PyTorch baseline."""
    model.eval()
    single = torch.from_numpy(x_sample[:1].astype(np.float32))
    with torch.no_grad():
        for _ in range(30):
            model(single)
        lats: list[float] = []
        for _ in range(n_runs):
            t0 = time.perf_counter()
            model(single)
            lats.append((time.perf_counter() - t0) * 1000.0)
    return round(float(np.percentile(lats, 99)), 3)


def _benchmark_rule_cpu_p99(x_raw_sample: np.ndarray, n_runs: int = 500) -> float:
    """Measure genuine warmed single-sample CPU p99 latency for Rule-Based 64B Token."""
    single = x_raw_sample[:1].astype(np.float32)
    for _ in range(30):
        _rule_based_token_scores(single)
    lats: list[float] = []
    for _ in range(n_runs):
        t0 = time.perf_counter()
        _rule_based_token_scores(single)
        lats.append((time.perf_counter() - t0) * 1000.0)
    return round(float(np.percentile(lats, 99)), 3)


def _benchmark_onnx_cpu(
    onnx_path: Path, x_sample: np.ndarray, n_runs: int = 1000
) -> tuple[ort.InferenceSession, dict[str, float]]:
    sess_opts = ort.SessionOptions()
    sess_opts.intra_op_num_threads = 2
    sess_opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
    session = ort.InferenceSession(
        str(onnx_path), sess_options=sess_opts, providers=["CPUExecutionProvider"]
    )
    input_name = session.get_inputs()[0].name
    single = x_sample[:1].astype(np.float32)
    shap_batch = np.repeat(single, 2 * len(FEATURE_NAMES) + 2, axis=0)

    # Warmup
    for _ in range(50):
        session.run(None, {input_name: single})
        session.run(None, {input_name: shap_batch})

    lat_single: list[float] = []
    for _ in range(n_runs):
        t0 = time.perf_counter()
        session.run(None, {input_name: single})
        lat_single.append((time.perf_counter() - t0) * 1000.0)

    lat_shap: list[float] = []
    for _ in range(250):
        t0 = time.perf_counter()
        session.run(None, {input_name: shap_batch})
        lat_shap.append((time.perf_counter() - t0) * 1000.0)

    s_arr = np.array(lat_single)
    b_arr = np.array(lat_shap)
    stats = {
        "single_p50_ms": round(float(np.percentile(s_arr, 50)), 3),
        "single_p95_ms": round(float(np.percentile(s_arr, 95)), 3),
        "single_p99_ms": round(float(np.percentile(s_arr, 99)), 3),
        "shap_batch26_p50_ms": round(float(np.percentile(b_arr, 50)), 3),
        "shap_batch26_p99_ms": round(float(np.percentile(b_arr, 99)), 3),
    }
    return session, stats


def run_training_and_ablation(num_tx: int = 50_000, seed: int = 42) -> dict[str, Any]:
    """End-to-end leak-free training, INT8 ONNX export, CPU profiling, and 3-way Ablation."""
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    ds = generate_vn_payment_dataset(num_tx=num_tx, seed=seed)
    tr_idx, va_idx, te_idx = temporal_train_val_test_split(ds.timestamps)

    x_tr_raw, y_tr, b_tr = ds.features[tr_idx], ds.labels[tr_idx], ds.sender_banks[tr_idx]
    x_va_raw, y_va = ds.features[va_idx], ds.labels[va_idx]
    x_te_raw, y_te = ds.features[te_idx], ds.labels[te_idx]

    # Fit StandardScaler STRICTLY on train split only (zero leakage)
    scaler = StandardScaler()
    x_tr = scaler.fit_transform(x_tr_raw).astype(np.float32)
    x_va = scaler.transform(x_va_raw).astype(np.float32)
    x_te = scaler.transform(x_te_raw).astype(np.float32)

    # ------------------------------------------------------------------
    # Model (A): Siloed Local FDS (mask out cross-bank 64B Token features 7..10)
    # ------------------------------------------------------------------
    silo_tr = x_tr.copy()
    silo_va = x_va.copy()
    silo_te = x_te.copy()
    for arr in (silo_tr, silo_va, silo_te):
        arr[:, 7:11] = 0.0

    torch.manual_seed(seed + 1)
    silo_model = TemporalAttentionMLP(in_features=12)
    _train_local_epochs(silo_model, silo_tr, y_tr, epochs=10, lr=2e-3, pos_weight=6.0)
    silo_val_logits = _predict_torch_logits(silo_model, silo_va)
    silo_test_logits = _predict_torch_logits(silo_model, silo_te)
    silo_thr = _calibrate_threshold_at_fpr(y_va, silo_val_logits, OPERATING_FPR_CAP)
    silo_metrics = _evaluate_scores(y_te, silo_test_logits, silo_thr)
    silo_p99_ms = _benchmark_torch_cpu_p99(silo_model, silo_te)

    # ------------------------------------------------------------------
    # Model (B): Rule-Based 64B Token (static heuristic over Token64 + local rules)
    # ------------------------------------------------------------------
    rule_val_scores = _rule_based_token_scores(x_va_raw)
    rule_test_scores = _rule_based_token_scores(x_te_raw)
    rule_p99_ms = _benchmark_rule_cpu_p99(x_te_raw)
    rule_thr = _calibrate_threshold_at_fpr(y_va, rule_val_scores, OPERATING_FPR_CAP)
    rule_metrics = _evaluate_scores(y_te, rule_test_scores, rule_thr)

    # ------------------------------------------------------------------
    # Model (C): NexusGuard Fed-TGN (5-bank FedAvg -> Quantized INT8 ONNX on CPU)
    # ------------------------------------------------------------------
    fed_model = _train_fedavg_model(x_tr, y_tr, b_tr, rounds=8, local_epochs=2, seed=seed)
    param_count = sum(p.numel() for p in fed_model.parameters())
    _export_and_quantize_int8(fed_model, ONNX_MODEL_PATH)

    session, latency_stats = _benchmark_onnx_cpu(ONNX_MODEL_PATH, x_te)
    input_name = session.get_inputs()[0].name

    # Evaluate the ACTUAL INT8 ONNX Runtime logits on val & test (no float32 sigmoid saturation!)
    va_logits = session.run(None, {input_name: x_va})[0].reshape(-1).astype(np.float64)
    te_logits = session.run(None, {input_name: x_te})[0].reshape(-1).astype(np.float64)
    fed_thr_logit = _calibrate_threshold_at_fpr(y_va, va_logits, OPERATING_FPR_CAP)
    fed_metrics = _evaluate_scores(y_te, te_logits, fed_thr_logit)
    fed_thr = float(1.0 / (1.0 + math.exp(-max(-20.0, min(20.0, fed_thr_logit)))))

    # Save scaler & normal baseline metadata for live ONNX SHAP
    normal_mask = y_tr == 0
    baseline_norm = x_tr[normal_mask].mean(axis=0).tolist()
    scaler_meta = {
        "model_version": "fed-tgn-int8-v1.0",
        "feature_names": list(FEATURE_NAMES),
        "mean": [float(v) for v in scaler.mean_],
        "scale": [float(v) for v in scaler.scale_],
        "baseline_norm": [float(v) for v in baseline_norm],
        "calibrated_threshold_05fpr": round(fed_thr, 4),
        "parameter_count": param_count,
        "onnx_size_kb": round(ONNX_MODEL_PATH.stat().st_size / 1024.0, 1),
        "trained_at_iso": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
    }
    SCALER_META_PATH.write_text(json.dumps(scaler_meta, indent=2), encoding="utf-8")

    benchmark_payload = {
        "dataset_info": {
            **ds.metadata,
            "train_size": int(len(tr_idx)),
            "val_size": int(len(va_idx)),
            "test_size": int(len(te_idx)),
            "parameter_count": param_count,
            "onnx_size_kb": scaler_meta["onnx_size_kb"],
        },
        "operating_fpr_cap": OPERATING_FPR_CAP,
        "models": [
            {
                "name": "Siloed Local FDS (No 64B Token)",
                **silo_metrics,
                "p99_ms": silo_p99_ms,
            },
            {
                "name": "Rule-Based 64B Token",
                **rule_metrics,
                "p99_ms": rule_p99_ms,
            },
            {
                "name": "NexusGuard Fed-TGN (INT8 ONNX)",
                **fed_metrics,
                "p99_ms": latency_stats["shap_batch26_p99_ms"],
            },
        ],
        "latency_distribution_ms": latency_stats,
    }
    BENCHMARK_METRICS_PATH.write_text(json.dumps(benchmark_payload, indent=2), encoding="utf-8")
    return benchmark_payload


if __name__ == "__main__":
    result = run_training_and_ablation()
    print(json.dumps(result, indent=2))
