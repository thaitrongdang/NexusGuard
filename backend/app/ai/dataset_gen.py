"""Synthetic VN payment generator with hard negatives and strict causal (< t_tx) features."""

from __future__ import annotations

import math
from collections import defaultdict, deque
from dataclasses import dataclass

import numpy as np

from app.config import QD2345_DAILY_LIMIT_VND, SUB10M_BAND_MAX_VND, SUB10M_BAND_MIN_VND


@dataclass
class PaymentDataset:
    features: np.ndarray        # float32 (N, 12)
    labels: np.ndarray          # int64 (N,)
    timestamps: np.ndarray      # float64 (N,) monotonically sorted seconds
    sender_banks: np.ndarray    # int64 (N,) bank_id 1..5 for 5-bank FedAvg partitioning
    metadata: dict[str, int | float | str]


@dataclass
class _AccountProfile:
    account_idx: int
    bank_id: int
    age_days: int
    kyb_score: float
    is_sme: bool
    is_mule: bool
    simo_watchlist: bool


def temporal_train_val_test_split(
    timestamps: np.ndarray,
    train_frac: float = 0.60,
    val_frac: float = 0.20,
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Strict chronological 60/20/20 split with zero timestamp overlap."""
    n = len(timestamps)
    order = np.argsort(timestamps, kind="mergesort")
    n_train = int(n * train_frac)
    n_val = int(n * (train_frac + val_frac))
    return order[:n_train], order[n_train:n_val], order[n_val:]


def generate_vn_payment_dataset(num_tx: int = 50_000, seed: int = 42) -> PaymentDataset:
    """Generate chronological 5-bank VN payments with QĐ 2345 smurfing & realistic hard negatives.

    Includes:
    - Multi-hop scam rings (~2.5%): Hop 0 -> Hop 1 -> Hop 2 -> Cash-Out (standard & zero-day).
    - Legitimate SME VietQR / COD traffic (~8%): rapid high-fan-in & sub-10M supplier payouts.
    - Legitimate fast retail pass-through chains (~4%): young & normal accounts receiving funds
      and forwarding 1-3 sub-10M transfers quickly (makes Siloed Local FDS genuinely hard at
      FPR <= 0.5% without cross-bank 64B Risk Tokens).
    - Strict causal feature extraction (< t_tx) with zero temporal leakage.
    """
    rng = np.random.default_rng(seed)
    horizon_sec = 30.0 * 86_400.0

    n_accounts = 2_000
    n_sme = 240
    n_mule = 220
    n_retail = n_accounts - n_sme - n_mule

    accounts: list[_AccountProfile] = []
    idx = 0
    for _ in range(n_retail):
        # 22% young legitimate retail/freelancer accounts overlapping mule age distribution
        age = int(rng.integers(4, 35)) if rng.random() < 0.22 else int(rng.integers(60, 2200))
        accounts.append(
            _AccountProfile(
                account_idx=idx,
                bank_id=int(rng.integers(1, 6)),
                age_days=age,
                kyb_score=float(rng.uniform(0.0, 0.30)),
                is_sme=False,
                is_mule=False,
                simo_watchlist=False,
            )
        )
        idx += 1

    for _ in range(n_sme):
        # Include ~15% newly onboarded SMEs (young age, mid-high KYB)
        age = int(rng.integers(15, 60)) if rng.random() < 0.15 else int(rng.integers(180, 1800))
        accounts.append(
            _AccountProfile(
                account_idx=idx,
                bank_id=int(rng.integers(1, 5)),
                age_days=age,
                kyb_score=float(rng.uniform(0.58, 0.98)),
                is_sme=True,
                is_mule=False,
                simo_watchlist=False,
            )
        )
        idx += 1

    for _ in range(n_mule):
        # 22% compromised older accounts acting as mules
        age = int(rng.integers(45, 320)) if rng.random() < 0.22 else int(rng.integers(2, 32))
        accounts.append(
            _AccountProfile(
                account_idx=idx,
                bank_id=int(rng.integers(1, 6)),
                age_days=age,
                kyb_score=float(rng.uniform(0.0, 0.12)),
                is_sme=False,
                is_mule=True,
                simo_watchlist=bool(rng.random() < 0.35),
            )
        )
        idx += 1

    retail_ids = [a.account_idx for a in accounts if not a.is_sme and not a.is_mule]
    young_retail_ids = [
        a.account_idx
        for a in accounts
        if not a.is_sme and not a.is_mule and a.age_days <= 35
    ]
    sme_ids = [a.account_idx for a in accounts if a.is_sme]
    mule_ids = [a.account_idx for a in accounts if a.is_mule]

    # Raw tuples: (ts, sender, receiver, amount_vnd, label, simo_hint, out_token_risk)
    raw_events: list[tuple[float, int, int, int, int, bool, float]] = []

    # 1. Multi-hop scam campaigns (~2.5% fraud labels)
    target_fraud_tx = max(40, int(round(num_tx * 0.025)))
    fraud_generated = 0
    while fraud_generated < target_fraud_tx:
        t0 = float(rng.uniform(3600.0, horizon_sec - 3600.0))
        victim = int(rng.choice(retail_ids))
        agg_mule = int(rng.choice(mule_ids))
        n_splits = int(rng.integers(3, 6))
        hop2_pool = [m for m in mule_ids if m != agg_mule]
        hop2_mules = [
            int(m) for m in rng.choice(hop2_pool, size=max(2, n_splits // 2), replace=False)
        ]
        cashout_pool = [m for m in hop2_pool if m not in hop2_mules]
        cashout_wallet = int(rng.choice(cashout_pool or hop2_pool))
        # 30% zero-day / stealthy rings (no SIMO flag, wider amounts/timings);
        # 8% arrive from non-consortium banks (no upstream 64B token -> realistic <100% ceiling)
        stealth = bool(rng.random() < 0.30)
        unmonitored_origin = bool(rng.random() < 0.08)

        # Hop 0 precursor: Victim -> Hop-1 Aggregator (clears with Hop-0 Token)
        hop0_amt = int(rng.integers(18_000_000, 60_000_000))
        hop0_risk = (
            0.0
            if unmonitored_origin
            else (float(rng.uniform(0.32, 0.56)) if stealth else float(rng.uniform(0.58, 0.76)))
        )
        hop0_simo = False if stealth else (accounts[agg_mule].simo_watchlist or rng.random() < 0.45)
        raw_events.append((t0, victim, agg_mule, hop0_amt, 0, hop0_simo, hop0_risk))

        t_cur = t0
        for s_idx in range(n_splits):
            if fraud_generated >= target_fraud_tx:
                break
            dt_step = float(
                rng.uniform(35.0, 260.0) if stealth else rng.uniform(5.0, 48.0)
            )
            t_cur += dt_step
            dst = hop2_mules[s_idx % len(hop2_mules)]
            if stealth and rng.random() < 0.50:
                amt = int(rng.integers(2_800_000, 7_200_000))
            else:
                amt = int(rng.integers(8_400_000, 9_950_000))
            hop1_risk = (
                float(rng.uniform(0.55, 0.84)) if stealth else float(rng.uniform(0.84, 0.96))
            )
            raw_events.append((t_cur, agg_mule, dst, amt, 1, hop0_simo, hop1_risk))
            fraud_generated += 1

            # Hop 2 -> Hop 3 cash-out attempt
            if fraud_generated < target_fraud_tx and rng.random() < 0.55:
                dt_out = float(
                    rng.uniform(40.0, 280.0) if stealth else rng.uniform(8.0, 65.0)
                )
                amt_out = max(1_000_000, amt - int(rng.integers(0, 350_000)))
                raw_events.append(
                    (t_cur + dt_out, dst, cashout_wallet, amt_out, 1, hop0_simo, 0.95)
                )
                fraud_generated += 1

    # 2. Hard-Negative A: Legitimate fast retail/freelancer pass-through chains (~4.5% of traffic)
    # Looks locally identical to Hop-1/Hop-2 smurfing (young account, fast dt, sub-10M splits)
    # EXCEPT lacks high-contagion multi-hop upstream 64B Token!
    target_fast_retail = int(round(num_tx * 0.045))
    fast_gen = 0
    while fast_gen < target_fast_retail:
        t_base = float(rng.uniform(600.0, horizon_sec - 600.0))
        origin = int(rng.choice(retail_ids))
        # Often a young legitimate user or normal retail account doing fast group-buy / COD relay
        relay_user = (
            int(rng.choice(young_retail_ids))
            if (young_retail_ids and rng.random() < 0.65)
            else int(rng.choice(retail_ids))
        )
        if relay_user == origin:
            continue
        # Occasional noisy upstream token on legitimate fast pass-through relays
        noisy_tok = float(rng.uniform(0.35, 0.72)) if rng.random() < 0.08 else 0.0
        raw_events.append(
            (
                t_base,
                origin,
                relay_user,
                int(rng.integers(15_000_000, 45_000_000)),
                0,
                False,
                noisy_tok,
            )
        )
        fast_gen += 1

        n_out = int(rng.integers(2, 5))
        t_cur = t_base
        for _ in range(n_out):
            if fast_gen >= target_fast_retail:
                break
            t_cur += float(rng.uniform(6.0, 55.0))
            dst = int(rng.choice(retail_ids))
            if dst == relay_user:
                dst = int(rng.choice(sme_ids))
            amt = int(rng.integers(7_500_000, 9_950_000))
            raw_events.append((t_cur, relay_user, dst, amt, 0, False, 0.0))
            fast_gen += 1

    # 3. Hard-Negative B: Legitimate SME / VietQR / COD traffic (~8% of traffic)
    # Includes occasional contaminated/noisy upstream tokens (stress tests Rule Token vs Fed-TGN!)
    target_sme_tx = int(round(num_tx * 0.08))
    sme_generated = 0
    while sme_generated < target_sme_tx:
        t_base = float(rng.uniform(600.0, horizon_sec - 600.0))
        sme = int(rng.choice(sme_ids))
        n_in = int(rng.integers(2, 6))
        for _ in range(n_in):
            if sme_generated >= target_sme_tx:
                break
            buyer = int(rng.choice(retail_ids))
            amt_in = int(rng.integers(300_000, 9_850_000))
            # 6% chance SME receives a suspicious/borderline token from a random customer
            noisy_tok = float(rng.uniform(0.55, 0.90)) if rng.random() < 0.06 else 0.0
            raw_events.append((t_base, buyer, sme, amt_in, 0, False, noisy_tok))
            t_base += float(rng.uniform(5.0, 90.0))
            sme_generated += 1

        if sme_generated < target_sme_tx:
            supplier = int(rng.choice(sme_ids))
            if supplier == sme:
                supplier = int(rng.choice(retail_ids))
            amt_out = (
                int(rng.integers(6_000_000, 9_920_000))
                if rng.random() < 0.60
                else int(rng.integers(12_000_000, 65_000_000))
            )
            dt_payout = float(rng.uniform(10.0, 120.0))
            raw_events.append((t_base + dt_payout, sme, supplier, amt_out, 0, False, 0.0))
            sme_generated += 1

    # 4. Let mule accounts also perform normal background activity (no account-ID shortcut)
    normal_mule_tx = int(round(num_tx * 0.015))
    for _ in range(normal_mule_tx):
        ts = float(rng.uniform(0.0, horizon_sec))
        src = int(rng.choice(mule_ids))
        dst = int(rng.choice(retail_ids))
        amt = int(rng.integers(50_000, 3_500_000))
        raw_events.append((ts, src, dst, amt, 0, False, 0.0))

    # 5. Fill remaining with general retail payments
    remaining = max(0, num_tx - len(raw_events))
    for _ in range(remaining):
        ts = float(rng.uniform(0.0, horizon_sec))
        src = int(rng.choice(retail_ids))
        dst = int(rng.choice(retail_ids))
        if dst == src:
            dst = int(rng.choice(sme_ids))
        if rng.random() < 0.20:
            amt = int(rng.integers(5_000_000, 9_950_000))
        elif rng.random() < 0.72:
            amt = int(rng.integers(50_000, 4_900_000))
        else:
            amt = int(rng.integers(10_000_000, 80_000_000))
        raw_events.append((ts, src, dst, amt, 0, False, 0.0))

    raw_events.sort(key=lambda e: e[0])
    raw_events = raw_events[:num_tx]

    # 6. Strictly causal feature extraction (< t_tx)
    features = np.zeros((len(raw_events), 12), dtype=np.float32)
    labels = np.zeros(len(raw_events), dtype=np.int64)
    timestamps = np.zeros(len(raw_events), dtype=np.float64)
    sender_banks = np.zeros(len(raw_events), dtype=np.int64)

    out_24h: dict[int, deque[tuple[float, int]]] = defaultdict(deque)
    out_24h_sum: dict[int, int] = defaultdict(int)
    out_15m: dict[int, deque[tuple[float, int]]] = defaultdict(deque)
    in_15m: dict[int, deque[tuple[float, int]]] = defaultdict(deque)
    last_in_ts: dict[int, float] = {}
    last_token: dict[int, tuple[float, int, float, bool]] = {}

    for i, (ts, src, dst, amt, label, simo_hint, out_tok_risk) in enumerate(raw_events):
        q24 = out_24h[src]
        while q24 and ts - q24[0][0] > 86_400.0:
            _, old_amt = q24.popleft()
            out_24h_sum[src] -= old_amt

        qo15 = out_15m[src]
        while qo15 and ts - qo15[0][0] > 900.0:
            qo15.popleft()

        qi15 = in_15m[src]
        while qi15 and ts - qi15[0][0] > 900.0:
            qi15.popleft()

        cum_24h = out_24h_sum[src]
        fan_out_15m = len({r for _, r in qo15})
        fan_in_15m = len({s for _, s in qi15})
        dt_sec = max(0.0, ts - last_in_ts[src]) if src in last_in_ts else 3600.0

        tok = last_token.get(src)
        if tok is not None and (ts - tok[0]) <= 900.0 and tok[2] > 0.0:
            tok_ts, tok_hop, tok_risk, tok_simo = tok
            in_hop = float(min(15, tok_hop + 1))
            in_risk = float(tok_risk)
            in_simo = 1.0 if tok_simo else 0.0
            tok_dt = max(0.0, ts - tok_ts)
            ema_decay = float(in_risk * math.exp(-tok_dt / 300.0))
        else:
            in_hop = 0.0
            in_risk = 0.0
            in_simo = 0.0
            ema_decay = 0.0

        acc_src = accounts[src]
        is_sub10m = 1.0 if SUB10M_BAND_MIN_VND <= amt <= SUB10M_BAND_MAX_VND else 0.0
        cum_ratio = min(10.0, (cum_24h + amt) / float(QD2345_DAILY_LIMIT_VND))

        features[i] = (
            math.log10(amt + 1.0),
            is_sub10m,
            cum_ratio,
            math.log10(dt_sec + 1.0),
            float(fan_out_15m),
            float(fan_in_15m),
            math.log10(acc_src.age_days + 1.0),
            in_hop,
            in_risk,
            in_simo,
            ema_decay,
            acc_src.kyb_score,
        )
        labels[i] = label
        timestamps[i] = ts
        sender_banks[i] = acc_src.bank_id

        # Update causal state STRICTLY AFTER extracting transaction i's features
        q24.append((ts, amt))
        out_24h_sum[src] += amt
        qo15.append((ts, dst))
        in_15m[dst].append((ts, src))
        last_in_ts[dst] = ts

        if out_tok_risk > 0.0:
            next_hop = int(in_hop)
            last_token[dst] = (ts, next_hop, out_tok_risk, simo_hint or (in_simo > 0.5))

    return PaymentDataset(
        features=features,
        labels=labels,
        timestamps=timestamps,
        sender_banks=sender_banks,
        metadata={
            "num_transactions": len(raw_events),
            "num_fraud": int(labels.sum()),
            "fraud_rate": round(float(labels.mean()), 4),
            "num_banks": 5,
            "seed": seed,
            "split_strategy": "strict_temporal_60_20_20",
        },
    )
