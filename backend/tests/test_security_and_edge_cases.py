"""Security, concurrency, compliance-hold & cryptographic edge-case regression tests."""

import asyncio
import base64
import secrets
import time

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.core.ledger import NexusGuardLedger, PendingStepUp, TaggedTranche
from app.core.relay import ConsortiumRelay
from app.core.step_up import verify_step_up
from app.crypto.jws_cert import Iso20022JwsSigner, verify_jws_certificate
from app.crypto.token64 import (
    GraphSketch,
    ReplayGuard,
    TokenFormatError,
    TokenReplayError,
    base64url_to_token,
    compute_tx_binding,
    encode_delta_t_log8,
    pack_risk_token,
    token_to_base64url,
    verify_and_decode,
)
from app.errors import NexusGuardError
from app.main import create_app
from app.schemas import StepUpVerifyRequest, TransferExecuteRequest


def test_soc_compliance_queue_cannot_be_self_unlocked_or_bypassed_by_fail_open() -> None:
    client = TestClient(create_app())
    scen = client.post("/api/v1/demo/run-scenario", json={"scenario": "MULTI_HOP_SCAM"}).json()
    step_up_id = scen["active_step_up_id"]

    # Escalate flagged 19.6M to SOC_COMPLIANCE_QUEUE via 15m Timeout
    esc = client.post(
        "/api/v1/step-up/verify",
        json={"step_up_id": step_up_id, "method": "TIMEOUT_EXPIRED"},
    )
    assert esc.status_code == 200
    assert esc.json()["outcome"] == "SOC_COMPLIANCE_QUEUE"

    # Attempting to transfer touching SOC_COMPLIANCE_QUEUE funds MUST fail (no self-unlock!)
    retry = client.post(
        "/api/v1/transfers/execute",
        json={
            "from_account_id": "ACC_MULE_C",
            "to_account_id": "ACC_WALLET_E",
            "amount_vnd": 9_800_000,
            "bypass_cooling_off": True,
        },
    )
    assert retry.status_code == 422
    assert retry.json()["error"]["code"] == "SOC_COMPLIANCE_HOLD"

    # Even under WAN congestion (Fail-Open), local SOC_COMPLIANCE_QUEUE MUST hold
    client.post("/api/v1/demo/config", json={"wan_delay_ms": 180})
    fail_open_attempt = client.post(
        "/api/v1/transfers/execute",
        json={
            "from_account_id": "ACC_MULE_C",
            "to_account_id": "ACC_WALLET_E",
            "amount_vnd": 9_800_000,
            "bypass_cooling_off": True,
        },
    )
    assert fail_open_attempt.status_code == 422
    assert fail_open_attempt.json()["error"]["code"] == "SOC_COMPLIANCE_HOLD"

    # Clean balance (500k) remains spendable AND DAG node retains SOC_QUEUE precedence
    client.post("/api/v1/demo/config", json={"wan_delay_ms": 10})
    clean = client.post(
        "/api/v1/transfers/execute",
        json={
            "from_account_id": "ACC_MULE_C",
            "to_account_id": "ACC_SME_C",
            "amount_vnd": 400_000,
            "bypass_cooling_off": True,
        },
    )
    assert clean.status_code == 200
    assert clean.json()["status"] == "CLEARED"

    state = client.get("/api/v1/state").json()
    mule_node = next(n for n in state["dag"]["nodes"] if n["pseudonym_id"] == "#M-77C9")
    assert mule_node["status"] == "SOC_QUEUE"


@pytest.mark.asyncio
async def test_concurrent_transfers_prevent_double_spend_and_idempotency_race() -> None:
    relay = ConsortiumRelay(timeout_ms=120)
    ledger = NexusGuardLedger(relay_fn=relay.relay)
    ledger.wan_delay_ms = 40

    req = TransferExecuteRequest(
        from_account_id="ACC_VICTIM_A",
        to_account_id="ACC_SME_C",
        amount_vnd=150_000_000,
        bypass_cooling_off=True,
    )
    results = await asyncio.gather(
        ledger.execute_transfer(req),
        ledger.execute_transfer(req),
        return_exceptions=True,
    )
    successes = [r for r in results if not isinstance(r, Exception)]
    errors = [r for r in results if isinstance(r, NexusGuardError)]
    assert len(successes) == 1
    assert len(errors) == 1
    assert errors[0].code == "INSUFFICIENT_FUNDS"
    assert ledger.get_account("ACC_VICTIM_A").total_balance_vnd == 0

    # Concurrent duplicate Idempotency-Key must reject in-flight duplicate cleanly
    ledger.reset()
    ledger.wan_delay_ms = 40
    small_req = TransferExecuteRequest(
        from_account_id="ACC_VICTIM_A",
        to_account_id="ACC_SME_C",
        amount_vnd=1_000_000,
        bypass_cooling_off=True,
    )
    idem_results = await asyncio.gather(
        ledger.execute_transfer(small_req, idempotency_key="race-key-001"),
        ledger.execute_transfer(small_req, idempotency_key="race-key-001"),
        return_exceptions=True,
    )
    idem_ok = [r for r in idem_results if not isinstance(r, Exception)]
    idem_err = [r for r in idem_results if isinstance(r, NexusGuardError)]
    assert len(idem_ok) == 1
    assert len(idem_err) == 1
    assert idem_err[0].code == "IDEMPOTENCY_CONFLICT"
    assert ledger.get_account("ACC_VICTIM_A").total_balance_vnd == 149_000_000


def test_shadow_mode_applies_clean_first_overflow_accounting() -> None:
    client = TestClient(create_app())
    client.post("/api/v1/demo/run-scenario", json={"scenario": "MULTI_HOP_SCAM"})
    client.post("/api/v1/demo/config", json={"shadow_mode": True})

    # ACC_MULE_C has 20.1M total (500k clean + 9.8M EARMARKED_15M + 9.8M STEP_UP_PENDING).
    # Spending 9.8M in Shadow Mode draws 500k clean first + 9.3M overflow from EARMARKED_15M,
    # keeping all remaining 10.3M flagged (monotonic Clean-First Watermark conservation).
    res = client.post(
        "/api/v1/transfers/execute",
        json={
            "from_account_id": "ACC_MULE_C",
            "to_account_id": "ACC_WALLET_E",
            "amount_vnd": 9_800_000,
            "bypass_cooling_off": True,
        },
    )
    assert res.status_code == 200
    assert res.json()["status"] == "CLEARED_SHADOW"

    state = client.get("/api/v1/state").json()
    mule_c = next(a for a in state["accounts"] if a["account_id"] == "ACC_MULE_C")
    assert mule_c["total_balance_vnd"] == 10_300_000
    assert mule_c["flagged_balance_vnd"] == 10_300_000
    assert mule_c["clean_balance_available_vnd"] == 0


@pytest.mark.parametrize("mode", ["shadow", "fail_open"])
def test_shadow_and_fail_open_consume_only_overflow_past_clean_balance(mode: str) -> None:
    """Clean-First Watermark conservation: spending 105M out of (100M clean + 9.8M flagged)
    must consume ONLY the 5M overflow from the flagged tranche, keeping 4.8M flagged
    (zero premature taint laundering).
    """
    app = create_app()
    client = TestClient(app)

    # Set up SME with 100M clean + 9.8M active EARMARKED_15M tranche (total 109.8M)
    sme = app.state.ledger.get_account("ACC_SME_C")
    now = time.time()
    sme.total_balance_vnd = 109_800_000
    sme.tranches = [
        TaggedTranche(
            tranche_id="TR-SME-OVERFLOW",
            tx_id="TX-IN-OVERFLOW",
            cluster_id="0x" + "CC" * 16,
            amount_vnd=9_800_000,
            risk_score=0.95,
            status="EARMARKED_15M",
            created_at=now,
            expires_at=now + 900,
        )
    ]

    if mode == "shadow":
        client.post("/api/v1/demo/config", json={"shadow_mode": True})
    else:
        client.post("/api/v1/demo/config", json={"wan_delay_ms": 180})

    res = client.post(
        "/api/v1/transfers/execute",
        json={
            "from_account_id": "ACC_SME_C",
            "to_account_id": "ACC_VICTIM_A",
            "amount_vnd": 105_000_000,
            "bypass_cooling_off": True,
        },
    )
    assert res.status_code == 200
    expected_status = "CLEARED_SHADOW" if mode == "shadow" else "FAIL_OPEN_CLEARED"
    assert res.json()["status"] == expected_status

    state = client.get("/api/v1/state").json()
    sme_after = next(a for a in state["accounts"] if a["account_id"] == "ACC_SME_C")
    assert sme_after["total_balance_vnd"] == 4_800_000
    assert sme_after["flagged_balance_vnd"] == 4_800_000
    assert sme_after["clean_balance_available_vnd"] == 0


@pytest.mark.asyncio
async def test_multi_cluster_step_up_cannot_drain_other_cluster_soc_held_funds() -> None:
    ledger = NexusGuardLedger()
    now = time.time()
    acc = ledger.get_account("ACC_MULE_C")
    acc.total_balance_vnd = 19_600_000
    acc.tranches = [
        TaggedTranche(
            tranche_id="TR-SOC-A",
            tx_id="TX-A",
            cluster_id="0x" + "AA" * 16,
            amount_vnd=9_800_000,
            risk_score=0.96,
            status="SOC_COMPLIANCE_QUEUE",
            created_at=now - 1000,
            expires_at=now - 100,
        ),
        TaggedTranche(
            tranche_id="TR-B",
            tx_id="TX-B",
            cluster_id="0x" + "BB" * 16,
            amount_vnd=9_800_000,
            risk_score=0.92,
            status="STEP_UP_PENDING",
            created_at=now,
            expires_at=now + 900,
        ),
    ]
    ledger.pending_step_ups["SU-MULTI"] = PendingStepUp(
        step_up_id="SU-MULTI",
        tx_id="TX-OUT-B",
        tranche_id="TR-B",
        cluster_id="0x" + "BB" * 16,
        cluster_id_bytes=b"\xbb" * 16,
        from_account_id="ACC_MULE_C",
        to_account_id="ACC_WALLET_E",
        amount_vnd=15_000_000,  # Exceeds Cluster B's 9.8M and encroaches on Cluster A's SOC hold!
        flagged_amount_vnd=9_800_000,
        clean_balance_available_vnd=0,
        created_at=now,
        expires_at=now + 900,
        risk_score=0.92,
        hop_count=2,
        delta_t_sec=15,
    )

    with pytest.raises(NexusGuardError) as exc_info:
        await verify_step_up(
            ledger, StepUpVerifyRequest(step_up_id="SU-MULTI", method="NFC_CCCD")
        )
    assert exc_info.value.code == "INSUFFICIENT_CLEAN_BALANCE"
    assert acc.total_balance_vnd == 19_600_000
    assert acc.tranches[0].status == "SOC_COMPLIANCE_QUEUE"
    assert acc.tranches[1].status == "STEP_UP_PENDING"


def test_cooling_off_parent_tx_spoofing_and_simo_pii_injection_are_rejected() -> None:
    client = TestClient(create_app())

    # 1. Cooling-off enforced when bypass_cooling_off is False
    cool = client.post(
        "/api/v1/transfers/execute",
        json={
            "from_account_id": "ACC_VICTIM_A",
            "to_account_id": "ACC_MULE_B",
            "amount_vnd": 39_200_000,
            "bypass_cooling_off": False,
        },
    )
    assert cool.status_code == 422
    assert cool.json()["error"]["code"] == "COOLING_OFF_REQUIRED"

    # 2. Cross-account parent_tx_id spoofing rejected
    legit = client.post(
        "/api/v1/transfers/execute",
        json={
            "from_account_id": "ACC_VICTIM_A",
            "to_account_id": "ACC_SME_C",
            "amount_vnd": 1_000_000,
            "bypass_cooling_off": True,
        },
    ).json()
    spoof = client.post(
        "/api/v1/transfers/execute",
        json={
            "from_account_id": "ACC_MULE_B",
            "to_account_id": "ACC_MULE_C",
            "amount_vnd": 1_000_000,
            "bypass_cooling_off": True,
            "parent_tx_id": legit["tx_id"],
        },
    )
    assert spoof.status_code == 422
    assert spoof.json()["error"]["code"] == "INVALID_PARENT_TX"

    # 3. SIMO broadcast rejects raw names or account numbers in pseudonyms
    pii_simo = client.post(
        "/api/v1/simo/broadcast",
        json={
            "cluster_id": "0x" + "9F" * 16,
            "pseudonyms": ["TRAN MINH AN", "19038881000001"],
            "reason": "Testing PII injection rejection",
        },
    )
    assert pii_simo.status_code == 422
    assert pii_simo.json()["error"]["code"] == "VALIDATION_ERROR"


def test_jws_verifier_rejects_malformed_non_object_headers_cleanly() -> None:
    signer = Iso20022JwsSigner()
    bad_hdr = base64.urlsafe_b64encode(b"[]").rstrip(b"=").decode("ascii")
    body = base64.urlsafe_b64encode(b"{}").rstrip(b"=").decode("ascii")
    sig = base64.urlsafe_b64encode(b"\x00" * 64).rstrip(b"=").decode("ascii")
    assert verify_jws_certificate(f"{bad_hdr}.{body}.{sig}", signer.public_key) is False


def test_token64_base64url_sketch_freshness_and_replay_ttl_expiry() -> None:
    key = secrets.token_bytes(32)
    sketch = GraphSketch(
        ancestor_ema_risk=0.75,
        fanout_15m=4,
        split24h_vnd=19_600_000,
        account_age_days=12,
        biometric_verified=True,
    )
    unpacked = GraphSketch.unpack(sketch.pack())
    assert unpacked.fanout_15m == 4
    assert unpacked.split24h_vnd == 19_600_000
    assert unpacked.account_age_days == 12
    assert unpacked.biometric_verified is True

    now = 50_000.0
    binding = compute_tx_binding("TX-FRESH", 9_800_000, b"\xaa" * 32)
    raw = pack_risk_token(
        flags=0,
        hop_count=1,
        pattern_mask=0,
        risk_score=0.9,
        origin_ts_mod24h=int(now) % 86_400,
        delta_t_log8=encode_delta_t_log8(11),
        issuer_bank_id=2,
        hsm_key_id=104,
        trace_cluster_id=b"\x11" * 16,
        graph_sketch_8b=sketch.pack(),
        tx_binding_12b=binding,
        hsm_epoch_key=key,
    )
    b64 = token_to_base64url(raw)
    assert base64url_to_token(b64) == raw
    with pytest.raises(TokenFormatError):
        base64url_to_token("+" + b64[1:])

    # Stale timestamp (>900s old) rejected when check_freshness=True
    with pytest.raises(TokenReplayError):
        verify_and_decode(
            raw,
            expected_tx_binding=binding,
            hsm_epoch_key=key,
            check_freshness=True,
            now=now + 1200.0,
        )

    # ReplayGuard expires entries cleanly in O(1) after TTL
    guard = ReplayGuard(ttl_sec=60)
    guard.check_and_record(b"fp1", now=1000.0)
    with pytest.raises(TokenReplayError):
        guard.check_and_record(b"fp1", now=1030.0)
    guard.check_and_record(b"fp1", now=1061.0)


def test_websocket_rejects_disallowed_origin() -> None:
    client = TestClient(create_app())
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect(
            "/ws/live-events", headers={"Origin": "https://evil.example"}
        ):
            pass
    assert exc_info.value.code == 1008
