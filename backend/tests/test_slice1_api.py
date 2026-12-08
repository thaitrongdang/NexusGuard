"""Slice 1 integration tests: Digital Twin ledger, FastAPI routes, WS events & Scenario 1."""

from fastapi.testclient import TestClient

from app.main import create_app

PII_OWNER_NAMES = (
    "TRAN MINH AN",
    "NGUYEN VAN X",
    "LE THI MULE",
    "PHAM VAN MULE",
    "CUA HANG DIEN THOAI AN PHAT",
    "VI RUA TIEN P2P",
)


def _client() -> TestClient:
    return TestClient(create_app())


def test_health_and_initial_state_seed() -> None:
    client = _client()
    health = client.get("/api/v1/health")
    assert health.status_code == 200
    body = health.json()
    assert body["status"] == "ok"
    assert isinstance(body["onnx_loaded"], bool)
    assert body["cpu_provider"] == "CPUExecutionProvider"

    state = client.get("/api/v1/state")
    assert state.status_code == 200
    data = state.json()
    assert len(data["accounts"]) == 6
    by_id = {acc["account_id"]: acc for acc in data["accounts"]}
    assert by_id["ACC_VICTIM_A"]["pseudonym_id"] == "#V-88A1"
    assert by_id["ACC_VICTIM_A"]["total_balance_vnd"] == 150_000_000
    assert by_id["ACC_MULE_B"]["pseudonym_id"] == "#M-39F2"
    assert by_id["ACC_MULE_C"]["total_balance_vnd"] == 500_000
    assert by_id["ACC_SME_C"]["total_balance_vnd"] == 100_000_000
    assert by_id["ACC_WALLET_E"]["total_balance_vnd"] == 0


def test_transfer_preview_triggers_60s_cooling_off_for_simo_mule() -> None:
    client = _client()
    res = client.post(
        "/api/v1/transfers/preview",
        json={
            "from_account_id": "ACC_VICTIM_A",
            "to_account_id": "ACC_MULE_B",
            "amount_vnd": 39_200_000,
        },
    )
    assert res.status_code == 200
    payload = res.json()
    assert payload["cooling_off_required"] is True
    assert payload["cooling_off_sec"] == 60
    assert payload["risk_score"] >= 0.5
    assert len(payload["reasons"]) >= 1


def test_execute_transfer_validates_insufficient_funds_and_error_envelope() -> None:
    client = _client()
    res = client.post(
        "/api/v1/transfers/execute",
        json={
            "from_account_id": "ACC_MULE_C",
            "to_account_id": "ACC_WALLET_E",
            "amount_vnd": 99_000_000,
        },
    )
    assert res.status_code == 422
    err = res.json()["error"]
    assert err["code"] == "INSUFFICIENT_FUNDS"
    assert "message" in err

    bad = client.post(
        "/api/v1/transfers/execute",
        json={
            "from_account_id": "ACC_VICTIM_A",
            "to_account_id": "ACC_VICTIM_A",
            "amount_vnd": 1_000_000,
        },
    )
    assert bad.status_code == 422
    assert bad.json()["error"]["code"] == "VALIDATION_ERROR"


def test_execute_transfer_honours_idempotency_key() -> None:
    client = _client()
    headers = {"Idempotency-Key": "transfer-idem-001"}
    body = {
        "from_account_id": "ACC_VICTIM_A",
        "to_account_id": "ACC_SME_C",
        "amount_vnd": 1_500_000,
        "bypass_cooling_off": True,
    }
    first = client.post("/api/v1/transfers/execute", json=body, headers=headers)
    assert first.status_code == 200
    second = client.post("/api/v1/transfers/execute", json=body, headers=headers)
    assert second.status_code == 200
    assert first.json()["tx_id"] == second.json()["tx_id"]

    # Balance should only be debited once
    accounts = {a["account_id"]: a for a in client.get("/api/v1/state").json()["accounts"]}
    assert accounts["ACC_VICTIM_A"]["total_balance_vnd"] == 150_000_000 - 1_500_000

    # Same key with different payload must fail loudly
    conflict = client.post(
        "/api/v1/transfers/execute",
        json={**body, "amount_vnd": 2_000_000},
        headers=headers,
    )
    assert conflict.status_code == 422
    assert conflict.json()["error"]["code"] == "IDEMPOTENCY_KEY_REUSED"


def test_scenario_1_multi_hop_scam_blocks_cashout_emits_ws_and_leaks_zero_pii() -> None:
    client = _client()
    received_events: list[dict] = []

    with client.websocket_connect("/ws/live-events") as ws:
        res = client.post("/api/v1/demo/run-scenario", json={"scenario": "MULTI_HOP_SCAM"})
        assert res.status_code == 200
        body = res.json()
        assert body["scenario"] == "MULTI_HOP_SCAM"
        assert len(body["steps_executed"]) == 6
        assert body["steps_executed"][-1]["status"] == "STEP_UP_REQUIRED"
        assert body["active_step_up_id"] is not None
        assert body["active_cluster_id"] is not None

        # Drain emitted events (reset + 6 tx/step-up events)
        for _ in range(7):
            received_events.append(ws.receive_json())

    event_types = [e["event_type"] for e in received_events]
    assert "TX_RELAYED" in event_types
    assert "STEP_UP_TRIGGERED" in event_types

    # Verify zero escaped funds to #X-990E and exact clean balance on Mule C
    state = client.get("/api/v1/state").json()
    by_id = {a["account_id"]: a for a in state["accounts"]}
    assert by_id["ACC_WALLET_E"]["total_balance_vnd"] == 0
    assert by_id["ACC_MULE_C"]["clean_balance_available_vnd"] == 500_000
    assert by_id["ACC_MULE_C"]["flagged_balance_vnd"] == 19_600_000
    assert len(state["pending_step_ups"]) == 1
    assert state["pending_step_ups"][0]["flagged_amount_vnd"] == 9_800_000

    # Verify 64B tokens are valid and ZERO PII leaks into DAG, tokens, or WS payloads
    assert len(state["recent_tokens"]) >= 6
    for tok in state["recent_tokens"]:
        assert tok["byte_length"] == 64
        assert len(tok["base64url"]) == 86
        assert tok["pii_contained"] is False

    interbank_serialized = str(state["dag"]) + str(state["recent_tokens"]) + str(received_events)
    for owner_name in PII_OWNER_NAMES:
        assert owner_name not in interbank_serialized


def test_simo_broadcast_and_fast_demo_reset() -> None:
    client = _client()
    client.post("/api/v1/demo/run-scenario", json={"scenario": "MULTI_HOP_SCAM"})
    state = client.get("/api/v1/state").json()
    cluster_id = state["dag"]["edges"][0]["cluster_id"]

    simo = client.post(
        "/api/v1/simo/broadcast",
        json={
            "cluster_id": cluster_id,
            "pseudonyms": ["#M-39F2", "#M-77C9", "#M-41B2"],
            "reason": "Zero-day sub-10M peel-chain smurfing cluster detected",
        },
    )
    assert simo.status_code == 200
    assert simo.json()["institutions_notified"] == 147

    reset = client.post("/api/v1/demo/reset")
    assert reset.status_code == 200
    assert reset.json()["reset_ms"] < 100.0
    after = client.get("/api/v1/state").json()
    assert after["dag"]["edges"] == []
    assert after["pending_step_ups"] == []
    assert after["simo_feed"] == []
