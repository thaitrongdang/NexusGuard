"""End-to-end API flows: Ed25519 JWS ISO 20022 Trace Certificate & real 120ms Fail-Open relay."""

import time

import pytest
from fastapi.testclient import TestClient

from app.core.relay import ConsortiumRelay
from app.crypto.jws_cert import Iso20022JwsSigner, verify_jws_certificate
from app.main import create_app

PII_OWNER_NAMES = (
    "TRAN MINH AN",
    "NGUYEN VAN X",
    "LE THI MULE",
    "PHAM VAN MULE",
    "CUA HANG DIEN THOAI AN PHAT",
    "VI RUA TIEN P2P",
)


def test_ed25519_jws_iso20022_certificate_signs_verifies_and_rejects_tamper() -> None:
    signer = Iso20022JwsSigner()
    cert, jws = signer.build_and_sign_trace(
        cluster_id="0x9F8A41C2B7E031D5",
        edges=[
            {
                "id": "TX-001",
                "source": "#V-88A1",
                "target": "#M-39F2",
                "amount_vnd": 39_200_000,
                "delta_t_sec": 0,
                "hop_count": 0,
                "risk_score": 0.68,
                "status": "CLEARED",
                "token_64b_b64": "A" * 86,
            }
        ],
        shap_summary=[{"feature": "Sub-10M Split", "contribution": 0.44, "direction": "risk"}],
    )

    assert "FIToFICstmrCdtTrf" in cert["Document"]
    assert "SplmtryData" in cert["Document"]["FIToFICstmrCdtTrf"]
    assert verify_jws_certificate(jws, signer.public_key) is True

    # Tampering with 1 character in the JWS payload MUST fail Ed25519 verification
    header_b64, payload_b64, sig_b64 = jws.split(".")
    flipped = ("A" if payload_b64[0] != "A" else "B") + payload_b64[1:]
    tampered = f"{header_b64}.{flipped}.{sig_b64}"
    assert verify_jws_certificate(tampered, signer.public_key) is False


def test_soc_trace_endpoint_returns_verified_jws_iso20022_under_3s_with_zero_pii() -> None:
    client = TestClient(create_app())
    scen = client.post("/api/v1/demo/run-scenario", json={"scenario": "MULTI_HOP_SCAM"}).json()
    cluster_id = scen["active_cluster_id"]
    assert cluster_id is not None

    res = client.get(f"/api/v1/soc/trace/{cluster_id}")
    assert res.status_code == 200
    data = res.json()
    assert data["cluster_id"] == cluster_id
    assert data["trace_latency_ms"] < 3000.0
    assert data["verified_by_pubkey"] is True
    assert len(data["jws_signature"].split(".")) == 3
    assert data["public_key_jwk"]["crv"] == "Ed25519"
    assert len(data["dag"]["edges"]) >= 6

    serialized = str(data["iso20022_certificate"]) + str(data["dag"])
    for owner in PII_OWNER_NAMES:
        assert owner not in serialized

    missing = client.get("/api/v1/soc/trace/0xDOESNOTEXIST")
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "NOT_FOUND"


@pytest.mark.asyncio
async def test_consortium_relay_real_120ms_fail_open_circuit_breaker() -> None:
    relay = ConsortiumRelay(timeout_ms=120)

    # Healthy 15ms WAN succeeds without tripping breaker
    ok = await relay.relay(b"\x00" * 64, wan_delay_ms=15)
    assert ok.delivered is True
    assert ok.fail_open_triggered is False
    assert ok.relay_rtt_ms < 120.0

    # Congested 180ms WAN MUST trip real asyncio.wait_for at ~120ms
    t0 = time.perf_counter()
    tripped = await relay.relay(b"\x00" * 64, wan_delay_ms=180)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert tripped.delivered is False
    assert tripped.fail_open_triggered is True
    assert tripped.reason == "WAN_TIMEOUT_120MS"
    assert 100.0 <= elapsed_ms < 500.0

    # Clock skew > 500ms immediately trips Fail-Open
    skewed = await relay.relay(b"\x00" * 64, wan_delay_ms=10, clock_skew_ms=650)
    assert skewed.fail_open_triggered is True
    assert skewed.reason == "CLOCK_SKEW_EXCEEDED"


def test_scenario_3_wan_fail_open_completes_transfer_with_zero_drops_and_emits_ws() -> None:
    client = TestClient(create_app())
    ws_events: list[dict] = []

    with client.websocket_connect("/ws/live-events") as ws:
        res = client.post("/api/v1/demo/run-scenario", json={"scenario": "WAN_FAIL_OPEN"})
        assert res.status_code == 200
        body = res.json()
        assert body["scenario"] == "WAN_FAIL_OPEN"
        assert len(body["steps_executed"]) == 1
        assert body["steps_executed"][0]["status"] == "FAIL_OPEN_CLEARED"

        for _ in range(2):
            ws_events.append(ws.receive_json())

    assert any(e["event_type"] == "FAIL_OPEN_TRIGGERED" for e in ws_events)

    state = client.get("/api/v1/state").json()
    assert state["config"]["wan_delay_ms"] == 180
    assert len(state["fail_open_logs"]) == 1
    assert state["fail_open_logs"][0]["fallback_engine"] == "LOCAL_BANK_FDS"
    assert state["fail_open_logs"][0]["queued_for_async_sync"] is True
    by_id = {a["account_id"]: a for a in state["accounts"]}
    # Funds settled cleanly via Local Bank FDS fallback (0% transaction drops)
    assert by_id["ACC_VICTIM_A"]["total_balance_vnd"] == 150_000_000 - 5_000_000
    assert by_id["ACC_MULE_B"]["total_balance_vnd"] == 2_500_000 + 5_000_000


def test_unknown_api_route_returns_json_error_even_when_spa_dist_is_mounted() -> None:
    client = TestClient(create_app())
    missing_api = client.get("/api/v1/nonexistent-endpoint")
    assert missing_api.status_code == 404
    assert missing_api.json()["error"]["code"] == "NOT_FOUND"
