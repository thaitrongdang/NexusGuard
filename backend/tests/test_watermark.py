"""TDD tests for Decree 52 Art. 11 Tagged-Tranche Watermark, Step-Up & Shadow Mode."""

import time

import pytest
from fastapi.testclient import TestClient

from app.core.ledger import (
    AccountRecord,
    TaggedTranche,
    get_available_clean_balance,
    get_flagged_balance,
)
from app.main import create_app


def _make_sme_account() -> AccountRecord:
    now = time.time()
    return AccountRecord(
        account_id="ACC_SME_TEST",
        bank_code="BANK_C",
        bank_id=3,
        raw_account_no="88609988005505",
        local_display_name="TEST SME",
        pseudonym_id="#S-TEST",
        role="SME_MERCHANT",
        total_balance_vnd=109_800_000,
        account_age_days=900,
        kyb_merchant_score=0.9,
        tranches=[
            TaggedTranche(
                tranche_id="TR-001",
                tx_id="TX-IN-001",
                cluster_id="0xABCD",
                amount_vnd=9_800_000,
                risk_score=0.95,
                status="EARMARKED_15M",
                created_at=now,
                expires_at=now + 900,
            )
        ],
    )


def test_clean_100m_balance_remains_free_while_9_8m_tranche_is_earmarked() -> None:
    acc = _make_sme_account()
    now = time.time()
    assert get_flagged_balance(acc, now=now) == 9_800_000
    assert get_available_clean_balance(acc, now=now) == 100_000_000


def test_expired_15m_tranche_automatically_returns_to_clean_balance() -> None:
    acc = _make_sme_account()
    after_15m = time.time() + 901
    assert get_flagged_balance(acc, now=after_15m) == 0
    assert get_available_clean_balance(acc, now=after_15m) == 109_800_000


def test_sme_spends_clean_balance_freely_then_unlocks_flagged_tranche_via_nfc_cccd() -> None:
    client = TestClient(create_app())
    ws_events: list[dict] = []

    with client.websocket_connect("/ws/live-events") as ws:
        scen = client.post("/api/v1/demo/run-scenario", json={"scenario": "SME_FALSE_POSITIVE"})
        assert scen.status_code == 200
        body = scen.json()
        assert body["scenario"] == "SME_FALSE_POSITIVE"
        steps = body["steps_executed"]
        # Step 3 is the 50M clean payment -> MUST clear with 0 friction
        assert steps[2]["amount_vnd"] == 50_000_000
        assert steps[2]["status"] == "CLEARED"
        # Step 4 is the 55M transfer touching flagged 9.8M -> MUST trigger Step-Up
        assert steps[3]["amount_vnd"] == 55_000_000
        assert steps[3]["status"] == "STEP_UP_REQUIRED"
        step_up_id = body["active_step_up_id"]
        assert step_up_id is not None

        # Verify NFC CCCD 3-stage ICAO 9303 clearance
        verify = client.post(
            "/api/v1/step-up/verify",
            json={"step_up_id": step_up_id, "method": "NFC_CCCD"},
        )
        assert verify.status_code == 200
        vdata = verify.json()
        assert vdata["outcome"] == "RELEASED_REVOKED"
        assert vdata["unlock_sec"] < 15.0
        assert vdata["revoked_broadcast_ms"] < 200.0
        stages = [s["stage"] for s in vdata["verification_steps"]]
        assert stages == ["PACE", "SOD_PA", "DG15_AA_RAR_C06"]
        assert vdata["revocation_token_64b"] is not None
        assert "REVOKED" in vdata["revocation_token_64b"]["fields"]["flags"]
        assert vdata["updated_account"]["flagged_balance_vnd"] == 0
        assert vdata["updated_account"]["total_balance_vnd"] == 4_800_000
        assert vdata["kyb_whitelist_recommended"] is True

        # Drain emitted WS events and confirm TRANCHE_RELEASED_REVOKED arrived
        for _ in range(6):
            ws_events.append(ws.receive_json())

    assert any(e["event_type"] == "TRANCHE_RELEASED_REVOKED" for e in ws_events)

    # Second verify call on already-resolved step_up_id must fail cleanly (no double debit!)
    dup = client.post(
        "/api/v1/step-up/verify",
        json={"step_up_id": step_up_id, "method": "NFC_CCCD"},
    )
    assert dup.status_code == 409
    assert dup.json()["error"]["code"] == "STEP_UP_ALREADY_RESOLVED"


def test_vneid_l2_fallback_releases_flagged_tranche_for_non_nfc_phones() -> None:
    client = TestClient(create_app())
    scen = client.post("/api/v1/demo/run-scenario", json={"scenario": "SME_FALSE_POSITIVE"}).json()
    step_up_id = scen["active_step_up_id"]

    res = client.post(
        "/api/v1/step-up/verify",
        json={"step_up_id": step_up_id, "method": "VNEID_L2"},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["outcome"] == "RELEASED_REVOKED"
    assert data["unlock_sec"] < 15.0
    assert data["revoked_broadcast_ms"] < 200.0
    assert "REVOKED" in data["revocation_token_64b"]["fields"]["flags"]
    assert data["updated_account"]["flagged_balance_vnd"] == 0


def test_timeout_escalates_only_flagged_tranche_to_soc_without_freezing_clean_balance() -> None:
    client = TestClient(create_app())
    scen = client.post("/api/v1/demo/run-scenario", json={"scenario": "MULTI_HOP_SCAM"}).json()
    step_up_id = scen["active_step_up_id"]

    res = client.post(
        "/api/v1/step-up/verify",
        json={"step_up_id": step_up_id, "method": "TIMEOUT_EXPIRED"},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["outcome"] == "SOC_COMPLIANCE_QUEUE"
    assert data["updated_account"]["status"] == "ACTIVE"
    assert data["updated_account"]["clean_balance_available_vnd"] == 500_000

    # Zero VND escaped to E-Wallet E
    state = client.get("/api/v1/state").json()
    by_id = {a["account_id"]: a for a in state["accounts"]}
    assert by_id["ACC_WALLET_E"]["total_balance_vnd"] == 0

    # Prove clean 500k balance is STILL spendable (account is NOT frozen!)
    clean_spend = client.post(
        "/api/v1/transfers/execute",
        json={
            "from_account_id": "ACC_MULE_C",
            "to_account_id": "ACC_SME_C",
            "amount_vnd": 400_000,
            "bypass_cooling_off": True,
        },
    )
    assert clean_spend.status_code == 200
    assert clean_spend.json()["status"] == "CLEARED"


@pytest.mark.parametrize("shadow_mode", [True])
def test_shadow_mode_allows_transfer_while_recording_would_have_gated(shadow_mode: bool) -> None:
    client = TestClient(create_app())
    # Run Scenario 1 up to flagged tranches on Mule C, then enable Shadow Mode & attempt cash-out
    client.post("/api/v1/demo/run-scenario", json={"scenario": "MULTI_HOP_SCAM"})
    cfg = client.post("/api/v1/demo/config", json={"shadow_mode": shadow_mode})
    assert cfg.status_code == 200
    assert cfg.json()["shadow_mode"] is True

    res = client.post(
        "/api/v1/transfers/execute",
        json={
            "from_account_id": "ACC_MULE_C",
            "to_account_id": "ACC_WALLET_E",
            "amount_vnd": 9_800_000,
            "bypass_cooling_off": True,
            "simulated_delta_t_sec": 15,
        },
    )
    assert res.status_code == 200
    assert res.json()["status"] == "CLEARED_SHADOW"
    assert "SHADOW_MODE" in res.json()["token_64b"]["fields"]["flags"]

    state = client.get("/api/v1/state").json()
    assert len(state["shadow_audit_logs"]) >= 1
    assert state["shadow_audit_logs"][-1]["would_have_gated"] is True
