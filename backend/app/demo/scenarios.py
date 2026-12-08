"""1-click demonstration scenario orchestrator matching Part I Figure 1."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from app.core.ledger import NexusGuardLedger
from app.errors import NexusGuardError
from app.schemas import RunScenarioResponse, ScenarioStepSummary, TransferExecuteRequest

EventPublisher = Callable[[str, dict[str, Any]], Awaitable[None]]


async def run_scenario(
    ledger: NexusGuardLedger,
    scenario: str,
    publish_event: EventPublisher,
) -> RunScenarioResponse:
    """Execute one of the 3 standardized live demonstration scenarios."""
    if scenario == "MULTI_HOP_SCAM":
        return await _run_multi_hop_scam(ledger, publish_event)
    if scenario == "SME_FALSE_POSITIVE":
        return await _run_sme_false_positive(ledger, publish_event)
    if scenario == "WAN_FAIL_OPEN":
        return await _run_wan_fail_open(ledger, publish_event)
    raise NexusGuardError(
        "VALIDATION_ERROR",
        f"Unsupported scenario '{scenario}'",
        status_code=422,
        details={"scenario": scenario},
    )


async def _run_multi_hop_scam(
    ledger: NexusGuardLedger,
    publish_event: EventPublisher,
) -> RunScenarioResponse:
    """Scenario 1: 39.2M (Hop 0) -> 4 x 9.8M sub-10M smurfing (Hop 1) -> Hop 2 NFC Gate."""
    reset_ms = ledger.reset()
    await publish_event("DEMO_RESET", {"reset_ms": reset_ms, "scenario": "MULTI_HOP_SCAM"})

    steps: list[ScenarioStepSummary] = []

    hop0_req = TransferExecuteRequest(
        from_account_id="ACC_VICTIM_A",
        to_account_id="ACC_MULE_B",
        amount_vnd=39_200_000,
        bypass_cooling_off=True,
        simulated_delta_t_sec=0,
    )
    hop0_resp, events = await ledger.execute_transfer(hop0_req)
    for ev_type, ev_payload in events:
        await publish_event(ev_type, ev_payload)
    steps.append(
        ScenarioStepSummary(
            step=1,
            label="Hop 0: Victim A -> Mule B (39.2M VND, SIMO 2.0 Warning Bypassed)",
            tx_id=hop0_resp.tx_id,
            status=hop0_resp.status,
            amount_vnd=39_200_000,
            risk_score=hop0_resp.risk_score,
        )
    )

    split_plan = [
        ("ACC_MULE_C", 11, "Hop 1 -> 2A: Mule B -> Mule C (9.8M VND, dt=11s)"),
        ("ACC_MULE_D", 14, "Hop 1 -> 2B: Mule B -> Mule D (9.8M VND, dt=14s)"),
        ("ACC_MULE_C", 16, "Hop 1 -> 2A: Mule B -> Mule C #2 (9.8M VND, 19.6M/day)"),
        ("ACC_MULE_D", 18, "Hop 1 -> 2B: Mule B -> Mule D #2 (9.8M VND, 19.6M/day)"),
    ]
    first_c_tx_id: str | None = None
    for idx, (target_acc, dt_sec, label) in enumerate(split_plan, start=2):
        split_req = TransferExecuteRequest(
            from_account_id="ACC_MULE_B",
            to_account_id=target_acc,
            amount_vnd=9_800_000,
            bypass_cooling_off=True,
            parent_tx_id=hop0_resp.tx_id,
            simulated_delta_t_sec=dt_sec,
        )
        resp, events = await ledger.execute_transfer(split_req)
        if first_c_tx_id is None and target_acc == "ACC_MULE_C":
            first_c_tx_id = resp.tx_id
        for ev_type, ev_payload in events:
            await publish_event(ev_type, ev_payload)
        steps.append(
            ScenarioStepSummary(
                step=idx,
                label=label,
                tx_id=resp.tx_id,
                status=resp.status,
                amount_vnd=9_800_000,
                risk_score=resp.risk_score,
            )
        )

    cashout_req = TransferExecuteRequest(
        from_account_id="ACC_MULE_C",
        to_account_id="ACC_WALLET_E",
        amount_vnd=9_800_000,
        bypass_cooling_off=True,
        parent_tx_id=first_c_tx_id,
        simulated_delta_t_sec=19,
    )
    cashout_resp, events = await ledger.execute_transfer(cashout_req)
    for ev_type, ev_payload in events:
        await publish_event(ev_type, ev_payload)
    steps.append(
        ScenarioStepSummary(
            step=6,
            label="Hop 2 -> 3: Mule C -> E-Wallet E Cash-Out Blocked at NFC Gate (0 VND Escaped)",
            tx_id=cashout_resp.tx_id,
            status=cashout_resp.status,
            amount_vnd=9_800_000,
            risk_score=cashout_resp.risk_score,
        )
    )

    return RunScenarioResponse(
        scenario="MULTI_HOP_SCAM",
        steps_executed=steps,
        summary=(
            "Intercepted 39.2M -> 4x9.8M sub-10M peel-chain at Hop 2 NFC Step-Up Gate; "
            "0 VND escaped to #X-990E while clean 500,000 VND remained unfrozen."
        ),
        active_cluster_id=cashout_resp.cluster_id,
        active_step_up_id=cashout_resp.step_up.step_up_id if cashout_resp.step_up else None,
    )


async def _run_sme_false_positive(
    ledger: NexusGuardLedger,
    publish_event: EventPublisher,
) -> RunScenarioResponse:
    """Scenario 2: SME (100M clean + 9.8M flagged) spends 50M freely, hits NFC gate on 55M."""
    reset_ms = ledger.reset()
    await publish_event("DEMO_RESET", {"reset_ms": reset_ms, "scenario": "SME_FALSE_POSITIVE"})

    steps: list[ScenarioStepSummary] = []

    # Step 1: Hop 0 Victim A -> Mule B (19.6M VND)
    hop0_resp, events = await ledger.execute_transfer(
        TransferExecuteRequest(
            from_account_id="ACC_VICTIM_A",
            to_account_id="ACC_MULE_B",
            amount_vnd=19_600_000,
            bypass_cooling_off=True,
            simulated_delta_t_sec=0,
        )
    )
    for ev_type, ev_payload in events:
        await publish_event(ev_type, ev_payload)
    steps.append(
        ScenarioStepSummary(
            step=1,
            label="Hop 0: Victim A -> Mule B (19.6M VND suspicious origin)",
            tx_id=hop0_resp.tx_id,
            status=hop0_resp.status,
            amount_vnd=19_600_000,
            risk_score=hop0_resp.risk_score,
        )
    )

    # Step 2: Mule B pays 9.8M VND to legitimate SME shop -> EARMARKED_15M on ACC_SME_C
    inbound_resp, events = await ledger.execute_transfer(
        TransferExecuteRequest(
            from_account_id="ACC_MULE_B",
            to_account_id="ACC_SME_C",
            amount_vnd=9_800_000,
            bypass_cooling_off=True,
            parent_tx_id=hop0_resp.tx_id,
            simulated_delta_t_sec=11,
        )
    )
    for ev_type, ev_payload in events:
        await publish_event(ev_type, ev_payload)
    steps.append(
        ScenarioStepSummary(
            step=2,
            label="Hop 1 -> SME: 9.8M VND Flagged Inbound Credited (100M Clean + 9.8M Earmarked)",
            tx_id=inbound_resp.tx_id,
            status=inbound_resp.status,
            amount_vnd=9_800_000,
            risk_score=inbound_resp.risk_score,
        )
    )

    # Step 3: SME spends 50M VND from 100M clean balance -> CLEARED with 0 friction!
    clean_resp, events = await ledger.execute_transfer(
        TransferExecuteRequest(
            from_account_id="ACC_SME_C",
            to_account_id="ACC_VICTIM_A",
            amount_vnd=50_000_000,
            bypass_cooling_off=True,
            simulated_delta_t_sec=300,
        )
    )
    for ev_type, ev_payload in events:
        await publish_event(ev_type, ev_payload)
    steps.append(
        ScenarioStepSummary(
            step=3,
            label=(
                "SME Clean Payout: 50M VND <= 100M Clean Balance -> "
                "Cleared Instantly (0 Friction)"
            ),
            tx_id=clean_resp.tx_id,
            status=clean_resp.status,
            amount_vnd=50_000_000,
            risk_score=clean_resp.risk_score,
        )
    )

    # Step 4: SME initiates 55M VND (touches 5M of flagged 9.8M tranche) -> STEP_UP_REQUIRED!
    touch_resp, events = await ledger.execute_transfer(
        TransferExecuteRequest(
            from_account_id="ACC_SME_C",
            to_account_id="ACC_VICTIM_A",
            amount_vnd=55_000_000,
            bypass_cooling_off=True,
            simulated_delta_t_sec=320,
        )
    )
    for ev_type, ev_payload in events:
        await publish_event(ev_type, ev_payload)
    steps.append(
        ScenarioStepSummary(
            step=4,
            label=(
                "SME Touches Flagged 9.8M (55M > 50M Clean) -> "
                "Safe Harbor <15s NFC/VNeID Step-Up"
            ),
            tx_id=touch_resp.tx_id,
            status=touch_resp.status,
            amount_vnd=55_000_000,
            risk_score=touch_resp.risk_score,
        )
    )

    return RunScenarioResponse(
        scenario="SME_FALSE_POSITIVE",
        steps_executed=steps,
        summary=(
            "SME spent 50M VND clean funds with zero friction; 55M VND outbound touching the "
            "9.8M earmarked tranche paused for <15s NFC CCCD or VNeID Level-2 clearance."
        ),
        active_cluster_id=touch_resp.cluster_id,
        active_step_up_id=touch_resp.step_up.step_up_id if touch_resp.step_up else None,
    )


async def _run_wan_fail_open(
    ledger: NexusGuardLedger,
    publish_event: EventPublisher,
) -> RunScenarioResponse:
    """Scenario 3: Inject 180ms WAN congestion to trip the real 120ms Fail-Open breaker."""
    reset_ms = ledger.reset()
    await publish_event("DEMO_RESET", {"reset_ms": reset_ms, "scenario": "WAN_FAIL_OPEN"})

    ledger.wan_delay_ms = 180
    resp, events = await ledger.execute_transfer(
        TransferExecuteRequest(
            from_account_id="ACC_VICTIM_A",
            to_account_id="ACC_MULE_B",
            amount_vnd=5_000_000,
            bypass_cooling_off=True,
            simulated_delta_t_sec=0,
        )
    )
    for ev_type, ev_payload in events:
        await publish_event(ev_type, ev_payload)

    step = ScenarioStepSummary(
        step=1,
        label=(
            f"WAN Delay 180ms > 120ms SLA -> Fail-Open Tripped "
            f"({resp.latency_breakdown_ms.relay_rtt_ms:.1f}ms), Settled via Local Bank FDS"
        ),
        tx_id=resp.tx_id,
        status=resp.status,
        amount_vnd=5_000_000,
        risk_score=resp.risk_score,
    )
    return RunScenarioResponse(
        scenario="WAN_FAIL_OPEN",
        steps_executed=[step],
        summary=(
            "120ms Fail-Open Circuit Breaker tripped under 180ms WAN congestion; "
            "transfer cleared via Local Bank FDS with 0% drop rate and queued for async sync."
        ),
        active_cluster_id=resp.cluster_id,
        active_step_up_id=None,
    )
