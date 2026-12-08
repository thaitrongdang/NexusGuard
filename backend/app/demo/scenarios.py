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
    raise NexusGuardError(
        "NOT_IMPLEMENTED",
        f"Scenario '{scenario}' is scheduled for Slice 2",
        status_code=501,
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

    # Step 1: Hop 0 Victim A -> Hop 1 Aggregator Mule B (39.2M VND)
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

    # Steps 2-5: Hop 1 Mule B splits into 4 x 9.8M (evading QD 2345 10M/tx & 20M/day!)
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

    # Step 6: Hop 2 Mule C attempts cash-out to E-Wallet E -> blocked by 15m Watermark NFC Gate!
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
