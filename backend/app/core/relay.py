"""Consortium Stateless Relay with genuine 120ms asyncio.wait_for Fail-Open Circuit Breaker."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from app.config import CLOCK_SKEW_MAX_MS, FAIL_OPEN_TIMEOUT_MS


@dataclass(frozen=True)
class RelayOutcome:
    """Measured outcome of attempting to relay a 64-byte token across the Consortium WAN."""

    delivered: bool
    fail_open_triggered: bool
    relay_rtt_ms: float
    reason: str | None = None


RelayCallable = Callable[[bytes, int], Awaitable[RelayOutcome]]


class ConsortiumRelay:
    """Stateless 64B Token relay enforcing the hard 120ms SLA Fail-Open circuit breaker."""

    def __init__(
        self,
        timeout_ms: int = FAIL_OPEN_TIMEOUT_MS,
        max_clock_skew_ms: int = CLOCK_SKEW_MAX_MS,
    ) -> None:
        self.timeout_ms = timeout_ms
        self.max_clock_skew_ms = max_clock_skew_ms

    async def _transmit_over_wan(self, token_64b: bytes, wan_delay_ms: int) -> bool:
        if len(token_64b) != 64:
            raise ValueError("ConsortiumRelay only relays exact 64-byte tokens")
        if wan_delay_ms > 0:
            await asyncio.sleep(wan_delay_ms / 1000.0)
        return True

    async def relay(
        self,
        token_64b: bytes,
        wan_delay_ms: int = 15,
        *,
        clock_skew_ms: int = 0,
    ) -> RelayOutcome:
        """Relay a 64B token within timeout_ms; trip Fail-Open on WAN timeout or clock skew."""
        start = time.perf_counter()
        if abs(clock_skew_ms) > self.max_clock_skew_ms:
            elapsed = round((time.perf_counter() - start) * 1000.0, 2)
            return RelayOutcome(
                delivered=False,
                fail_open_triggered=True,
                relay_rtt_ms=elapsed,
                reason="CLOCK_SKEW_EXCEEDED",
            )

        timeout_sec = self.timeout_ms / 1000.0
        try:
            await asyncio.wait_for(
                self._transmit_over_wan(token_64b, wan_delay_ms),
                timeout=timeout_sec,
            )
            elapsed = round((time.perf_counter() - start) * 1000.0, 2)
            return RelayOutcome(
                delivered=True,
                fail_open_triggered=False,
                relay_rtt_ms=elapsed,
            )
        except TimeoutError:
            elapsed = round((time.perf_counter() - start) * 1000.0, 2)
            return RelayOutcome(
                delivered=False,
                fail_open_triggered=True,
                relay_rtt_ms=elapsed,
                reason="WAN_TIMEOUT_120MS",
            )
