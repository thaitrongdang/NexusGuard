"""Epoch-rotating 0% PII VOPRF-modeled pseudonymizer (RFC 9497 domain-separated HMAC-SHA512)."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import UTC, datetime

_DOMAIN_PSEUDONYM = "NEXUSGUARD-VOPRF-V1"
_DOMAIN_CLUSTER = "NEXUSGUARD-CLUSTER-V1"


class EpochVoprfPseudonymizer:
    """Maps bank-local (BIC, AccountNo) identifiers to unlinkable epoch-scoped pseudonyms.

    Models RFC 9497 VOPRF (ristretto255-SHA512) using domain-separated keyed HMAC-SHA512
    rotated per epoch so zero raw account numbers or holder PII ever leave a bank firewall.
    """

    def __init__(
        self,
        epoch_id: str | None = None,
        master_secret: bytes | None = None,
    ) -> None:
        self._epoch_id = epoch_id or datetime.now(UTC).strftime("%Y-%m-%d")
        self._master_secret = (
            master_secret if master_secret is not None else secrets.token_bytes(32)
        )
        if len(self._master_secret) < 16:
            raise ValueError("VOPRF master_secret must be at least 16 bytes")
        self._epoch_key = self._derive_epoch_key(self._epoch_id)

    @property
    def epoch_id(self) -> str:
        return self._epoch_id

    def _derive_epoch_key(self, epoch_id: str) -> bytes:
        msg = f"{_DOMAIN_PSEUDONYM}|EPOCH|{epoch_id}".encode()
        return hmac.new(self._master_secret, msg, hashlib.sha512).digest()

    def rotate_epoch(self, new_epoch_id: str) -> None:
        """Rotate epoch key so pseudonyms from previous epochs cannot be linked."""
        if not new_epoch_id:
            raise ValueError("new_epoch_id must be non-empty")
        self._epoch_id = new_epoch_id
        self._epoch_key = self._derive_epoch_key(new_epoch_id)

    def pseudonymize(self, bic: str, account_no: str) -> bytes:
        """Return a 32-byte deterministic, epoch-scoped cryptographic pseudonym."""
        payload = f"{_DOMAIN_PSEUDONYM}|{self._epoch_id}|{bic.strip()}|{account_no.strip()}"
        digest = hmac.new(self._epoch_key, payload.encode(), hashlib.sha512).digest()
        return digest[:32]

    def derive_cluster_id(self, origin_tx_id: str, sender_oprf: bytes) -> bytes:
        """Return a 16-byte (128-bit) anonymous trace cluster ID for multi-hop DAG correlation."""
        msg = f"{_DOMAIN_CLUSTER}|{self._epoch_id}|{origin_tx_id}|".encode() + sender_oprf
        return hmac.new(self._epoch_key, msg, hashlib.sha512).digest()[:16]
