"""Real Ed25519 RFC 7515 Compact JWS signer for 0%-PII ISO 20022 pacs.008 trace certificates."""

from __future__ import annotations

import base64
import json
import re
from datetime import UTC, datetime
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode_strict(segment: str) -> bytes:
    if not segment or not _B64URL_RE.match(segment):
        raise ValueError("Invalid Base64url JWS segment")
    pad = "=" * ((4 - len(segment) % 4) % 4)
    raw = base64.b64decode(segment + pad, altchars=b"-_", validate=True)
    if _b64url_encode(raw) != segment:
        raise ValueError("Non-canonical Base64url JWS segment")
    return raw


def verify_jws_certificate(jws_compact: str, public_key: Ed25519PublicKey) -> bool:
    """Cryptographically verify an RFC 7515 EdDSA Compact JWS string against an Ed25519 pubkey."""
    parts = jws_compact.split(".")
    if len(parts) != 3:
        return False
    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(_b64url_decode_strict(header_b64).decode("utf-8"))
        if not isinstance(header, dict):
            return False
        if header.get("alg") != "EdDSA" or header.get("typ") != "JWS":
            return False
        if "crit" in header or header.get("b64") is False:
            return False
        # Verify payload is valid canonical Base64url JSON
        payload_obj = json.loads(_b64url_decode_strict(payload_b64).decode("utf-8"))
        if not isinstance(payload_obj, dict):
            return False
        signature = _b64url_decode_strict(sig_b64)
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        public_key.verify(signature, signing_input)
        return True
    except (InvalidSignature, ValueError, KeyError, TypeError):
        return False


class Iso20022JwsSigner:
    """Generates 0%-PII ISO 20022 pacs.008 + SplmtryData trace bundles signed with Ed25519 JWS."""

    def __init__(
        self,
        private_key: Ed25519PrivateKey | None = None,
        key_id: str = "nexusguard-consortium-ed25519-v1",
    ) -> None:
        self._private_key = private_key or Ed25519PrivateKey.generate()
        self._public_key = self._private_key.public_key()
        self.key_id = key_id

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self._public_key

    def export_public_jwk(self) -> dict[str, Any]:
        """Export the Ed25519 verification key in RFC 8037 OKP JWK format."""
        raw_pub = self._public_key.public_bytes(
            encoding=Encoding.Raw,
            format=PublicFormat.Raw,
        )
        return {
            "kty": "OKP",
            "crv": "Ed25519",
            "use": "sig",
            "alg": "EdDSA",
            "kid": self.key_id,
            "x": _b64url_encode(raw_pub),
        }

    def sign_payload(self, payload: dict[str, Any]) -> str:
        """Sign canonical JSON payload as an RFC 7515 Compact JWS using Ed25519."""
        header = {"alg": "EdDSA", "typ": "JWS", "kid": self.key_id}
        header_b64 = _b64url_encode(
            json.dumps(header, separators=(",", ":"), sort_keys=True).encode()
        )
        payload_b64 = _b64url_encode(
            json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
        )
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        signature = self._private_key.sign(signing_input)
        return f"{header_b64}.{payload_b64}.{_b64url_encode(signature)}"

    def build_and_sign_trace(
        self,
        *,
        cluster_id: str,
        edges: list[dict[str, Any]],
        shap_summary: list[dict[str, Any]],
    ) -> tuple[dict[str, Any], str]:
        """Build an ISO 20022 pacs.008.001.10 + SplmtryData bundle (0% PII) and JWS-sign it."""
        now_iso = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        total_amount = sum(int(e["amount_vnd"]) for e in edges)

        tx_entries = [
            {
                "PmtId": {"EndToEndId": e["id"], "TxId": e["id"]},
                "IntrBkSttlmAmt": {"Ccy": "VND", "Value": int(e["amount_vnd"])},
                "DbtrAcct": {"Id": {"Othr": {"Id": e["source"], "SchmeNm": {"Prtry": "VOPRF"}}}},
                "CdtrAcct": {"Id": {"Othr": {"Id": e["target"], "SchmeNm": {"Prtry": "VOPRF"}}}},
                "RmtInf": {
                    "Ustrd": (
                        f"Hop={e['hop_count']};DeltaT={e['delta_t_sec']}s;"
                        f"Risk={e['risk_score']};Status={e['status']}"
                    )
                },
            }
            for e in edges
        ]

        certificate: dict[str, Any] = {
            "Standard": "ISO 20022 pacs.008.001.10",
            "Document": {
                "FIToFICstmrCdtTrf": {
                    "GrpHdr": {
                        "MsgId": f"NG-TRACE-{cluster_id[-12:]}",
                        "CreDtTm": now_iso,
                        "NbOfTxs": str(len(edges)),
                        "CtrlSum": total_amount,
                        "TtlIntrBkSttlmAmt": {"Ccy": "VND", "Value": total_amount},
                        "SttlmInf": {"SttlmMtd": "CLRG"},
                    },
                    "CdtTrfTxInf": tx_entries,
                    "SplmtryData": [
                        {
                            "PlcAndNm": "/Document/FIToFICstmrCdtTrf/SplmtryData",
                            "Envlp": {
                                "NexusGuardTrace": {
                                    "cluster_id": cluster_id,
                                    "pii_contained": False,
                                    "regulatory_basis": [
                                        "Decree 52/2024/ND-CP Art. 11",
                                        "Circular 17/2024/TT-NHNN Art. 13",
                                        "AML Law 14/2022/QH15 Art. 44",
                                        "Decision 2345/QD-NHNN",
                                    ],
                                    "hop_tokens_64b": [
                                        {
                                            "tx_id": e["id"],
                                            "hop_count": e["hop_count"],
                                            "token_base64url": e.get("token_64b_b64", ""),
                                        }
                                        for e in edges
                                    ],
                                    "shap_attributions": shap_summary,
                                }
                            },
                        }
                    ],
                }
            },
        }

        jws_compact = self.sign_payload(certificate)
        return certificate, jws_compact
