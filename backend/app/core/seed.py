"""Deterministic Digital Twin seed accounts matching Part I Figure 1."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from app.core.ledger import AccountRecord


def build_seed_accounts(account_cls: type[AccountRecord]) -> dict[str, AccountRecord]:
    """Instantiate the 6 standardized demo accounts across 4 banks and 1 e-wallet."""
    seeded = [
        account_cls(
            account_id="ACC_VICTIM_A",
            bank_code="BANK_A",
            bank_id=1,
            raw_account_no="19038881000001",
            local_display_name="TRAN MINH AN",
            pseudonym_id="#V-88A1",
            role="RETAIL_SENDER",
            total_balance_vnd=150_000_000,
            account_age_days=1420,
            kyb_merchant_score=0.25,
        ),
        account_cls(
            account_id="ACC_MULE_B",
            bank_code="BANK_B",
            bank_id=2,
            raw_account_no="00710009992202",
            local_display_name="NGUYEN VAN X",
            pseudonym_id="#M-39F2",
            role="MULE_AGGREGATOR",
            total_balance_vnd=2_500_000,
            account_age_days=25,
            kyb_merchant_score=0.0,
            simo_watchlist=True,
        ),
        account_cls(
            account_id="ACC_MULE_C",
            bank_code="BANK_C",
            bank_id=3,
            raw_account_no="88600120003303",
            local_display_name="LE THI MULE",
            pseudonym_id="#M-77C9",
            role="FRESH_MULE",
            total_balance_vnd=500_000,
            account_age_days=12,
            kyb_merchant_score=0.0,
        ),
        account_cls(
            account_id="ACC_MULE_D",
            bank_code="BANK_D",
            bank_id=4,
            raw_account_no="22090180004404",
            local_display_name="PHAM VAN MULE",
            pseudonym_id="#M-41B2",
            role="FRESH_MULE",
            total_balance_vnd=300_000,
            account_age_days=8,
            kyb_merchant_score=0.0,
        ),
        account_cls(
            account_id="ACC_SME_C",
            bank_code="BANK_C",
            bank_id=3,
            raw_account_no="88609988005505",
            local_display_name="CUA HANG DIEN THOAI AN PHAT",
            pseudonym_id="#S-62E4",
            role="SME_MERCHANT",
            total_balance_vnd=100_000_000,
            account_age_days=980,
            kyb_merchant_score=0.85,
        ),
        account_cls(
            account_id="ACC_WALLET_E",
            bank_code="EWALLET_E",
            bank_id=5,
            raw_account_no="0909888777",
            local_display_name="VI RUA TIEN P2P",
            pseudonym_id="#X-990E",
            role="CASHOUT_WALLET",
            total_balance_vnd=0,
            account_age_days=4,
            kyb_merchant_score=0.0,
        ),
    ]
    return {acc.account_id: acc for acc in seeded}
