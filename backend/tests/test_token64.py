"""Unit & cryptographic security tests for 64-Byte Risk Token and VOPRF pseudonymizer."""

import secrets

import pytest

from app.crypto.token64 import (
    FLAG_KYB_WHITE,
    FLAG_REVOKED,
    FLAG_SHADOW,
    FLAG_SIMO_HIT,
    PAT_FAST_TURN,
    PAT_FRESH_MULE,
    PAT_SUB10M,
    PAT_SUB20M_DAY,
    TOKEN_STRUCT,
    GraphSketch,
    ReplayGuard,
    TokenFormatError,
    TokenIntegrityError,
    TokenReplayError,
    compute_tx_binding,
    decode_delta_t_log8,
    encode_delta_t_log8,
    pack_risk_token,
    token_to_base64url,
    verify_and_decode,
)
from app.crypto.voprf import EpochVoprfPseudonymizer


def _sample_key() -> bytes:
    return secrets.token_bytes(32)


def test_token_struct_exact_64_bytes_and_86_base64url_chars() -> None:
    assert TOKEN_STRUCT.size == 64

    hsm_key = _sample_key()
    voprf = EpochVoprfPseudonymizer(epoch_id="2026-12-08", master_secret=secrets.token_bytes(32))
    recv_oprf = voprf.pseudonymize("BANK_C", "0011223344")
    cluster_id = voprf.derive_cluster_id("TX-001", recv_oprf)
    binding = compute_tx_binding("TX-001", 9_800_000, recv_oprf)
    sketch = GraphSketch(
        ancestor_ema_risk=0.88,
        fanout_15m=4,
        split24h_vnd=39_200_000,
        account_age_days=12,
        biometric_verified=True,
    )

    token = pack_risk_token(
        flags=FLAG_SIMO_HIT,
        hop_count=2,
        pattern_mask=PAT_SUB10M | PAT_FAST_TURN | PAT_FRESH_MULE,
        risk_score=0.96,
        origin_ts_mod24h=51_611,
        delta_t_log8=encode_delta_t_log8(11),
        issuer_bank_id=2,
        hsm_key_id=104,
        trace_cluster_id=cluster_id,
        graph_sketch_8b=sketch.pack(),
        tx_binding_12b=binding,
        hsm_epoch_key=hsm_key,
    )

    assert len(token) == 64
    b64 = token_to_base64url(token)
    assert len(b64) == 86
    assert "=" not in b64
    assert len(token.hex()) == 128


def test_roundtrip_pack_and_verify_preserves_all_fields() -> None:
    hsm_key = _sample_key()
    voprf = EpochVoprfPseudonymizer(epoch_id="2026-12-08", master_secret=secrets.token_bytes(32))
    recv_oprf = voprf.pseudonymize("BANK_C", "9988776655")
    cluster_id = voprf.derive_cluster_id("TX-20261208-0042", recv_oprf)
    binding = compute_tx_binding("TX-20261208-0042", 9_800_000, recv_oprf)
    sketch = GraphSketch(
        ancestor_ema_risk=0.75,
        fanout_15m=4,
        split24h_vnd=19_600_000,
        account_age_days=12,
        biometric_verified=False,
    )

    token = pack_risk_token(
        flags=FLAG_SIMO_HIT | FLAG_SHADOW,
        hop_count=2,
        pattern_mask=PAT_SUB10M | PAT_SUB20M_DAY | PAT_FAST_TURN | PAT_FRESH_MULE,
        risk_score=0.96,
        origin_ts_mod24h=51_611,
        delta_t_log8=encode_delta_t_log8(11),
        issuer_bank_id=2,
        hsm_key_id=104,
        trace_cluster_id=cluster_id,
        graph_sketch_8b=sketch.pack(),
        tx_binding_12b=binding,
        hsm_epoch_key=hsm_key,
    )

    decoded = verify_and_decode(token, expected_tx_binding=binding, hsm_epoch_key=hsm_key)
    assert decoded["byte_length"] == 64
    assert len(decoded["base64url"]) == 86
    assert decoded["pii_contained"] is False

    fields = decoded["fields"]
    assert fields["version"] == 1
    assert set(fields["flags"]) == {"SHADOW_MODE", "SIMO_HIT"}
    assert fields["hop_count"] == 2
    assert set(fields["patterns"]) == {
        "SUB_10M_SPLIT",
        "SUB_20M_DAY",
        "FAST_TURNAROUND",
        "FRESH_MULE",
    }
    assert fields["risk_score"] == pytest.approx(0.96, abs=1e-4)
    assert fields["delta_t_sec"] == 11
    assert fields["issuer_bank_id"] == 2
    assert fields["hsm_key_id"] == 104
    assert fields["trace_cluster_id"] == f"0x{cluster_id.hex().upper()}"
    assert fields["anti_replay_digest_hex"] == binding.hex()
    assert len(fields["hmac_tag_hex"]) == 32


def test_delta_t_log8_roundtrip_across_full_range() -> None:
    for exact_sec in (0, 1, 11, 19, 60, 127):
        code = encode_delta_t_log8(exact_sec)
        assert 0 <= code <= 255
        assert decode_delta_t_log8(code) == exact_sec

    prev = 127
    for large_sec in (300, 900, 3600, 43_200, 86_400):
        code = encode_delta_t_log8(large_sec)
        decoded = decode_delta_t_log8(code)
        assert decoded > prev
        assert abs(decoded - large_sec) / large_sec <= 0.06
        prev = decoded

    assert encode_delta_t_log8(-10) == 0
    assert encode_delta_t_log8(200_000) == 255


def test_single_bit_flip_anywhere_in_64_bytes_is_rejected() -> None:
    hsm_key = _sample_key()
    binding = compute_tx_binding("TX-BITFLIP", 9_800_000, b"\xaa" * 32)
    token = pack_risk_token(
        flags=FLAG_KYB_WHITE | FLAG_REVOKED,
        hop_count=3,
        pattern_mask=PAT_SUB10M,
        risk_score=0.91,
        origin_ts_mod24h=12_345,
        delta_t_log8=encode_delta_t_log8(19),
        issuer_bank_id=3,
        hsm_key_id=7,
        trace_cluster_id=b"\x11" * 16,
        graph_sketch_8b=b"\x22" * 8,
        tx_binding_12b=binding,
        hsm_epoch_key=hsm_key,
    )

    for byte_idx in range(64):
        tampered = bytearray(token)
        tampered[byte_idx] ^= 0x01
        with pytest.raises(TokenIntegrityError):
            verify_and_decode(bytes(tampered), expected_tx_binding=binding, hsm_epoch_key=hsm_key)


def test_wrong_hsm_key_is_rejected() -> None:
    key_a = _sample_key()
    key_b = _sample_key()
    binding = compute_tx_binding("TX-KEYCHECK", 5_000_000, b"\x01" * 32)
    token = pack_risk_token(
        flags=0,
        hop_count=1,
        pattern_mask=0,
        risk_score=0.5,
        origin_ts_mod24h=100,
        delta_t_log8=encode_delta_t_log8(5),
        issuer_bank_id=1,
        hsm_key_id=1,
        trace_cluster_id=b"\x33" * 16,
        graph_sketch_8b=b"\x44" * 8,
        tx_binding_12b=binding,
        hsm_epoch_key=key_a,
    )
    with pytest.raises(TokenIntegrityError):
        verify_and_decode(token, expected_tx_binding=binding, hsm_epoch_key=key_b)


def test_anti_replay_rejects_mismatched_tx_ref_amount_or_recipient() -> None:
    hsm_key = _sample_key()
    recv_c = b"\x0c" * 32
    recv_d = b"\x0d" * 32
    binding = compute_tx_binding("TX-ORIG", 9_800_000, recv_c)

    token = pack_risk_token(
        flags=FLAG_SIMO_HIT,
        hop_count=2,
        pattern_mask=PAT_SUB10M,
        risk_score=0.96,
        origin_ts_mod24h=42_000,
        delta_t_log8=encode_delta_t_log8(11),
        issuer_bank_id=2,
        hsm_key_id=104,
        trace_cluster_id=b"\xab" * 16,
        graph_sketch_8b=b"\x00" * 8,
        tx_binding_12b=binding,
        hsm_epoch_key=hsm_key,
    )

    for wrong_binding in (
        compute_tx_binding("TX-REPLAY", 9_800_000, recv_c),
        compute_tx_binding("TX-ORIG", 9_800_001, recv_c),
        compute_tx_binding("TX-ORIG", 9_800_000, recv_d),
    ):
        with pytest.raises(TokenReplayError):
            verify_and_decode(token, expected_tx_binding=wrong_binding, hsm_epoch_key=hsm_key)


def test_replay_guard_blocks_duplicate_verification_of_same_token() -> None:
    hsm_key = _sample_key()
    binding = compute_tx_binding("TX-ONCE", 9_800_000, b"\x55" * 32)
    token = pack_risk_token(
        flags=0,
        hop_count=1,
        pattern_mask=PAT_SUB10M,
        risk_score=0.88,
        origin_ts_mod24h=300,
        delta_t_log8=encode_delta_t_log8(10),
        issuer_bank_id=2,
        hsm_key_id=104,
        trace_cluster_id=b"\x77" * 16,
        graph_sketch_8b=b"\x00" * 8,
        tx_binding_12b=binding,
        hsm_epoch_key=hsm_key,
    )
    guard = ReplayGuard()
    verify_and_decode(token, expected_tx_binding=binding, hsm_epoch_key=hsm_key, replay_guard=guard)

    with pytest.raises(TokenReplayError):
        verify_and_decode(
            token, expected_tx_binding=binding, hsm_epoch_key=hsm_key, replay_guard=guard
        )


def test_wrong_token_length_raises_format_error() -> None:
    hsm_key = _sample_key()
    binding = b"\x00" * 12
    for bad_len in (0, 63, 65):
        with pytest.raises(TokenFormatError):
            verify_and_decode(b"\x00" * bad_len, expected_tx_binding=binding, hsm_epoch_key=hsm_key)


def test_voprf_epoch_determinism_and_unlinkability() -> None:
    secret = secrets.token_bytes(32)
    voprf_day1 = EpochVoprfPseudonymizer(epoch_id="2026-12-08", master_secret=secret)
    voprf_day2 = EpochVoprfPseudonymizer(epoch_id="2026-12-09", master_secret=secret)

    id1_a = voprf_day1.pseudonymize("BANK_A", "19038881234567")
    id1_b = voprf_day1.pseudonymize("BANK_A", "19038881234567")
    id2 = voprf_day2.pseudonymize("BANK_A", "19038881234567")

    assert len(id1_a) == 32
    assert id1_a == id1_b
    assert id1_a != id2


def test_zero_pii_leakage_in_voprf_and_token() -> None:
    hsm_key = _sample_key()
    voprf = EpochVoprfPseudonymizer(epoch_id="2026-12-08", master_secret=secrets.token_bytes(32))
    raw_acct = "19038881234567"
    owner_name = "TRAN MINH AN"
    bic = "BANK_A"

    oprf_digest = voprf.pseudonymize(bic, raw_acct)
    cluster_id = voprf.derive_cluster_id("TX-NO-PII", oprf_digest)
    binding = compute_tx_binding("TX-NO-PII", 39_200_000, oprf_digest)
    token = pack_risk_token(
        flags=FLAG_SIMO_HIT,
        hop_count=0,
        pattern_mask=0,
        risk_score=0.62,
        origin_ts_mod24h=1000,
        delta_t_log8=encode_delta_t_log8(0),
        issuer_bank_id=1,
        hsm_key_id=104,
        trace_cluster_id=cluster_id,
        graph_sketch_8b=b"\x00" * 8,
        tx_binding_12b=binding,
        hsm_epoch_key=hsm_key,
    )
    decoded = verify_and_decode(token, expected_tx_binding=binding, hsm_epoch_key=hsm_key)
    serialized = f"{oprf_digest.hex()}|{cluster_id.hex()}|{decoded}"

    for pii_fragment in (raw_acct, "1903888", "1234567", owner_name, "TRAN", "MINH", bic):
        assert pii_fragment not in serialized
        assert pii_fragment.lower() not in serialized.lower()
