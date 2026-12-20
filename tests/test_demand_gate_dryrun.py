"""Zero-spend dry-run simulation tests for scripts/demand_gate_query.py.

Covers Blocker 4, DA L617 O1, DA L632 O3, and XTRS G4-7 / G4-8:
- Path A (0xe3ee160e direct transferWithAuthorization) ABI calldata decode + 1-to-1 pairing
- Path B (0xcf092995 bytes & ERC-4337 handleOps / multicall) inner calldata decode + 1-to-1 pairing
- Unverified indirect calldata -> classified 'ambiguous_unverified_calldata', discarded + manual_review_txs
- Unrelated sender USDC Transfer in same receipt (DA L632 O3 attack) -> discarded + manual_review_txs
- Unpaired non-facilitator USDC Transfer (excluded)
- Wrong amount (!= 30000) and wrong payTo (excluded)
- Failed receipt (status != 0x1) and excluded operator wallet (excluded)
- Ambiguous batch receipt (2 Transfers + 1 AuthorizationUsed -> discarded + manual_review_txs)
- Legacy gas payTo 0x398e...64cc, zero address, and USDC contract hard-rejected
- Rolling 7-day window and safe_created_ts bounds
- Threshold check: FAIL below 100 settlements / 10 wallets x 3+ distinct UTC days, PASS at threshold
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scripts.demand_gate_query import (
    AUTH_USED_TOPIC0,
    EIP3009_BYTES_SELECTOR,
    EIP3009_VRS_SELECTOR,
    TRANSFER_TOPIC0,
    USDC_BASE,
    decode_eip3009_call,
    evaluate_settlements,
)
import token_security_config as cfg

SAFE_PAY_TO = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
OTHER_PAY_TO = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
OPERATOR_WALLET = "0xcccccccccccccccccccccccccccccccccccccccc"


def _topic_addr(addr: str) -> str:
    return "0x" + addr.lower().replace("0x", "").rjust(64, "0")


def _topic_bytes32(i: int) -> str:
    return "0x" + f"{i:064x}"


def _encode_eip3009_call(
    selector: str,
    sender: str,
    to_addr: str,
    value: int,
    nonce_idx: int,
    valid_after: int = 0,
    valid_before: int = 1_900_000_000,
) -> str:
    return (
        selector
        + sender.lower().replace("0x", "").rjust(64, "0")
        + to_addr.lower().replace("0x", "").rjust(64, "0")
        + f"{value:064x}"
        + f"{valid_after:064x}"
        + f"{valid_before:064x}"
        + f"{nonce_idx:064x}"
        + "00" * 64  # trailing signature bytes
    )


def _wrap_indirect_call(outer_selector: str, inner_call_hex: str) -> str:
    inner = inner_call_hex[2:] if inner_call_hex.startswith("0x") else inner_call_hex
    # Simulate ABI-encoded outer ERC-4337 handleOps / multicall envelope containing the inner EIP-3009 call
    return outer_selector + ("00" * 64) + inner


def _make_transfer_log(tx_hash: str, blk_hex: str, sender: str, to_addr: str, amount: int) -> dict:
    return {
        "address": USDC_BASE,
        "transactionHash": tx_hash,
        "blockNumber": blk_hex,
        "topics": [TRANSFER_TOPIC0, _topic_addr(sender), _topic_addr(to_addr)],
        "data": hex(amount),
    }


def _make_auth_log(tx_hash: str, blk_hex: str, authorizer: str, nonce_idx: int) -> dict:
    return {
        "address": USDC_BASE,
        "transactionHash": tx_hash,
        "blockNumber": blk_hex,
        "topics": [AUTH_USED_TOPIC0, _topic_addr(authorizer), _topic_bytes32(nonce_idx)],
        "data": "0x",
    }


def test_demand_gate_rejects_legacy_zero_and_usdc_pay_to():
    for bad in (cfg.GAS_ORACLE_LEGACY_PAY_TO, cfg.ZERO_ADDRESS, cfg.USDC_BASE_ADDRESS):
        with pytest.raises(ValueError):
            evaluate_settlements(
                safe_pay_to=bad,
                logs=[],
                receipts_by_tx={},
                txs_by_hash={},
                block_ts_by_num={},
            )


def test_demand_gate_strict_pairing_calldata_decode_and_discard_explanations():
    base_ts = 1_766_100_000  # Dec 2025 UTC anchor
    logs = []
    receipts = {}
    txs = {}
    block_ts = {}

    # 1. Valid Path A (0xe3ee160e direct v/r/s) with ABI-decoded EIP-3009 calldata
    w1 = "0x1000000000000000000000000000000000000001"
    tx1 = "0x" + "1" * 64
    t1 = _make_transfer_log(tx1, "0x10", w1, SAFE_PAY_TO, 30000)
    a1 = _make_auth_log(tx1, "0x10", w1, 1)
    logs.append(t1)
    receipts[tx1] = {"status": "0x1", "blockNumber": "0x10", "logs": [a1, t1]}
    txs[tx1] = {"to": USDC_BASE, "input": _encode_eip3009_call(EIP3009_VRS_SELECTOR, w1, SAFE_PAY_TO, 30000, 1)}
    block_ts["0x10"] = base_ts

    # Sanity-check direct decoder
    dec1 = decode_eip3009_call(bytes.fromhex(txs[tx1]["input"][2:]))
    assert dec1 is not None and dec1["from"] == w1 and dec1["to"] == SAFE_PAY_TO and dec1["value"] == 30000

    # 2. Valid Path B direct bytes (0xcf092995) with ABI-decoded EIP-3009 calldata
    w2 = "0x1000000000000000000000000000000000000002"
    tx2 = "0x" + "2" * 64
    t2 = _make_transfer_log(tx2, "0x11", w2, SAFE_PAY_TO, 30000)
    a2 = _make_auth_log(tx2, "0x11", w2, 2)
    logs.append(t2)
    receipts[tx2] = {"status": "0x1", "blockNumber": "0x11", "logs": [a2, t2]}
    txs[tx2] = {"to": USDC_BASE, "input": _encode_eip3009_call(EIP3009_BYTES_SELECTOR, w2, SAFE_PAY_TO, 30000, 2)}
    block_ts["0x11"] = base_ts + 60

    # 3. Valid Path B indirect ERC-4337 handleOps containing decoded inner EIP-3009 calldata
    w3 = "0x1000000000000000000000000000000000000003"
    tx3 = "0x" + "3" * 64
    t3 = _make_transfer_log(tx3, "0x12", w3, SAFE_PAY_TO, 30000)
    a3 = _make_auth_log(tx3, "0x12", w3, 3)
    logs.append(t3)
    receipts[tx3] = {"status": "0x1", "blockNumber": "0x12", "logs": [a3, t3]}
    inner3 = _encode_eip3009_call(EIP3009_BYTES_SELECTOR, w3, SAFE_PAY_TO, 30000, 3)
    txs[tx3] = {"to": "0x0000000071727de22e5e9d8baf0edac6f37da032", "input": _wrap_indirect_call("0x765e827f", inner3)}
    block_ts["0x12"] = base_ts + 120

    # 4. Unpaired direct non-facilitator USDC Transfer (no AuthorizationUsed -> MUST be excluded)
    tx4 = "0x" + "4" * 64
    t4 = _make_transfer_log(tx4, "0x13", w1, SAFE_PAY_TO, 30000)
    logs.append(t4)
    receipts[tx4] = {"status": "0x1", "blockNumber": "0x13", "logs": [t4]}
    txs[tx4] = {"to": USDC_BASE, "input": "0xa9059cbb"}
    block_ts["0x13"] = base_ts + 180

    # 5. Wrong amount (dust 1000 != 30000 -> MUST be excluded)
    tx5 = "0x" + "5" * 64
    t5 = _make_transfer_log(tx5, "0x14", w1, SAFE_PAY_TO, 1000)
    logs.append(t5)
    block_ts["0x14"] = base_ts + 240

    # 6. Wrong payTo address -> MUST be excluded
    tx6 = "0x" + "6" * 64
    t6 = _make_transfer_log(tx6, "0x15", w1, OTHER_PAY_TO, 30000)
    logs.append(t6)
    block_ts["0x15"] = base_ts + 300

    # 7. Ambiguous batch receipt: TWO 30000 Transfers from same sender with ONE AuthorizationUsed -> MUST be discarded!
    tx7 = "0x" + "7" * 64
    t7a = _make_transfer_log(tx7, "0x16", w1, SAFE_PAY_TO, 30000)
    t7b = _make_transfer_log(tx7, "0x16", w1, SAFE_PAY_TO, 30000)
    a7 = _make_auth_log(tx7, "0x16", w1, 7)
    logs.extend([t7a, t7b])
    receipts[tx7] = {"status": "0x1", "blockNumber": "0x16", "logs": [a7, t7a, t7b]}
    txs[tx7] = {"to": "0x1234567890123456789012345678901234567890", "input": "0xac9650d8"}
    block_ts["0x16"] = base_ts + 360

    # 8. Failed receipt (status 0x0 -> excluded)
    tx8 = "0x" + "8" * 64
    t8 = _make_transfer_log(tx8, "0x17", w1, SAFE_PAY_TO, 30000)
    a8 = _make_auth_log(tx8, "0x17", w1, 8)
    logs.append(t8)
    receipts[tx8] = {"status": "0x0", "blockNumber": "0x17", "logs": [a8, t8]}
    txs[tx8] = {"to": USDC_BASE, "input": _encode_eip3009_call(EIP3009_VRS_SELECTOR, w1, SAFE_PAY_TO, 30000, 8)}
    block_ts["0x17"] = base_ts + 420

    # 9. Excluded operator wallet -> excluded
    tx9 = "0x" + "9" * 64
    t9 = _make_transfer_log(tx9, "0x18", OPERATOR_WALLET, SAFE_PAY_TO, 30000)
    a9 = _make_auth_log(tx9, "0x18", OPERATOR_WALLET, 9)
    logs.append(t9)
    receipts[tx9] = {"status": "0x1", "blockNumber": "0x18", "logs": [a9, t9]}
    txs[tx9] = {"to": USDC_BASE, "input": _encode_eip3009_call(EIP3009_VRS_SELECTOR, OPERATOR_WALLET, SAFE_PAY_TO, 30000, 9)}
    block_ts["0x18"] = base_ts + 480

    # 10. Outside rolling 7-day window (8 days old -> excluded)
    tx10 = "0x" + "a" * 64
    t10 = _make_transfer_log(tx10, "0x01", w1, SAFE_PAY_TO, 30000)
    a10 = _make_auth_log(tx10, "0x01", w1, 10)
    logs.append(t10)
    receipts[tx10] = {"status": "0x1", "blockNumber": "0x01", "logs": [a10, t10]}
    txs[tx10] = {"to": USDC_BASE, "input": _encode_eip3009_call(EIP3009_VRS_SELECTOR, w1, SAFE_PAY_TO, 30000, 10)}
    block_ts["0x01"] = base_ts - 8 * 86400

    # 11. DA L632 O3: Indirect multicall with NO decodable matching inner EIP-3009 call -> ambiguous_unverified_calldata
    w4 = "0x1000000000000000000000000000000000000004"
    tx11 = "0x" + "b" * 64
    t11 = _make_transfer_log(tx11, "0x19", w4, SAFE_PAY_TO, 30000)
    a11 = _make_auth_log(tx11, "0x19", w4, 11)
    logs.append(t11)
    receipts[tx11] = {"status": "0x1", "blockNumber": "0x19", "logs": [a11, t11]}
    txs[tx11] = {"to": "0x1234567890123456789012345678901234567890", "input": "0xac9650d8" + "deadbeef" * 8}
    block_ts["0x19"] = base_ts + 490

    # 12. DA L632 O3: Batched receipt with 1 AuthorizationUsed for an unrelated transfer + 1 plain Transfer(sender -> safe_pay_to, 30000)
    w5 = "0x1000000000000000000000000000000000000005"
    tx12 = "0x" + "c" * 64
    t12_qual = _make_transfer_log(tx12, "0x1a", w5, SAFE_PAY_TO, 30000)
    t12_unrelated = _make_transfer_log(tx12, "0x1a", w5, OTHER_PAY_TO, 50000)
    a12 = _make_auth_log(tx12, "0x1a", w5, 12)
    logs.append(t12_qual)
    receipts[tx12] = {"status": "0x1", "blockNumber": "0x1a", "logs": [a12, t12_unrelated, t12_qual]}
    inner12_unrelated = _encode_eip3009_call(EIP3009_VRS_SELECTOR, w5, OTHER_PAY_TO, 50000, 12)
    txs[tx12] = {"to": "0x1234567890123456789012345678901234567890", "input": _wrap_indirect_call("0xac9650d8", inner12_unrelated)}
    block_ts["0x1a"] = base_ts + 495

    res = evaluate_settlements(
        safe_pay_to=SAFE_PAY_TO,
        logs=logs,
        receipts_by_tx=receipts,
        txs_by_hash=txs,
        block_ts_by_num=block_ts,
        excluded_wallets={OPERATOR_WALLET},
        window_days=7,
        reference_ts=base_ts + 500,
    )

    assert res["qualifying_settlements"] == 3
    assert res["distinct_external_wallets"] == 3
    assert res["path_breakdown"] == {
        "path_a_direct_vrs": 1,
        "path_b_direct_bytes": 1,
        "path_b_erc4337_handle_ops": 1,
    }
    assert res["calldata_classification_counts"] == {
        "direct_calldata_decoded": 2,
        "inner_calldata_decoded": 1,
        "ambiguous_unverified_calldata": 1,
    }
    assert res["discarded_reasons"]["no_authorization_used"] == 1
    assert res["discarded_reasons"]["wrong_amount"] == 1
    assert res["discarded_reasons"]["wrong_pay_to"] == 1
    assert res["discarded_reasons"]["ambiguous_batch_receipt"] == 2
    assert res["discarded_reasons"]["ambiguous_unverified_calldata"] == 1
    assert res["discarded_reasons"]["ambiguous_unrelated_transfer_in_receipt"] == 1
    assert res["discarded_reasons"]["failed_receipt"] == 1
    assert res["discarded_reasons"]["excluded_wallet"] == 1
    assert res["discarded_reasons"]["outside_rolling_window"] == 1
    manual_by_tx = {m["tx_hash"]: m for m in res["manual_review_txs"]}
    assert set(manual_by_tx.keys()) == {tx7, tx11, tx12}
    assert manual_by_tx[tx7]["reason"] == "ambiguous_batch_receipt"
    assert manual_by_tx[tx11]["reason"] == "ambiguous_unverified_calldata"
    assert manual_by_tx[tx12]["reason"] == "ambiguous_unrelated_transfer_in_receipt"
    assert res["demand_gate_met"] is False


def test_demand_gate_threshold_fail_below_and_pass_at_threshold():
    # Anchor at 2026-12-19 00:00:00 UTC
    day0 = 1_797_638_400

    def _build_dataset(num_wallets: int, calls_per_wallet: int, distinct_days: int):
        logs, receipts, txs, block_ts = [], {}, {}, {}
        idx = 1
        for w_i in range(num_wallets):
            wallet = "0x2" + f"{w_i + 1:039x}"
            for c_i in range(calls_per_wallet):
                day_offset = c_i % distinct_days
                ts = day0 + day_offset * 86400 + c_i * 60
                tx_hash = "0x" + f"{idx:064x}"
                blk_hex = hex(1000 + idx)
                tlog = _make_transfer_log(tx_hash, blk_hex, wallet, SAFE_PAY_TO, 30000)
                alog = _make_auth_log(tx_hash, blk_hex, wallet, idx)
                logs.append(tlog)
                receipts[tx_hash] = {"status": "0x1", "blockNumber": blk_hex, "logs": [alog, tlog]}
                sel = EIP3009_VRS_SELECTOR if idx % 2 == 0 else EIP3009_BYTES_SELECTOR
                txs[tx_hash] = {"to": USDC_BASE, "input": _encode_eip3009_call(sel, wallet, SAFE_PAY_TO, 30000, idx)}
                block_ts[blk_hex] = ts
                idx += 1
        return evaluate_settlements(
            safe_pay_to=SAFE_PAY_TO,
            logs=logs,
            receipts_by_tx=receipts,
            txs_by_hash=txs,
            block_ts_by_num=block_ts,
            window_days=7,
            reference_ts=day0 + 5 * 86400,
        )

    # FAIL: 9 wallets x 12 calls = 108 settlements (>= 100), but only 9 wallets with 3+ days (< 10)
    res_fail_wallets = _build_dataset(num_wallets=9, calls_per_wallet=12, distinct_days=3)
    assert res_fail_wallets["qualifying_settlements"] == 108
    assert res_fail_wallets["wallets_with_3plus_distinct_days"] == 9
    assert res_fail_wallets["demand_gate_met"] is False

    # FAIL: 10 wallets x 9 calls = 90 settlements (< 100), even with 10 wallets x 3 days
    res_fail_count = _build_dataset(num_wallets=10, calls_per_wallet=9, distinct_days=3)
    assert res_fail_count["qualifying_settlements"] == 90
    assert res_fail_count["wallets_with_3plus_distinct_days"] == 10
    assert res_fail_count["demand_gate_met"] is False

    # FAIL: 10 wallets x 10 calls = 100 settlements, but only 2 distinct UTC days (< 3)
    res_fail_days = _build_dataset(num_wallets=10, calls_per_wallet=10, distinct_days=2)
    assert res_fail_days["qualifying_settlements"] == 100
    assert res_fail_days["wallets_with_3plus_distinct_days"] == 0
    assert res_fail_days["demand_gate_met"] is False

    # PASS: 10 wallets x 10 calls = 100 settlements across 3 distinct UTC days within 7-day rolling window
    res_pass = _build_dataset(num_wallets=10, calls_per_wallet=10, distinct_days=3)
    assert res_pass["qualifying_settlements"] == 100
    assert res_pass["distinct_external_wallets"] == 10
    assert res_pass["wallets_with_3plus_distinct_days"] == 10
    assert res_pass["demand_gate_met"] is True
