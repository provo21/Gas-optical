#!/usr/bin/env python3
"""Demand gate query for /v1/token-security (L597, L599, L600, DA L617/L632, XTRS G4-7/G4-8).

Counts qualifying Base USDC settlements to the new Safe payTo address:
- Rejects legacy gas oracle payTo (0x398e...64cc), zero address, and Base USDC contract.
- Requires exact 30000 atomic units ($0.03 USDC) and receipt status == 0x1.
- Strict one-to-one Transfer <-> AuthorizationUsed(authorizer==sender) pairing per receipt:
  - A receipt qualifies for a sender ONLY when there is:
    (a) exactly 1 qualifying Transfer(sender -> safe_pay_to, 30000),
    (b) exactly 1 total USDC Transfer from that sender in the receipt (blocks batched
        unrelated-transfer + plain-transfer spoofing per DA L632 O3), AND
    (c) exactly 1 AuthorizationUsed(authorizer=sender, nonce) in that receipt.
  - Receipts with multiple transfers, unrelated sender transfers, or multiple
    AuthorizationUsed logs are DISCARDED and recorded in manual_review_txs.
- Calldata decoding & classification (DA L632 O3):
  - Direct USDC EIP-3009 calls (0xe3ee160e v/r/s and 0xcf092995 bytes): ABI-decodes
    (from, to, value, validAfter, validBefore, nonce) and verifies exact match
    ('direct_calldata_decoded').
  - Indirect calls (ERC-4337 handleOps, multicall, router): decodes inner embedded
    EIP-3009 calls and verifies exact match ('inner_calldata_decoded').
  - Any receipt whose calldata cannot be decoded to a matching EIP-3009 call is
    classified 'ambiguous_unverified_calldata', DISCARDED, and logged in manual_review_txs.
- Enforces rolling 7-day window (default) and optional Safe creation timestamp bound.
- Gate threshold: >= 100 settlements AND >= 10 distinct external wallets with >= 3 calls
  on different UTC days within the rolling window.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
import sys
from pathlib import Path
from typing import Any

import httpx

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from token_security_config import (
    GAS_ORACLE_LEGACY_PAY_TO,
    USDC_BASE_ADDRESS,
    ZERO_ADDRESS,
)

USDC_BASE = USDC_BASE_ADDRESS.lower()
TRANSFER_TOPIC0 = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
AUTH_USED_TOPIC0 = "0x98de503528ee59b575ef0c0a2576a82497bfc029a5685b209e9ec333479b10a5"
EXPECTED_AMOUNT = 30000

EIP3009_VRS_SELECTOR = "0xe3ee160e"
EIP3009_BYTES_SELECTOR = "0xcf092995"
EIP3009_SELECTORS = (EIP3009_VRS_SELECTOR, EIP3009_BYTES_SELECTOR)
ERC4337_HANDLE_OPS_SELECTORS = ("0x1fad948c", "0x765e827f")
MULTICALL_SELECTORS = ("0xac9650d8", "0x252dba42", "0x82ad56cb", "0x5ae401dc")


def _validate_safe_pay_to(safe_pay_to: str) -> str:
    norm = (safe_pay_to or "").strip().lower()
    if not norm.startswith("0x") or len(norm) != 42:
        raise ValueError(f"Invalid safe_pay_to address: {safe_pay_to!r}")
    int(norm[2:], 16)
    if norm == ZERO_ADDRESS:
        raise ValueError("safe_pay_to cannot be the zero address")
    if norm == GAS_ORACLE_LEGACY_PAY_TO.lower():
        raise ValueError("safe_pay_to cannot be the legacy gas oracle payTo (0x398e...64cc)")
    if norm == USDC_BASE:
        raise ValueError("safe_pay_to cannot be the Base USDC contract address")
    return norm


def _hex_to_bytes(data: str | None) -> bytes:
    if not data or not isinstance(data, str):
        return b""
    s = data.strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    if not s or len(s) % 2 != 0:
        return b""
    try:
        return bytes.fromhex(s)
    except ValueError:
        return b""


def decode_eip3009_call(raw: bytes) -> dict[str, Any] | None:
    """Decode ABI head of EIP-3009 transferWithAuthorization (0xe3ee160e or 0xcf092995)."""
    if len(raw) < 4 + 192:
        return None
    selector = "0x" + raw[:4].hex()
    if selector not in EIP3009_SELECTORS:
        return None
    word_from = raw[4:36]
    word_to = raw[36:68]
    if word_from[:12] != b"\x00" * 12 or word_to[:12] != b"\x00" * 12:
        return None
    return {
        "selector": selector,
        "from": "0x" + word_from[12:].hex(),
        "to": "0x" + word_to[12:].hex(),
        "value": int.from_bytes(raw[68:100], "big"),
        "valid_after": int.from_bytes(raw[100:132], "big"),
        "valid_before": int.from_bytes(raw[132:164], "big"),
        "nonce": "0x" + raw[164:196].hex(),
    }


def extract_inner_eip3009_calls(raw: bytes) -> list[dict[str, Any]]:
    """Scan indirect calldata (ERC-4337 handleOps / multicall / router) for embedded EIP-3009 calls."""
    if len(raw) < 4 + 192:
        return []
    found: list[dict[str, Any]] = []
    for sel_hex in EIP3009_SELECTORS:
        needle = bytes.fromhex(sel_hex[2:])
        start = 4  # skip outer function selector
        while True:
            idx = raw.find(needle, start)
            if idx == -1 or idx + 196 > len(raw):
                break
            decoded = decode_eip3009_call(raw[idx : idx + 196])
            if decoded is not None:
                found.append(decoded)
            start = idx + 1
    return found


def classify_and_verify_calldata(
    tx: dict[str, Any],
    *,
    sender: str,
    safe_pay_to: str,
    expected_amount: int,
    nonce: str,
) -> tuple[str, str, bool]:
    """Return (path_kind, calldata_classification, verified)."""
    to_addr = (tx.get("to") or "").lower()
    raw = _hex_to_bytes(tx.get("input"))
    outer_sel = ("0x" + raw[:4].hex()) if len(raw) >= 4 else ""

    if to_addr == USDC_BASE and outer_sel in EIP3009_SELECTORS:
        path_kind = "path_a_direct_vrs" if outer_sel == EIP3009_VRS_SELECTOR else "path_b_direct_bytes"
        decoded = decode_eip3009_call(raw)
        if (
            decoded is not None
            and decoded["from"] == sender
            and decoded["to"] == safe_pay_to
            and decoded["value"] == expected_amount
            and decoded["nonce"] == nonce
        ):
            return path_kind, "direct_calldata_decoded", True
        return path_kind, "ambiguous_unverified_calldata", False

    if outer_sel in ERC4337_HANDLE_OPS_SELECTORS:
        path_kind = "path_b_erc4337_handle_ops"
    elif outer_sel in MULTICALL_SELECTORS:
        path_kind = "path_b_multicall"
    else:
        path_kind = "path_b_indirect_erc4337_or_router"

    inner_calls = extract_inner_eip3009_calls(raw)
    matches = [
        c
        for c in inner_calls
        if c["from"] == sender
        and c["to"] == safe_pay_to
        and c["value"] == expected_amount
        and c["nonce"] == nonce
    ]
    if len(matches) == 1:
        return path_kind, "inner_calldata_decoded", True
    return path_kind, "ambiguous_unverified_calldata", False


def evaluate_settlements(
    *,
    safe_pay_to: str,
    logs: list[dict[str, Any]],
    receipts_by_tx: dict[str, dict[str, Any]],
    txs_by_hash: dict[str, dict[str, Any]],
    block_ts_by_num: dict[str, int],
    excluded_wallets: set[str] | None = None,
    window_days: int = 7,
    reference_ts: int | None = None,
    safe_created_ts: int | None = None,
) -> dict[str, Any]:
    """Pure, deterministic demand-gate evaluator (used by both live RPC and --dry-run tests)."""
    safe_norm = _validate_safe_pay_to(safe_pay_to)
    excluded = {w.strip().lower() for w in (excluded_wallets or set()) if w.strip()}

    discarded_reasons: Counter[str] = Counter()
    manual_review_txs: list[dict[str, Any]] = []
    path_counts: Counter[str] = Counter()
    calldata_counts: Counter[str] = Counter()

    # Determine rolling window cutoff
    if reference_ts is None:
        all_ts = [ts for ts in block_ts_by_num.values() if isinstance(ts, int) and ts > 0]
        reference_ts = max(all_ts) if all_ts else 0
    window_start_ts = (reference_ts - window_days * 86400) if (window_days and reference_ts > 0) else 0

    # Group candidate USDC Transfer logs by transactionHash so pairing is strictly per-receipt
    logs_by_tx: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for log in logs:
        if (log.get("address") or "").lower() != USDC_BASE:
            discarded_reasons["non_usdc_log"] += 1
            continue
        topics = log.get("topics") or []
        if len(topics) < 3 or topics[0].lower() != TRANSFER_TOPIC0:
            discarded_reasons["non_transfer_log"] += 1
            continue
        to_addr = "0x" + topics[2][-40:].lower()
        if to_addr != safe_norm:
            discarded_reasons["wrong_pay_to"] += 1
            continue
        amount = int(log.get("data", "0x0"), 16)
        if amount != EXPECTED_AMOUNT:
            discarded_reasons["wrong_amount"] += 1
            continue
        logs_by_tx[log["transactionHash"]].append(log)

    qualifying: list[dict[str, Any]] = []
    wallet_days: dict[str, set[str]] = defaultdict(set)

    for tx_hash, tx_transfers in logs_by_tx.items():
        rcpt = receipts_by_tx.get(tx_hash) or {}
        if rcpt.get("status") != "0x1":
            discarded_reasons["failed_receipt"] += len(tx_transfers)
            continue

        blk_hex = tx_transfers[0].get("blockNumber") or rcpt.get("blockNumber") or "0x0"
        ts = block_ts_by_num.get(blk_hex, 0)
        if safe_created_ts is not None and ts < safe_created_ts:
            discarded_reasons["before_safe_creation"] += len(tx_transfers)
            continue
        if window_start_ts > 0 and ts < window_start_ts:
            discarded_reasons["outside_rolling_window"] += len(tx_transfers)
            continue

        # Collect ALL AuthorizationUsed and ALL USDC Transfer logs in this receipt
        auth_by_authorizer: dict[str, list[dict[str, Any]]] = defaultdict(list)
        all_usdc_transfers_by_sender: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for rl in (rcpt.get("logs") or []):
            if (rl.get("address") or "").lower() != USDC_BASE:
                continue
            rtopics = rl.get("topics") or []
            if len(rtopics) < 3:
                continue
            t0 = rtopics[0].lower()
            if t0 == AUTH_USED_TOPIC0:
                authorizer = "0x" + rtopics[1][-40:].lower()
                auth_by_authorizer[authorizer].append(rl)
            elif t0 == TRANSFER_TOPIC0:
                t_sender = "0x" + rtopics[1][-40:].lower()
                all_usdc_transfers_by_sender[t_sender].append(rl)

        # Group qualifying transfers in this receipt by sender
        transfers_by_sender: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for tlog in tx_transfers:
            sender = "0x" + tlog["topics"][1][-40:].lower()
            transfers_by_sender[sender].append(tlog)

        tx = txs_by_hash.get(tx_hash) or {}
        day = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")

        for sender, sender_transfers in transfers_by_sender.items():
            if sender in excluded:
                discarded_reasons["excluded_wallet"] += len(sender_transfers)
                continue
            sender_auths = auth_by_authorizer.get(sender) or []
            if not sender_auths:
                discarded_reasons["no_authorization_used"] += len(sender_transfers)
                continue
            total_sender_transfers = len(all_usdc_transfers_by_sender.get(sender) or [])
            # STRICT 1-to-1 pairing: must have exactly 1 qualifying Transfer,
            # exactly 1 total USDC Transfer from sender in the receipt, and
            # exactly 1 AuthorizationUsed for this sender in this receipt.
            if len(sender_transfers) != 1 or len(sender_auths) != 1 or total_sender_transfers != 1:
                reason = (
                    "ambiguous_unrelated_transfer_in_receipt"
                    if (len(sender_transfers) == 1 and len(sender_auths) == 1 and total_sender_transfers != 1)
                    else "ambiguous_batch_receipt"
                )
                discarded_reasons[reason] += len(sender_transfers)
                manual_review_txs.append({
                    "tx_hash": tx_hash,
                    "sender": sender,
                    "qualifying_transfers": len(sender_transfers),
                    "total_sender_usdc_transfers": total_sender_transfers,
                    "authorization_used_logs": len(sender_auths),
                    "reason": reason,
                })
                continue

            nonce = sender_auths[0]["topics"][2].lower()
            path_kind, calldata_class, calldata_ok = classify_and_verify_calldata(
                tx,
                sender=sender,
                safe_pay_to=safe_norm,
                expected_amount=EXPECTED_AMOUNT,
                nonce=nonce,
            )
            calldata_counts[calldata_class] += 1
            if not calldata_ok:
                discarded_reasons["ambiguous_unverified_calldata"] += 1
                manual_review_txs.append({
                    "tx_hash": tx_hash,
                    "sender": sender,
                    "nonce": nonce,
                    "path": path_kind,
                    "calldata_classification": calldata_class,
                    "reason": "ambiguous_unverified_calldata",
                })
                continue

            path_counts[path_kind] += 1
            wallet_days[sender].add(day)
            qualifying.append({
                "tx_hash": tx_hash,
                "payer": sender,
                "nonce": nonce,
                "day_utc": day,
                "timestamp": ts,
                "path": path_kind,
                "calldata_classification": calldata_class,
            })

    wallets_with_3_days = [w for w, days in wallet_days.items() if len(days) >= 3]
    gate_met = len(qualifying) >= 100 and len(wallets_with_3_days) >= 10
    return {
        "safe_pay_to": safe_norm,
        "window_days": window_days,
        "window_start_ts": window_start_ts,
        "reference_ts": reference_ts,
        "qualifying_settlements": len(qualifying),
        "distinct_external_wallets": len(wallet_days),
        "wallets_with_3plus_distinct_days": len(wallets_with_3_days),
        "path_breakdown": dict(path_counts),
        "calldata_classification_counts": dict(calldata_counts),
        "discarded_reasons": dict(discarded_reasons),
        "manual_review_txs": manual_review_txs,
        "demand_gate_met": gate_met,
        "note": "Step-up to $0.05 still requires owner's explicit go-ahead even if demand_gate_met is true.",
    }


def rpc(client: httpx.Client, url: str, method: str, params: list[Any]) -> Any:
    resp = client.post(url, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, timeout=15.0)
    resp.raise_for_status()
    data = resp.json()
    if "error" in data:
        raise RuntimeError(f"RPC error on {method}: {data['error']}")
    return data.get("result")


def evaluate_demand_gate(
    *,
    safe_pay_to: str,
    rpc_url: str,
    from_block: int,
    to_block: int,
    excluded_wallets: set[str],
    window_days: int = 7,
    safe_created_ts: int | None = None,
) -> dict[str, Any]:
    safe_norm = _validate_safe_pay_to(safe_pay_to)
    safe_topic = "0x" + safe_norm.replace("0x", "").rjust(64, "0")

    with httpx.Client() as client:
        logs = rpc(
            client,
            rpc_url,
            "eth_getLogs",
            [{
                "address": USDC_BASE,
                "fromBlock": hex(from_block),
                "toBlock": hex(to_block),
                "topics": [TRANSFER_TOPIC0, None, safe_topic],
            }],
        ) or []

        receipts_by_tx: dict[str, dict[str, Any]] = {}
        txs_by_hash: dict[str, dict[str, Any]] = {}
        block_ts_by_num: dict[str, int] = {}

        for log in logs:
            if int(log.get("data", "0x0"), 16) != EXPECTED_AMOUNT:
                continue
            tx_hash = log["transactionHash"]
            if tx_hash not in receipts_by_tx:
                receipts_by_tx[tx_hash] = rpc(client, rpc_url, "eth_getTransactionReceipt", [tx_hash]) or {}
            if tx_hash not in txs_by_hash:
                txs_by_hash[tx_hash] = rpc(client, rpc_url, "eth_getTransactionByHash", [tx_hash]) or {}
            blk_hex = log["blockNumber"]
            if blk_hex not in block_ts_by_num:
                blk = rpc(client, rpc_url, "eth_getBlockByNumber", [blk_hex, False]) or {}
                block_ts_by_num[blk_hex] = int(blk.get("timestamp", "0x0"), 16)

        latest_blk = rpc(client, rpc_url, "eth_getBlockByNumber", [hex(to_block), False]) or {}
        ref_ts = int(latest_blk.get("timestamp", "0x0"), 16)

    result = evaluate_settlements(
        safe_pay_to=safe_norm,
        logs=logs,
        receipts_by_tx=receipts_by_tx,
        txs_by_hash=txs_by_hash,
        block_ts_by_num=block_ts_by_num,
        excluded_wallets=excluded_wallets,
        window_days=window_days,
        reference_ts=ref_ts,
        safe_created_ts=safe_created_ts,
    )
    result["from_block"] = from_block
    result["to_block"] = to_block
    return result


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--safe-pay-to", required=True)
    ap.add_argument("--rpc-url", default="https://mainnet.base.org")
    ap.add_argument("--from-block", type=int, default=0)
    ap.add_argument("--to-block", type=int, default=0)
    ap.add_argument("--exclude-wallets", default="")
    ap.add_argument("--window-days", type=int, default=7)
    ap.add_argument("--safe-created-ts", type=int, default=None)
    ap.add_argument("--dry-run-fixture", default="", help="Path to JSON fixture for zero-spend local simulation")
    args = ap.parse_args()
    excluded = {w.strip().lower() for w in args.exclude_wallets.split(",") if w.strip()}

    if args.dry_run_fixture:
        fx = json.loads(Path(args.dry_run_fixture).read_text(encoding="utf-8"))
        res = evaluate_settlements(
            safe_pay_to=args.safe_pay_to,
            logs=fx.get("logs", []),
            receipts_by_tx=fx.get("receipts_by_tx", {}),
            txs_by_hash=fx.get("txs_by_hash", {}),
            block_ts_by_num=fx.get("block_ts_by_num", {}),
            excluded_wallets=excluded,
            window_days=args.window_days,
            reference_ts=fx.get("reference_ts"),
            safe_created_ts=args.safe_created_ts,
        )
    else:
        res = evaluate_demand_gate(
            safe_pay_to=args.safe_pay_to,
            rpc_url=args.rpc_url,
            from_block=args.from_block,
            to_block=args.to_block,
            excluded_wallets=excluded,
            window_days=args.window_days,
            safe_created_ts=args.safe_created_ts,
        )
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
