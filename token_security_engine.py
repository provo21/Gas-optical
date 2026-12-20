"""Deterministic token security analyzer for Base mainnet (/v1/token-security).

Implements L582 schema, L591 grade labels (CLEAR/WATCH/RISK/TOXIC), 60-second cache,
on-chain evidence[] with BaseScan links, deterministic verdict_hash, and inert
routing directives behind RECOMMENDED_ACTION_ENABLED = False (L595).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from datetime import datetime, timezone
from typing import Any

import httpx
from eth_utils import to_checksum_address

from token_security_config import (
    ADDRESS_RE,
    BASE_CHAIN_ID,
    BASE_RPC_URL,
    GOPLUS_BASE_URL,
    METHODOLOGY_VERSION,
    RECOMMENDED_ACTION_ENABLED,
    TOKEN_SECURITY_CACHE_TTL_SECONDS,
    TOKEN_SECURITY_HTTP_TIMEOUT_SECONDS,
    TOKEN_SECURITY_MAX_CONCURRENCY,
)

# Severity weights & precedence (L582, L591)
REASON_CATALOGUE: dict[str, dict[str, Any]] = {
    "HONEYPOT_SELL_REVERT": {"severity": "critical", "category": "tradability", "weight": 90, "description": "Simulated sell reverted or GoPlus flagged honeypot."},
    "HONEYPOT_BUY_REVERT": {"severity": "critical", "category": "tradability", "weight": 90, "description": "Token cannot be bought."},
    "SELFDESTRUCT_PRESENT": {"severity": "critical", "category": "contract", "weight": 85, "description": "Contract bytecode/source contains selfdestruct capability."},
    "HIDDEN_OWNER": {"severity": "high", "category": "privileges", "weight": 35, "description": "Contract has a hidden owner capable of privileged calls."},
    "UNRENOUNCED_MINT_ROLE": {"severity": "high", "category": "privileges", "weight": 30, "description": "Mint function is active and callable by a privileged address."},
    "OWNER_CAN_PAUSE": {"severity": "high", "category": "privileges", "weight": 25, "description": "Owner can pause or freeze token transfers."},
    "BLACKLIST_FUNCTION": {"severity": "high", "category": "privileges", "weight": 25, "description": "Contract includes an address blacklist function."},
    "SELL_TAX_HIGH": {"severity": "high", "category": "taxes", "weight": 30, "description": "Sell tax >= 10%."},
    "BUY_TAX_HIGH": {"severity": "high", "category": "taxes", "weight": 25, "description": "Buy tax >= 10%."},
    "TAX_MUTABLE_ABOVE_10PCT": {"severity": "high", "category": "taxes", "weight": 25, "description": "Owner can modify transfer taxes arbitrarily."},
    "PROXY_UPGRADEABLE_EOA": {"severity": "high", "category": "upgradeability", "weight": 30, "description": "Upgradeable proxy controlled by an EOA."},
    "PROXY_UPGRADEABLE_MULTISIG": {"severity": "medium", "category": "upgradeability", "weight": 15, "description": "Upgradeable proxy controlled by a contract/multisig."},
    "OWNER_NOT_RENOUNCED": {"severity": "medium", "category": "privileges", "weight": 15, "description": "Ownership has not been renounced to the zero/dead address."},
    "TRANSFER_COOLDOWN_OR_MAX_TX": {"severity": "medium", "category": "tradability", "weight": 15, "description": "Transfer cooldown or anti-whale max-tx restriction is enabled."},
    "LP_UNLOCKED": {"severity": "medium", "category": "liquidity", "weight": 20, "description": "Majority of LP tokens are unlocked."},
    "LP_LOCK_SHORT": {"severity": "low", "category": "liquidity", "weight": 10, "description": "LP lock duration is short."},
    "HOLDER_CONCENTRATION_HIGH": {"severity": "medium", "category": "distribution", "weight": 15, "description": "Top non-LP holder concentration is high (>= 30%)."},
    "CREATOR_HOLDS_HIGH_SHARE": {"severity": "medium", "category": "distribution", "weight": 15, "description": "Token creator holds >= 10% of supply."},
    "UNVERIFIED_SOURCE": {"severity": "medium", "category": "transparency", "weight": 15, "description": "Contract source code is not verified on explorer."},
    "LOW_LIQUIDITY": {"severity": "medium", "category": "liquidity", "weight": 15, "description": "Observed DEX liquidity is below $10,000."},
    "CHECKS_INCOMPLETE": {"severity": "info", "category": "meta", "weight": 0, "description": "One or more optional checks did not complete."},
}

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
ZERO_OR_DEAD = {
    "0x0000000000000000000000000000000000000000",
    "0x000000000000000000000000000000000000dead",
}


class TokenNotContractError(Exception):
    """404: No contract bytecode at address (uncharged)."""


class TokenNotERC20Error(Exception):
    """422: Contract does not appear to be an ERC-20 token (uncharged)."""


class ChecksUnavailableError(Exception):
    """503: Required security checks failed (UNKNOWN verdict, uncharged)."""


def compute_recommended_action(grade: str | None) -> dict[str, str] | None:
    """Inert routing directive mapping (L591 / L595).

    Ships in the codebase behind RECOMMENDED_ACTION_ENABLED = False.
    Never emitted or advertised while the flag is OFF.
    """
    if not RECOMMENDED_ACTION_ENABLED or grade is None:
        return None
    mapping = {
        "CLEAR": {"code": "ROUTE_SAFE_POOL", "description": "No high/critical risk flags observed."},
        "WATCH": {"code": "TRADE_WITH_CAP", "description": "Moderate risk flags observed; cap size."},
        "RISK": {"code": "HOLD_MANUAL_REVIEW", "description": "High-severity flags observed; manual review required."},
        "TOXIC": {"code": "BLOCK_DO_NOT_TRADE", "description": "Critical risk flags observed; do not trade."},
    }
    return mapping.get(grade)


def score_and_grade(reason_codes: list[dict[str, Any]]) -> tuple[int, str, str]:
    """Deterministic scoring and grade mapping per L591.

    Precedence:
    - Any critical code -> TOXIC (DANGER), score >= 85
    - Any high code -> at least RISK (DANGER), score >= 60
    - Score bands: 0-24 CLEAR/SAFE, 25-59 WATCH/CAUTION, 60-84 RISK/DANGER, 85-100 TOXIC/DANGER
    """
    raw_score = 0
    max_sev = "info"
    seen: set[str] = set()
    for rc in reason_codes:
        code = rc["code"]
        if code in seen:
            continue
        seen.add(code)
        meta = REASON_CATALOGUE.get(code, {"severity": rc.get("severity", "info"), "weight": 0})
        raw_score += int(meta["weight"])
        sev = rc.get("severity", meta["severity"])
        if SEVERITY_ORDER.get(sev, 0) > SEVERITY_ORDER.get(max_sev, 0):
            max_sev = sev

    score = min(100, max(0, raw_score))
    if max_sev == "critical" or score >= 85:
        score = max(score, 85)
        return score, "TOXIC", "DANGER"
    if max_sev == "high" or score >= 60:
        score = max(score, 60)
        return score, "RISK", "DANGER"
    if score >= 25:
        return score, "WATCH", "CAUTION"
    return score, "CLEAR", "SAFE"


def compute_verdict_hash(
    *,
    schema_version: str,
    chain_id: int,
    token_address_lower: str,
    block_number: int,
    grade: str,
    verdict: str,
    risk_score: int,
    reason_codes: list[dict[str, Any]],
    recommended_action_code: str | None = None,
) -> str:
    payload: dict[str, Any] = {
        "schema_version": schema_version,
        "chain_id": chain_id,
        "token_address": token_address_lower,
        "block_number": block_number,
        "grade": grade,
        "verdict": verdict,
        "risk_score": risk_score,
        "reason_codes": sorted(rc["code"] for rc in reason_codes),
        "methodology_version": METHODOLOGY_VERSION,
    }
    if RECOMMENDED_ACTION_ENABLED and recommended_action_code is not None:
        payload["recommended_action_code"] = recommended_action_code
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "0x" + hashlib.sha256(canonical).hexdigest()


def _decode_abi_string(hex_data: str) -> str | None:
    if not hex_data or hex_data == "0x":
        return None
    raw = bytes.fromhex(hex_data[2:])
    if len(raw) == 32:
        return raw.rstrip(b"\x00").decode("utf-8", errors="ignore").strip() or None
    if len(raw) >= 64:
        offset = int.from_bytes(raw[0:32], "big")
        if offset + 32 <= len(raw):
            length = int.from_bytes(raw[offset : offset + 32], "big")
            end = min(len(raw), offset + 32 + length)
            return raw[offset + 32 : end].decode("utf-8", errors="ignore").strip() or None
    return None


def _decode_uint(hex_data: str) -> int | None:
    if not hex_data or hex_data == "0x":
        return None
    raw = bytes.fromhex(hex_data[2:])
    if len(raw) < 32:
        return None
    return int.from_bytes(raw[-32:], "big")


def _decode_address(hex_data: str) -> str | None:
    if not hex_data or hex_data == "0x":
        return None
    raw = bytes.fromhex(hex_data[2:])
    if len(raw) < 32:
        return None
    return "0x" + raw[-20:].hex()


def _safe_float(val: Any) -> float:
    try:
        return float(val or 0)
    except (TypeError, ValueError):
        return 0.0


class TokenSecurityAnalyzer:
    """Isolated analyzer with its own 60s token cache and concurrency semaphore."""

    def __init__(
        self,
        *,
        rpc_url: str = BASE_RPC_URL,
        goplus_url: str = GOPLUS_BASE_URL,
        cache_ttl: int = TOKEN_SECURITY_CACHE_TTL_SECONDS,
        max_concurrency: int = TOKEN_SECURITY_MAX_CONCURRENCY,
        timeout: float = TOKEN_SECURITY_HTTP_TIMEOUT_SECONDS,
    ) -> None:
        self.rpc_url = rpc_url
        self.goplus_url = goplus_url
        self.cache_ttl = cache_ttl
        self.timeout = timeout
        self._sem = asyncio.Semaphore(max_concurrency)
        self._cache: dict[str, tuple[dict[str, Any], float]] = {}

    def get_cached(self, address_lower: str) -> dict[str, Any] | None:
        entry = self._cache.get(address_lower)
        if entry is None:
            return None
        value, expires_at = entry
        if time.time() >= expires_at:
            self._cache.pop(address_lower, None)
            return None
        copy = json.loads(json.dumps(value))
        copy["freshness"]["from_cache"] = True
        return copy

    def put_cached(self, address_lower: str, report: dict[str, Any]) -> None:
        self._cache[address_lower] = (json.loads(json.dumps(report)), time.time() + self.cache_ttl)

    async def _rpc_call(self, client: httpx.AsyncClient, method: str, params: list[Any]) -> Any:
        resp = await client.post(
            self.rpc_url,
            json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
            timeout=self.timeout,
        )
        resp.raise_for_status()
        data = resp.json()
        if "error" in data and data["error"]:
            return None
        return data.get("result")

    async def _fetch_goplus(self, client: httpx.AsyncClient, address_lower: str) -> dict[str, Any] | None:
        resp = await client.get(
            self.goplus_url,
            params={"contract_addresses": address_lower},
            timeout=self.timeout,
        )
        resp.raise_for_status()
        body = resp.json()
        result = body.get("result") or {}
        return result.get(address_lower) or result.get(to_checksum_address(address_lower))

    async def analyze(self, address: str, *, public_url: str) -> dict[str, Any]:
        if not ADDRESS_RE.match(address):
            raise ValueError("Invalid Ethereum address")
        addr_lower = address.lower()
        cached = self.get_cached(addr_lower)
        if cached is not None:
            return cached

        checksum_addr = to_checksum_address(addr_lower)
        checks: list[dict[str, Any]] = []
        reason_codes: list[dict[str, Any]] = []
        evidence: list[dict[str, Any]] = []

        async with self._sem:
            async with httpx.AsyncClient() as client:
                # 1. Required on-chain RPC checks: blockNumber + getCode
                try:
                    block_hex, code = await asyncio.gather(
                        self._rpc_call(client, "eth_blockNumber", []),
                        self._rpc_call(client, "eth_getCode", [checksum_addr, "latest"]),
                    )
                except Exception as exc:
                    raise ChecksUnavailableError(f"Base RPC unavailable: {exc}") from exc

                if not block_hex or code is None:
                    raise ChecksUnavailableError("Base RPC returned empty response")

                block_number = int(block_hex, 16)
                if code in ("0x", "0x0", ""):
                    raise TokenNotContractError(f"No contract code at {checksum_addr}")
                checks.append({"name": "contract_code", "status": "completed", "rpc_calls": 2})

                # 2. ERC-20 metadata + owner() via eth_call
                try:
                    name_hex, sym_hex, dec_hex, supply_hex, owner_hex = await asyncio.gather(
                        self._rpc_call(client, "eth_call", [{"to": checksum_addr, "data": "0x06fdde03"}, "latest"]),
                        self._rpc_call(client, "eth_call", [{"to": checksum_addr, "data": "0x95d89b41"}, "latest"]),
                        self._rpc_call(client, "eth_call", [{"to": checksum_addr, "data": "0x313ce567"}, "latest"]),
                        self._rpc_call(client, "eth_call", [{"to": checksum_addr, "data": "0x18160ddd"}, "latest"]),
                        self._rpc_call(client, "eth_call", [{"to": checksum_addr, "data": "0x8da5cb5b"}, "latest"]),
                    )
                except Exception as exc:
                    raise ChecksUnavailableError(f"Base RPC metadata call failed: {exc}") from exc
                token_decimals = _decode_uint(dec_hex)
                total_supply = _decode_uint(supply_hex)
                token_name = _decode_abi_string(name_hex)
                token_symbol = _decode_abi_string(sym_hex)
                owner_addr = _decode_address(owner_hex)

                if token_decimals is None and total_supply is None:
                    raise TokenNotERC20Error(f"Contract {checksum_addr} does not expose ERC-20 decimals()/totalSupply()")
                checks.append({"name": "erc20_metadata", "status": "completed", "rpc_calls": 5})

                # 3. GoPlus security check (required for honeypot/tax/privilege coverage)
                goplus: dict[str, Any] | None = None
                try:
                    goplus = await self._fetch_goplus(client, addr_lower)
                    if goplus is None:
                        checks.append({"name": "goplus_security", "status": "failed", "error": "empty_result"})
                    else:
                        checks.append({"name": "goplus_security", "status": "completed"})
                except Exception as exc:
                    checks.append({"name": "goplus_security", "status": "failed", "error": str(exc)[:120]})

        if goplus is None:
            raise ChecksUnavailableError("Required security provider (GoPlus) returned no data")

        basescan_read = f"https://basescan.org/address/{checksum_addr}#readContract"
        basescan_code = f"https://basescan.org/address/{checksum_addr}#code"

        def add_flag(code_key: str, message: str, ev: dict[str, Any]) -> None:
            meta = REASON_CATALOGUE[code_key]
            reason_codes.append({
                "code": code_key,
                "severity": meta["severity"],
                "category": meta["category"],
                "message": message,
            })
            evidence.append({"reason_code": code_key, "block_number": block_number, **ev})

        # Evaluate GoPlus + on-chain signals deterministically
        if goplus.get("is_honeypot") == "1" or goplus.get("cannot_sell_all") == "1":
            add_flag(
                "HONEYPOT_SELL_REVERT",
                "Token flagged as honeypot or cannot sell all balance.",
                {"kind": "simulation", "contract": checksum_addr, "function": "swap/sell simulation", "result": "honeypot_or_cannot_sell_all", "url": basescan_read},
            )
        if goplus.get("cannot_buy") == "1":
            add_flag(
                "HONEYPOT_BUY_REVERT",
                "Token cannot be bought on DEX.",
                {"kind": "simulation", "contract": checksum_addr, "function": "buy simulation", "result": "cannot_buy", "url": basescan_read},
            )
        if goplus.get("selfdestruct") == "1":
            add_flag(
                "SELFDESTRUCT_PRESENT",
                "Contract contains selfdestruct capability.",
                {"kind": "contract", "contract": checksum_addr, "function": "SELFDESTRUCT", "url": basescan_code},
            )
        if goplus.get("hidden_owner") == "1":
            add_flag(
                "HIDDEN_OWNER",
                "Hidden owner privilege detected.",
                {"kind": "privileges", "contract": checksum_addr, "function": "owner()", "selector": "0x8da5cb5b", "url": basescan_read},
            )
        if goplus.get("is_mintable") == "1":
            add_flag(
                "UNRENOUNCED_MINT_ROLE",
                "Token supply is mintable by a privileged role.",
                {"kind": "function", "contract": checksum_addr, "function": "mint(address,uint256)", "selector": "0x40c10f19", "url": basescan_read},
            )
        if goplus.get("transfer_pausable") == "1":
            add_flag(
                "OWNER_CAN_PAUSE",
                "Transfers can be paused by a privileged address.",
                {"kind": "function", "contract": checksum_addr, "function": "pause()", "selector": "0x8456cb59", "url": basescan_read},
            )
        if goplus.get("is_blacklisted") == "1":
            add_flag(
                "BLACKLIST_FUNCTION",
                "Contract includes address blacklist capability.",
                {"kind": "function", "contract": checksum_addr, "function": "blacklist", "url": basescan_read},
            )

        buy_tax = _safe_float(goplus.get("buy_tax")) * 100.0
        sell_tax = _safe_float(goplus.get("sell_tax")) * 100.0
        if sell_tax >= 10.0:
            add_flag(
                "SELL_TAX_HIGH",
                f"Sell tax is {sell_tax:.1f}% (>= 10%).",
                {"kind": "tax", "contract": checksum_addr, "value": f"{sell_tax:.2f}%", "url": basescan_read},
            )
        if buy_tax >= 10.0:
            add_flag(
                "BUY_TAX_HIGH",
                f"Buy tax is {buy_tax:.1f}% (>= 10%).",
                {"kind": "tax", "contract": checksum_addr, "value": f"{buy_tax:.2f}%", "url": basescan_read},
            )
        if goplus.get("slippage_modifiable") == "1":
            add_flag(
                "TAX_MUTABLE_ABOVE_10PCT",
                "Owner can modify buy/sell tax rates.",
                {"kind": "privileges", "contract": checksum_addr, "function": "setTax/slippage", "url": basescan_read},
            )

        effective_owner = (owner_addr or goplus.get("owner_address") or "").lower()
        if effective_owner and effective_owner not in ZERO_OR_DEAD:
            add_flag(
                "OWNER_NOT_RENOUNCED",
                f"Owner address {to_checksum_address(effective_owner)} is not renounced.",
                {"kind": "function", "contract": checksum_addr, "function": "owner()", "selector": "0x8da5cb5b", "value": to_checksum_address(effective_owner), "url": basescan_read},
            )

        if goplus.get("is_proxy") == "1":
            add_flag(
                "PROXY_UPGRADEABLE_EOA" if effective_owner not in ZERO_OR_DEAD else "PROXY_UPGRADEABLE_MULTISIG",
                "Token contract is an upgradeable proxy.",
                {"kind": "storage_slot", "contract": checksum_addr, "slot": "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc", "url": basescan_code},
            )

        if goplus.get("trading_cooldown") == "1" or goplus.get("is_anti_whale") == "1":
            add_flag(
                "TRANSFER_COOLDOWN_OR_MAX_TX",
                "Trading cooldown or anti-whale max-tx restriction detected.",
                {"kind": "tradability", "contract": checksum_addr, "url": basescan_read},
            )

        if goplus.get("is_open_source") == "0":
            add_flag(
                "UNVERIFIED_SOURCE",
                "Contract source code is not verified.",
                {"kind": "transparency", "contract": checksum_addr, "url": basescan_code},
            )

        creator_pct = _safe_float(goplus.get("creator_percent")) * 100.0
        if creator_pct >= 10.0:
            add_flag(
                "CREATOR_HOLDS_HIGH_SHARE",
                f"Creator holds {creator_pct:.1f}% of supply.",
                {"kind": "distribution", "contract": checksum_addr, "value": f"{creator_pct:.2f}%", "url": f"https://basescan.org/token/{checksum_addr}#balances"},
            )

        risk_score, grade, verdict = score_and_grade(reason_codes)
        rec_action = compute_recommended_action(grade)
        verdict_hash = compute_verdict_hash(
            schema_version="1.0",
            chain_id=BASE_CHAIN_ID,
            token_address_lower=addr_lower,
            block_number=block_number,
            grade=grade,
            verdict=verdict,
            risk_score=risk_score,
            reason_codes=reason_codes,
            recommended_action_code=rec_action["code"] if rec_action else None,
        )

        now_iso = datetime.now(timezone.utc).isoformat()
        completed = sum(1 for c in checks if c["status"] == "completed")
        failed = sum(1 for c in checks if c["status"] != "completed")
        summary = (
            f"Grade {grade} ({verdict}, risk_score {risk_score}/100): "
            + ("; ".join(rc["code"] for rc in reason_codes[:3]) if reason_codes else "No risk flags detected.")
        )

        report: dict[str, Any] = {
            "schema_version": "1.0",
            "chain": "base",
            "chain_id": BASE_CHAIN_ID,
            "token": {
                "address": checksum_addr,
                "name": token_name or goplus.get("token_name") or "",
                "symbol": token_symbol or goplus.get("token_symbol") or "",
                "decimals": token_decimals if token_decimals is not None else 18,
                "is_contract": True,
            },
            "grade": grade,
            "verdict": verdict,
            "risk_score": risk_score,
            "summary": summary,
            "reason_codes": reason_codes,
            "evidence": evidence,
            "checks": checks,
            "freshness": {
                "block_number": block_number,
                "checked_at": now_iso,
                "cache_ttl_seconds": self.cache_ttl,
                "from_cache": False,
                "checks_completed": completed,
                "checks_failed": failed,
            },
            "verdict_hash": verdict_hash,
            "methodology_url": f"{public_url.rstrip('/')}/v1/token-security/methodology",
            "disclaimer": "Automated on-chain signal, not financial advice.",
        }
        if RECOMMENDED_ACTION_ENABLED and rec_action is not None:
            report["recommended_action"] = rec_action

        self.put_cached(addr_lower, report)
        return report


def get_methodology_payload() -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "methodology_version": METHODOLOGY_VERSION,
        "chain": "base",
        "chain_id": BASE_CHAIN_ID,
        "cache_ttl_seconds": TOKEN_SECURITY_CACHE_TTL_SECONDS,
        "grade_bands": [
            {"grade": "CLEAR", "verdict": "SAFE", "risk_score_range": "0-24", "rule": "Risk score 0-24 and no high or critical reason codes"},
            {"grade": "WATCH", "verdict": "CAUTION", "risk_score_range": "25-59", "rule": "Risk score 25-59 and no high or critical reason codes"},
            {"grade": "RISK", "verdict": "DANGER", "risk_score_range": "60-84", "rule": "Score 60-84 or any high-severity code (no critical)"},
            {"grade": "TOXIC", "verdict": "DANGER", "risk_score_range": "85-100", "rule": "Score >= 85 or any critical reason code"},
        ],
        "reason_code_catalogue": REASON_CATALOGUE,
        "disclaimer": "Automated on-chain signal, not financial advice.",
    }
