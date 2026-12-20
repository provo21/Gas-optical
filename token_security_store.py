"""Durable recovery store & payment state machine for /v1/token-security.

Implements L599 + L600 Fixes 1-5 + DA L617 O2/O3 + Ripsaw HIGH-1..4 / MED-1 + HBCT H2/H3:
1. Nonce check BEFORE Redis-reachability 503 gate:
   - In-memory settled recovery cache is checked first (cached retries served with X-Recovered-Response).
   - If Redis is down, check on-chain USDC authorizationState(payer, nonce) FIRST.
     - If already used on-chain -> 409 with reconstruction info (never falsely 503/unsettled).
     - If unused on-chain (fresh paid call) -> free unsettled 503, zero settlement.
     - If RPC also fails -> 503 settled:null (unknown), never falsely claiming settled:false.
2. Crash window recovery:
   - If facilitator rejects verify/settle, check on-chain settlement status BEFORE cleanup.
   - If settled on-chain -> 409 reconstruction path regardless of PENDING state.
   - On ambiguous settle transport/timeout error -> keep bounded PENDING and return 503 unknown.
   - When Redis returns an unexpired PENDING on retry, check on-chain first so post-crash
     retries return 409 immediately instead of waiting for PENDING TTL.
3. Immediate PENDING cleanup with lease ownership:
   - Each PENDING record carries a unique lease_id; delete_pending only deletes matching
     PENDING leases (never another worker's PENDING or a SETTLED record).
   - PENDING TTL is strictly capped at TOKEN_SECURITY_MAX_PENDING_TTL_SECONDS (300s).
   - Any unexpected exception before settle() cleans up PENDING and returns free 503.
4. Request fingerprint + original request stored at PENDING write:
   - Mismatch on PENDING or SETTLED returns 409 idempotency_conflict.
   - Original (chain, address) preserved in PENDING so 409 includes original_request.
5. Cached reads vs fresh paid calls with Redis down:
   - Fresh paid calls with Redis down = free 503, settled=false.
   - Cached retries of previously settled calls = 200 from memory with X-Recovered-Response.
"""

from __future__ import annotations

import asyncio
import base64
from collections import OrderedDict
from dataclasses import dataclass
import hashlib
import json
import time
from typing import Any, Protocol
import uuid

import httpx
from fastapi.responses import JSONResponse

from token_security_config import (
    BASE_NETWORK,
    BASE_RPC_URL,
    RECOMMENDED_ACTION_ENABLED,
    TOKEN_SECURITY_AMOUNT_RAW,
    TOKEN_SECURITY_MAX_PENDING_TTL_SECONDS,
    TOKEN_SECURITY_MAX_TIMEOUT_SECONDS,
    TOKEN_SECURITY_MEMORY_RECOVERY_MAX_ITEMS,
    TOKEN_SECURITY_MIN_PENDING_TTL_SECONDS,
    TOKEN_SECURITY_RECOVERY_TTL_SECONDS,
    TOKEN_SECURITY_REDIS_TIMEOUT_SECONDS,
    USDC_BASE_ADDRESS,
)

# EIP-3009 authorizationState(address authorizer, bytes32 nonce) -> bool
AUTHORIZATION_STATE_SELECTOR = "0xe94a0102"
# EIP-3009 AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce)
AUTHORIZATION_USED_TOPIC0 = "0x98de503528ee59b575ef0c0a2576a82497bfc029a5685b209e9ec333479b10a5"

_AMBIGUOUS_ERROR_MARKERS = (
    "timeout",
    "timed out",
    "transport_error",
    "connection",
    "reset by peer",
    "502",
    "503",
    "504",
)

# Atomic Redis Lua delete: only deletes if JSON record has state=="PENDING" and matching lease_id
_DELETE_PENDING_LUA = """
local val = redis.call('GET', KEYS[1])
if not val then return 0 end
local ok, obj = pcall(cjson.decode, val)
if not ok or type(obj) ~= 'table' then return 0 end
if obj['state'] ~= 'PENDING' then return 0 end
if ARGV[1] ~= '' and obj['lease_id'] ~= ARGV[1] then return 0 end
return redis.call('DEL', KEYS[1])
"""


class RedisUnavailableError(RuntimeError):
    """Raised whenever Redis cannot be reached or fails an operation."""


@dataclass
class ParsedPaymentAuth:
    payer: str
    nonce: str
    valid_before: int
    raw_header: str
    payload: dict[str, Any]


@dataclass
class OnChainNonceStatus:
    used: bool
    settlement_tx: str | None = None


class NonceCheckerProtocol(Protocol):
    async def check_nonce_settled(self, payer: str, nonce: str) -> OnChainNonceStatus: ...


class FacilitatorProtocol(Protocol):
    async def verify(self, auth: ParsedPaymentAuth, requirements: dict[str, Any]) -> tuple[bool, str | None]: ...
    async def settle(self, auth: ParsedPaymentAuth, requirements: dict[str, Any]) -> tuple[bool, str | None, str | None]: ...


def compute_request_fingerprint(chain: str, address: str, extra: dict[str, Any] | None = None) -> str:
    canonical = {
        "chain": chain.lower().strip(),
        "address": address.lower().strip(),
        "extra": extra or {},
    }
    raw = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def parse_payment_header(header_value: str) -> ParsedPaymentAuth:
    """Decode x402 PAYMENT-SIGNATURE / X-PAYMENT base64 JSON header with strict validation."""
    raw = header_value.strip()
    try:
        if raw.startswith("{"):
            payload = json.loads(raw)
        else:
            padded = raw + "=" * (-len(raw) % 4)
            payload = json.loads(base64.b64decode(padded).decode("utf-8"))
    except Exception as exc:
        raise ValueError(f"Malformed payment header: {exc}") from exc

    if not isinstance(payload, dict):
        raise ValueError("Payment header JSON must be an object")

    inner_payload = payload.get("payload")
    if inner_payload is not None and not isinstance(inner_payload, dict):
        raise ValueError("Payment header 'payload' field must be an object")

    auth = (inner_payload.get("authorization") if isinstance(inner_payload, dict) else None) or payload.get("authorization")
    if not isinstance(auth, dict):
        raise ValueError("Missing or invalid 'authorization' object in payment header")

    payer = str(auth.get("from") or auth.get("payer") or "").strip().lower()
    nonce = str(auth.get("nonce") or "").strip().lower()

    raw_vb = auth.get("validBefore")
    if raw_vb is None:
        raw_vb = auth.get("valid_before")
    if raw_vb is None:
        valid_before = int(time.time()) + TOKEN_SECURITY_MAX_PENDING_TTL_SECONDS
    else:
        try:
            valid_before = int(raw_vb)
        except (TypeError, ValueError) as exc:
            raise ValueError("Invalid validBefore timestamp in payment authorization") from exc

    if not payer.startswith("0x") or len(payer) != 42:
        raise ValueError("Missing or invalid payer address in payment authorization")
    try:
        int(payer[2:], 16)
    except ValueError as exc:
        raise ValueError("Payer address must be valid hex") from exc

    if not nonce.startswith("0x") or len(nonce) != 66:
        raise ValueError("Missing or invalid 32-byte nonce in payment authorization")
    try:
        int(nonce[2:], 16)
    except ValueError as exc:
        raise ValueError("Nonce must be valid 32-byte hex") from exc

    return ParsedPaymentAuth(
        payer=payer,
        nonce=nonce,
        valid_before=valid_before,
        raw_header=raw,
        payload=payload,
    )


class OnChainNonceChecker:
    """Direct Base mainnet USDC authorizationState(payer, nonce) checker."""

    def __init__(self, rpc_url: str = BASE_RPC_URL, timeout: float = 4.0) -> None:
        self.rpc_url = rpc_url
        self.timeout = timeout

    async def check_nonce_settled(self, payer: str, nonce: str) -> OnChainNonceStatus:
        payer_padded = payer.lower().replace("0x", "").rjust(64, "0")
        nonce_padded = nonce.lower().replace("0x", "").rjust(64, "0")
        calldata = AUTHORIZATION_STATE_SELECTOR + payer_padded + nonce_padded

        async with httpx.AsyncClient() as client:
            resp = await client.post(
                self.rpc_url,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "eth_call",
                    "params": [{"to": USDC_BASE_ADDRESS, "data": calldata}, "latest"],
                },
                timeout=self.timeout,
            )
            resp.raise_for_status()
            body = resp.json()
            if not isinstance(body, dict) or "error" in body or "result" not in body:
                raise RuntimeError(f"Base RPC error on authorizationState: {body.get('error') if isinstance(body, dict) else body}")
            result = body.get("result")
            if not isinstance(result, str) or result in ("", "0x"):
                raise RuntimeError(f"Base RPC returned empty result for authorizationState: {result!r}")
            used = int(result, 16) != 0
            if not used:
                return OnChainNonceStatus(used=False)

            # Best-effort recent log lookup for settlement tx hash (non-blocking)
            tx_hash: str | None = None
            try:
                blk_resp = await client.post(
                    self.rpc_url,
                    json={"jsonrpc": "2.0", "id": 2, "method": "eth_blockNumber", "params": []},
                    timeout=self.timeout,
                )
                blk_body = blk_resp.json()
                if "result" in blk_body:
                    latest = int(blk_body["result"], 16)
                    from_block = hex(max(0, latest - 2000))
                    logs_resp = await client.post(
                        self.rpc_url,
                        json={
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "eth_getLogs",
                            "params": [{
                                "address": USDC_BASE_ADDRESS,
                                "fromBlock": from_block,
                                "toBlock": "latest",
                                "topics": [
                                    AUTHORIZATION_USED_TOPIC0,
                                    "0x" + payer_padded,
                                    "0x" + nonce_padded,
                                ],
                            }],
                        },
                        timeout=self.timeout,
                    )
                    logs = logs_resp.json().get("result") or []
                    if logs:
                        tx_hash = logs[0].get("transactionHash")
            except Exception:
                pass
            return OnChainNonceStatus(used=True, settlement_tx=tx_hash)


class TokenSecurityRecoveryStore:
    """Redis AOF-backed recovery store with bounded in-memory settled cache."""

    def __init__(self, redis_url: str | None = None, redis_client: Any = None) -> None:
        self._redis_url = (redis_url or "").strip()
        self._redis = redis_client
        self._memory_settled: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()

    @staticmethod
    def key_for(payer: str, nonce: str) -> str:
        return f"token_sec:idemp:{payer.lower()}:{nonce.lower()}"

    def _get_redis(self) -> Any:
        if self._redis is not None:
            return self._redis
        if not self._redis_url:
            raise RedisUnavailableError("TOKEN_SECURITY_REDIS_URL is not configured")
        import redis.asyncio as aioredis
        self._redis = aioredis.from_url(
            self._redis_url,
            socket_connect_timeout=TOKEN_SECURITY_REDIS_TIMEOUT_SECONDS,
            socket_timeout=TOKEN_SECURITY_REDIS_TIMEOUT_SECONDS,
            decode_responses=True,
        )
        return self._redis

    def get_memory_settled(self, payer: str, nonce: str) -> dict[str, Any] | None:
        key = self.key_for(payer, nonce)
        item = self._memory_settled.get(key)
        if not item:
            return None
        expires_at, record = item
        if time.time() > expires_at:
            self._memory_settled.pop(key, None)
            return None
        self._memory_settled.move_to_end(key)
        return record

    def put_memory_settled(self, payer: str, nonce: str, record: dict[str, Any], ttl: int = TOKEN_SECURITY_RECOVERY_TTL_SECONDS) -> None:
        key = self.key_for(payer, nonce)
        self._memory_settled[key] = (time.time() + ttl, record)
        self._memory_settled.move_to_end(key)
        while len(self._memory_settled) > TOKEN_SECURITY_MEMORY_RECOVERY_MAX_ITEMS:
            self._memory_settled.popitem(last=False)

    def clear_memory_settled(self) -> None:
        self._memory_settled.clear()

    async def get_record(self, payer: str, nonce: str) -> dict[str, Any] | None:
        try:
            client = self._get_redis()
            raw = await client.get(self.key_for(payer, nonce))
            if not raw:
                return None
            return json.loads(raw)
        except RedisUnavailableError:
            raise
        except Exception as exc:
            raise RedisUnavailableError(f"Redis GET failed: {exc}") from exc

    async def try_write_pending(
        self,
        *,
        payer: str,
        nonce: str,
        fingerprint: str,
        ttl_seconds: int,
        lease_id: str | None = None,
        chain: str = "base",
        address: str = "",
    ) -> bool:
        """Atomically write PENDING (SET NX EX) with bounded TTL and lease_id."""
        bounded_ttl = min(
            TOKEN_SECURITY_MAX_PENDING_TTL_SECONDS,
            max(TOKEN_SECURITY_MIN_PENDING_TTL_SECONDS, int(ttl_seconds)),
        )
        record = {
            "state": "PENDING",
            "payer": payer.lower(),
            "nonce": nonce.lower(),
            "fingerprint": fingerprint,
            "lease_id": lease_id or uuid.uuid4().hex,
            "chain": chain.lower(),
            "address": address.lower(),
            "created_at": int(time.time()),
        }
        try:
            client = self._get_redis()
            acquired = await client.set(
                self.key_for(payer, nonce),
                json.dumps(record, separators=(",", ":")),
                nx=True,
                ex=bounded_ttl,
            )
            return bool(acquired)
        except RedisUnavailableError:
            raise
        except Exception as exc:
            raise RedisUnavailableError(f"Redis SET PENDING failed: {exc}") from exc

    async def delete_pending(self, payer: str, nonce: str, lease_id: str | None = None) -> None:
        """Lease-safe PENDING cleanup (L600 Fix 3 + Ripsaw HIGH-3). Never deletes SETTLED or another worker's lease."""
        key = self.key_for(payer, nonce)
        try:
            client = self._get_redis()
            if hasattr(client, "eval"):
                try:
                    await client.eval(_DELETE_PENDING_LUA, 1, key, lease_id or "")
                    return
                except Exception:
                    # Fallback for fakeredis without Lua/lupa installed
                    pass
            raw = await client.get(key)
            if not raw:
                return
            obj = json.loads(raw)
            if obj.get("state") != "PENDING":
                return
            if lease_id and obj.get("lease_id") != lease_id:
                return
            await client.delete(key)
        except Exception:
            pass

    async def write_settled(
        self,
        *,
        payer: str,
        nonce: str,
        fingerprint: str,
        tx_hash: str,
        response_body: dict[str, Any],
        ttl_seconds: int = TOKEN_SECURITY_RECOVERY_TTL_SECONDS,
    ) -> dict[str, Any]:
        record = {
            "state": "SETTLED",
            "payer": payer.lower(),
            "nonce": nonce.lower(),
            "fingerprint": fingerprint,
            "tx_hash": tx_hash,
            "settled_at": int(time.time()),
            "response": response_body,
        }
        self.put_memory_settled(payer, nonce, record, ttl=ttl_seconds)
        try:
            client = self._get_redis()
            await client.set(
                self.key_for(payer, nonce),
                json.dumps(record, separators=(",", ":")),
                ex=max(TOKEN_SECURITY_RECOVERY_TTL_SECONDS, int(ttl_seconds)),
            )
        except Exception:
            pass
        return record

    async def check_appendonly(self) -> tuple[bool, str]:
        """G3 check: Redis CONFIG GET appendonly must be 'yes'."""
        try:
            client = self._get_redis()
            cfg = await client.config_get("appendonly")
            val = str(cfg.get("appendonly", "")).lower() if isinstance(cfg, dict) else ""
            return val == "yes", val
        except Exception as exc:
            return False, f"error:{exc}"


def build_payment_required_payload(
    *,
    resource_url: str,
    pay_to: str,
    bazaar_extension: dict[str, Any],
) -> dict[str, Any]:
    if isinstance(bazaar_extension, dict) and isinstance(bazaar_extension.get("bazaar"), dict):
        extensions = dict(bazaar_extension)
    else:
        extensions = {"bazaar": bazaar_extension}
    return {
        "x402Version": 2,
        "resource": {
            "url": resource_url,
            "description": "Base ERC-20 token security oracle: honeypot, tax, ownership, proxy, and contract risk grade (CLEAR/WATCH/RISK/TOXIC)",
            "mimeType": "application/json",
        },
        "accepts": [
            {
                "scheme": "exact",
                "network": BASE_NETWORK,
                "asset": USDC_BASE_ADDRESS,
                "amount": TOKEN_SECURITY_AMOUNT_RAW,
                "payTo": pay_to,
                "maxTimeoutSeconds": TOKEN_SECURITY_MAX_TIMEOUT_SECONDS,
                "extra": {
                    "name": "USD Coin",
                    "version": "2",
                },
            }
        ],
        "extensions": extensions,
    }


def _reconstruct_409(
    payer: str,
    nonce: str,
    settlement_tx: str | None = None,
    original_request: dict[str, str] | None = None,
) -> JSONResponse:
    # DA O2(d): authorizationState can be true from either settlement or cancelAuthorization.
    # When settlement_tx is confirmed via AuthorizationUsed log, settled is unambiguously True.
    # When settlement_tx is None (outside 2000-block window or cancelled), flag nonce_used=True
    # and explain clearly.
    body: dict[str, Any] = {
        "settled": True,
        "nonce_used_onchain": True,
        "result_unavailable": True,
        "nonce": nonce,
        "payer": payer,
        "settlement_tx": settlement_tx,
        "retry_after": 60,
        "message": (
            "Payment nonce is already consumed on-chain, but the stored response is unavailable. "
            "Do not re-submit this nonce; use the receipt metadata (payer, nonce, settlement_tx) "
            "for support or issue a fresh request with a new nonce."
        ),
    }
    if original_request:
        body["original_request"] = original_request
    return JSONResponse(
        status_code=409,
        headers={"Retry-After": "60"},
        content=body,
    )


def _idempotency_conflict_409(payer: str, nonce: str) -> JSONResponse:
    return JSONResponse(
        status_code=409,
        content={
            "error": "idempotency_conflict",
            "nonce": nonce,
            "payer": payer,
            "detail": "This payment nonce was already used for a different request fingerprint.",
        },
    )


def _pending_202(payer: str, nonce: str) -> JSONResponse:
    return JSONResponse(
        status_code=202,
        headers={"Retry-After": "5"},
        content={
            "status": "pending",
            "nonce": nonce,
            "payer": payer,
            "retry_after": 5,
            "detail": "Settlement is in progress for this payment authorization. Retry after 5 seconds with the same PAYMENT-SIGNATURE header and query parameters.",
        },
    )


def _recovery_unavailable_503() -> JSONResponse:
    return JSONResponse(
        status_code=503,
        headers={"Retry-After": "15"},
        content={
            "settled": False,
            "reason": "RECOVERY_STORE_UNAVAILABLE",
            "retry_after": 15,
            "detail": "Recovery store unavailable; no settlement attempted.",
        },
    )


def _settlement_status_unknown_503(reason: str, detail: str, retry_after: int = 15) -> JSONResponse:
    return JSONResponse(
        status_code=503,
        headers={"Retry-After": str(retry_after)},
        content={
            "settled": None,
            "reason": reason,
            "retry_after": retry_after,
            "detail": detail,
        },
    )


def _recovered_200(record: dict[str, Any]) -> JSONResponse:
    return JSONResponse(
        status_code=200,
        headers={"X-Recovered-Response": "true"},
        content=record["response"],
    )


def _is_ambiguous_settle_error(err: str | None) -> bool:
    if not err:
        return False
    low = err.lower()
    return any(marker in low for marker in _AMBIGUOUS_ERROR_MARKERS)


class TokenSecurityPaymentCoordinator:
    """Executes the exact L599 + L600 Fixes 1-5 + DA L617 + Ripsaw hardened request flow."""

    def __init__(
        self,
        *,
        store: TokenSecurityRecoveryStore,
        nonce_checker: NonceCheckerProtocol,
        facilitator: FacilitatorProtocol,
        analyzer: Any,
        pay_to: str,
        public_url: str,
        bazaar_extension: dict[str, Any],
        enforce_aof: bool = True,
    ) -> None:
        self.store = store
        self.nonce_checker = nonce_checker
        self.facilitator = facilitator
        self.analyzer = analyzer
        self.pay_to = pay_to
        self.public_url = public_url
        self.bazaar_extension = bazaar_extension
        self.enforce_aof = enforce_aof

    async def _handle_existing_record(
        self,
        record: dict[str, Any],
        fingerprint: str,
        payer: str,
        nonce: str,
    ) -> JSONResponse:
        state = record.get("state")
        stored_fp = record.get("fingerprint")
        if stored_fp != fingerprint:
            return _idempotency_conflict_409(payer, nonce)
        if state == "SETTLED":
            self.store.put_memory_settled(payer, nonce, record)
            return _recovered_200(record)
        # DA O2(b): If PENDING is found on retry, check on-chain first so a post-crash
        # settled payment immediately returns 409 instead of stalling in 202 until TTL.
        try:
            chain_status = await self.nonce_checker.check_nonce_settled(payer, nonce)
            if chain_status.used:
                orig_req = None
                if record.get("chain") and record.get("address"):
                    orig_req = {"chain": record["chain"], "address": record["address"]}
                return _reconstruct_409(payer, nonce, chain_status.settlement_tx, original_request=orig_req)
        except Exception:
            pass
        return _pending_202(payer, nonce)

    async def handle_request(
        self,
        *,
        chain: str | None,
        address: str | None,
        query_params: dict[str, str],
        payment_header: str | None,
        resource_url: str,
    ) -> JSONResponse:
        from token_security_engine import ChecksUnavailableError, TokenNotContractError, TokenNotERC20Error

        # 1. Free input validation (no payment, no Redis)
        if not RECOMMENDED_ACTION_ENABLED and ("trade_size" in query_params or "risk_tolerance" in query_params):
            return JSONResponse(
                status_code=400,
                content={
                    "error": "decision_layer_disabled",
                    "detail": "Decision layer is not yet enabled; omit trade_size and risk_tolerance.",
                },
            )
        if (chain or "").lower() != "base":
            return JSONResponse(
                status_code=400,
                content={"error": "unsupported_chain", "detail": "Only chain=base (eip155:8453) is supported at launch."},
            )
        if not address or not address.startswith("0x") or len(address) != 42:
            return JSONResponse(
                status_code=400,
                content={"error": "invalid_address", "detail": "address must be a 40-hex-character 0x EVM address."},
            )
        try:
            int(address[2:], 16)
        except ValueError:
            return JSONResponse(
                status_code=400,
                content={"error": "invalid_address", "detail": "address must be valid hex."},
            )

        if not self.pay_to:
            return JSONResponse(
                status_code=503,
                content={"settled": False, "reason": "ROUTE_UNCONFIGURED", "detail": "TOKEN_SECURITY_PAY_TO not set."},
            )

        extra_fp = {k: query_params[k] for k in ("trade_size", "risk_tolerance") if k in query_params} if RECOMMENDED_ACTION_ENABLED else None
        fingerprint = compute_request_fingerprint("base", address.lower(), extra_fp)
        orig_req = {"chain": "base", "address": address.lower()}

        # 2. Unpaid request -> HTTP 402 with PAYMENT-REQUIRED + Bazaar extension (HBCT H3)
        requirements_payload = build_payment_required_payload(
            resource_url=resource_url,
            pay_to=self.pay_to,
            bazaar_extension=self.bazaar_extension,
        )
        payment_required_hdr = base64.b64encode(
            json.dumps(requirements_payload, separators=(",", ":")).encode("utf-8")
        ).decode("ascii")
        if not payment_header:
            return JSONResponse(
                status_code=402,
                headers={"PAYMENT-REQUIRED": payment_required_hdr},
                content={
                    "settled": False,
                    "error": "payment_required",
                    "price_usd": "0.03",
                    "network": BASE_NETWORK,
                    "payment_header": "PAYMENT-SIGNATURE",
                    "detail": "No charge occurred. Decode the PAYMENT-REQUIRED header, sign an EIP-3009 USDC authorization, and resend in the PAYMENT-SIGNATURE header.",
                },
            )

        try:
            auth = parse_payment_header(payment_header)
        except ValueError as exc:
            return JSONResponse(status_code=400, content={"settled": False, "error": "invalid_payment_header", "detail": str(exc)})

        # 3a. Check in-memory settled recovery cache FIRST (L600 Fix 5: works even when Redis is down!)
        mem_rec = self.store.get_memory_settled(auth.payer, auth.nonce)
        if mem_rec is not None:
            return await self._handle_existing_record(mem_rec, fingerprint, auth.payer, auth.nonce)

        # 3b. Try Redis lookup BEFORE 503 gate; if Redis is down, check on-chain nonce status FIRST (L600 Fix 1!)
        try:
            existing = await self.store.get_record(auth.payer, auth.nonce)
            if existing is not None:
                return await self._handle_existing_record(existing, fingerprint, auth.payer, auth.nonce)
        except RedisUnavailableError:
            try:
                chain_status = await self.nonce_checker.check_nonce_settled(auth.payer, auth.nonce)
                if chain_status.used:
                    return _reconstruct_409(auth.payer, auth.nonce, chain_status.settlement_tx, original_request=orig_req)
                return _recovery_unavailable_503()
            except Exception:
                # DA O2(c) / Ripsaw HIGH-1: RPC also unavailable -> do NOT claim settled:false
                return _settlement_status_unknown_503(
                    "RECOVERY_AND_RPC_UNAVAILABLE",
                    "Recovery store and Base RPC are both unavailable; settlement status of this nonce cannot be verified. Retry later with the same nonce.",
                )

        # 3c. Optional strict AOF enforcement before accepting fresh paid settlements (DA O3)
        if self.enforce_aof:
            aof_ok, aof_val = await self.store.check_appendonly()
            if not aof_ok:
                return JSONResponse(
                    status_code=503,
                    headers={"Retry-After": "30"},
                    content={
                        "settled": False,
                        "reason": "REDIS_AOF_DISABLED",
                        "retry_after": 30,
                        "detail": f"Redis appendonly must be 'yes' before accepting settlements (got {aof_val!r}); no settlement attempted.",
                    },
                )

        # 4. Acquire PENDING slot in Redis (AOF) with bounded TTL and unique lease_id
        pending_ttl = min(
            TOKEN_SECURITY_MAX_PENDING_TTL_SECONDS,
            max(TOKEN_SECURITY_MIN_PENDING_TTL_SECONDS, auth.valid_before - int(time.time())),
        )
        lease_id = uuid.uuid4().hex
        try:
            acquired = await self.store.try_write_pending(
                payer=auth.payer,
                nonce=auth.nonce,
                fingerprint=fingerprint,
                ttl_seconds=pending_ttl,
                lease_id=lease_id,
                chain="base",
                address=address.lower(),
            )
        except RedisUnavailableError:
            try:
                chain_status = await self.nonce_checker.check_nonce_settled(auth.payer, auth.nonce)
                if chain_status.used:
                    return _reconstruct_409(auth.payer, auth.nonce, chain_status.settlement_tx, original_request=orig_req)
                return _recovery_unavailable_503()
            except Exception:
                return _settlement_status_unknown_503(
                    "RECOVERY_AND_RPC_UNAVAILABLE",
                    "Recovery store and Base RPC are both unavailable; settlement status of this nonce cannot be verified.",
                )

        if not acquired:
            try:
                existing = await self.store.get_record(auth.payer, auth.nonce)
                if existing is not None:
                    return await self._handle_existing_record(existing, fingerprint, auth.payer, auth.nonce)
            except RedisUnavailableError:
                pass
            return _pending_202(auth.payer, auth.nonce)

        # 5 & 6. Verify + Analyze wrapped so ANY unexpected exception / cancellation cleans up PENDING (DA O2e / Ripsaw HIGH-4)
        req_accept = requirements_payload["accepts"][0]
        try:
            verify_ok, verify_err = await self.facilitator.verify(auth, req_accept)
            if not verify_ok:
                try:
                    chain_status = await self.nonce_checker.check_nonce_settled(auth.payer, auth.nonce)
                    if chain_status.used:
                        await self.store.delete_pending(auth.payer, auth.nonce, lease_id=lease_id)
                        return _reconstruct_409(auth.payer, auth.nonce, chain_status.settlement_tx, original_request=orig_req)
                except Exception:
                    return _settlement_status_unknown_503(
                        "SETTLEMENT_STATUS_UNKNOWN",
                        "Payment verification failed and Base RPC could not confirm nonce status; retry shortly with the same nonce.",
                    )
                await self.store.delete_pending(auth.payer, auth.nonce, lease_id=lease_id)
                return JSONResponse(
                    status_code=402,
                    headers={"PAYMENT-REQUIRED": payment_required_hdr},
                    content={
                        "settled": False,
                        "error": "payment_verification_failed",
                        "detail": verify_err or "Invalid payment authorization. Fetch a fresh 402 challenge and sign a new authorization.",
                    },
                )

            try:
                report = await self.analyzer.analyze(address, public_url=self.public_url)
            except TokenNotContractError as exc:
                await self.store.delete_pending(auth.payer, auth.nonce, lease_id=lease_id)
                return JSONResponse(status_code=404, content={"settled": False, "error": "not_a_contract", "detail": str(exc)})
            except TokenNotERC20Error as exc:
                await self.store.delete_pending(auth.payer, auth.nonce, lease_id=lease_id)
                return JSONResponse(status_code=422, content={"settled": False, "error": "unsupported_token", "detail": str(exc)})
            except ChecksUnavailableError as exc:
                await self.store.delete_pending(auth.payer, auth.nonce, lease_id=lease_id)
                return JSONResponse(
                    status_code=503,
                    headers={"Retry-After": "15"},
                    content={
                        "settled": False,
                        "grade": None,
                        "verdict": "UNKNOWN",
                        "reason": "CHECKS_UNAVAILABLE",
                        "retry_after": 15,
                        "detail": str(exc),
                    },
                )
        except asyncio.CancelledError:
            await self.store.delete_pending(auth.payer, auth.nonce, lease_id=lease_id)
            raise
        except Exception as exc:
            await self.store.delete_pending(auth.payer, auth.nonce, lease_id=lease_id)
            return JSONResponse(
                status_code=503,
                headers={"Retry-After": "15"},
                content={
                    "settled": False,
                    "grade": None,
                    "verdict": "UNKNOWN",
                    "reason": "CHECKS_UNAVAILABLE",
                    "retry_after": 15,
                    "detail": f"Unexpected pre-settlement error: {exc}",
                },
            )

        # 7. Settle payment with facilitator
        settle_ok, tx_hash, settle_err = await self.facilitator.settle(auth, req_accept)
        if not settle_ok:
            try:
                chain_status = await self.nonce_checker.check_nonce_settled(auth.payer, auth.nonce)
                if chain_status.used:
                    await self.store.delete_pending(auth.payer, auth.nonce, lease_id=lease_id)
                    return _reconstruct_409(auth.payer, auth.nonce, chain_status.settlement_tx, original_request=orig_req)
            except Exception:
                # RPC down after settle failure -> do not delete PENDING or claim settled:false
                return _settlement_status_unknown_503(
                    "SETTLEMENT_STATUS_UNKNOWN",
                    "Facilitator settlement failed and Base RPC could not verify nonce status; do not assume unsettled. Retry with the same nonce.",
                )

            if _is_ambiguous_settle_error(settle_err):
                # Ripsaw HIGH-2: transport/timeout failure may still confirm in mempool.
                # Keep bounded PENDING lease and return 503 unknown instead of 402 settled:false.
                return _settlement_status_unknown_503(
                    "SETTLEMENT_TIMEOUT_UNKNOWN",
                    f"Facilitator settlement timed out or errored in transit ({settle_err}); retry with the same nonce after 10s.",
                    retry_after=10,
                )

            # Deterministic rejection + confirmed unused on-chain -> immediately delete PENDING (L600 Fix 3)
            await self.store.delete_pending(auth.payer, auth.nonce, lease_id=lease_id)
            return JSONResponse(
                status_code=402,
                headers={"PAYMENT-REQUIRED": payment_required_hdr},
                content={
                    "settled": False,
                    "error": "settlement_failed",
                    "detail": (settle_err or "Facilitator settlement failed") + " Fetch a fresh 402 challenge and sign a new authorization.",
                },
            )

        # 8. Settlement confirmed -> attach payment receipt, persist SETTLED (>= 24h) + memory cache
        final_body = json.loads(json.dumps(report))
        final_body["payment"] = {
            "status": "paid",
            "amount_raw": TOKEN_SECURITY_AMOUNT_RAW,
            "network": BASE_NETWORK,
            "tx_hash": tx_hash,
        }
        await self.store.write_settled(
            payer=auth.payer,
            nonce=auth.nonce,
            fingerprint=fingerprint,
            tx_hash=tx_hash or "",
            response_body=final_body,
            ttl_seconds=TOKEN_SECURITY_RECOVERY_TTL_SECONDS,
        )

        payment_response_hdr = base64.b64encode(
            json.dumps({"success": True, "transaction": tx_hash, "network": BASE_NETWORK, "payer": auth.payer}, separators=(",", ":")).encode("utf-8")
        ).decode("ascii")

        return JSONResponse(
            status_code=200,
            headers={"PAYMENT-RESPONSE": payment_response_hdr},
            content=final_body,
        )
