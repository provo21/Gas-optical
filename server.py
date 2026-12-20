# server.py
import json
import os
import re
import time
from collections import deque

import httpx
from cdp.x402 import create_facilitator_config
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.utils import get_openapi
from fastapi.responses import JSONResponse
from x402.extensions.bazaar import (
    OutputConfig,
    bazaar_resource_server_extension,
    declare_discovery_extension,
)
from x402.http import HTTPFacilitatorClient, PaymentOption
from x402.http.middleware.fastapi import PaymentMiddlewareASGI
from x402.http.types import RouteConfig
from x402.http.utils import decode_payment_response_header
from x402.mechanisms.evm.exact import ExactEvmServerScheme
from x402.server import x402ResourceServer

NETWORK = "eip155:8453"  # Base mainnet
PAY_TO = os.environ.get("X402_PAY_TO", "0x0000000000000000000000000000000000000000")
PUBLIC_URL = os.environ.get(
    "PUBLIC_URL", "https://gas-optical-production-30aa.up.railway.app"
)
# Free Base Sepolia sandbox (testnet USDC) for builders to try their client first.
SANDBOX_URL = os.environ.get("X402_SANDBOX_URL", "").strip()
ORACLE_LOG_DIR = os.environ.get("ORACLE_LOG_DIR", "/tmp/oracle_logs")
ORACLE_SUMMARY_FILE = os.path.join(ORACLE_LOG_DIR, "daily_summary.json")

# /v1/token-security isolated configuration (Board L591, L595, L599, L600)
from token_security_config import (
    RECOMMENDED_ACTION_ENABLED,
    TOKEN_SECURITY_PRICE_DECIMAL,
    get_token_security_pay_to,
    get_token_security_redis_url,
    validate_pay_to_isolation,
)
from token_security_engine import TokenSecurityAnalyzer, get_methodology_payload
from token_security_facilitator import X402FacilitatorAdapter
from token_security_store import (
    OnChainNonceChecker,
    TokenSecurityPaymentCoordinator,
    TokenSecurityRecoveryStore,
)

TOKEN_SECURITY_PAY_TO = get_token_security_pay_to()
validate_pay_to_isolation(TOKEN_SECURITY_PAY_TO, PAY_TO)

TOKEN_SECURITY_BAZAAR_EXTENSION = declare_discovery_extension(
    input={"chain": "base", "address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"},
    input_schema={
        "type": "object",
        "properties": {
            "chain": {"type": "string", "enum": ["base"], "description": "Base mainnet only at launch."},
            "address": {"type": "string", "pattern": "^0x[0-9a-fA-F]{40}$", "description": "ERC-20 token contract address on Base."},
        },
        "required": ["chain", "address"],
        "additionalProperties": False,
    },
    output=OutputConfig(
        example={
            "schema_version": "1.0",
            "chain": "base",
            "chain_id": 8453,
            "grade": "CLEAR",
            "verdict": "SAFE",
            "risk_score": 0,
            "reason_codes": [],
            "evidence": [],
            "freshness": {"block_number": 72306000, "cache_ttl_seconds": 60, "from_cache": False},
            "verdict_hash": "0x0000000000000000000000000000000000000000000000000000000000000000",
        }
    ),
)

# create_facilitator_config() reads your CDP API key and authenticates verify
# and settle against the CDP Facilitator. It does not create a receiving wallet.
_facilitator_client = HTTPFacilitatorClient(create_facilitator_config())
server = x402ResourceServer(_facilitator_client)

# Lazy Redis store & coordinator strictly scoped to /v1/token-security (NEVER touched by /gas)
token_security_store = TokenSecurityRecoveryStore(get_token_security_redis_url())
token_security_nonce_checker = OnChainNonceChecker()
token_security_analyzer = TokenSecurityAnalyzer()
token_security_coordinator = TokenSecurityPaymentCoordinator(
    store=token_security_store,
    nonce_checker=token_security_nonce_checker,
    facilitator=X402FacilitatorAdapter(_facilitator_client),
    analyzer=token_security_analyzer,
    pay_to=TOKEN_SECURITY_PAY_TO,
    public_url=PUBLIC_URL,
    bazaar_extension=TOKEN_SECURITY_BAZAAR_EXTENSION,
    enforce_aof=True,
)
server.register(NETWORK, ExactEvmServerScheme())
# Enriches each route's Bazaar declaration with its HTTP method and path params.
server.register_extension(bazaar_resource_server_extension)

routes = {
    "GET /gas": RouteConfig(
        accepts=[
            PaymentOption(
                scheme="exact", pay_to=PAY_TO, price="$0.001", network=NETWORK
            )
        ],
        mime_type="application/json",
        description="Use this before sending a transaction on Base, Ethereum, Arbitrum, or Optimism to check live gas prices in gwei across all four chains.",
        service_name="Multi-Chain Gas Oracle",
        tags=["gas", "base", "ethereum", "arbitrum", "optimism", "oracle", "multi-chain"],
        extensions=declare_discovery_extension(
            input={},
            input_schema={
                "type": "object",
                "properties": {},
                "additionalProperties": False,
            },
            output=OutputConfig(
                example={
                    "base": 12.4,
                    "ethereum": 18.2,
                    "arbitrum": 0.11,
                    "optimism": 0.05,
                    "timestamp": 1710000000,
                }
            ),
        ),
    ),
    "GET /eth-price": RouteConfig(
        accepts=[
            PaymentOption(
                scheme="exact", pay_to=PAY_TO, price="$0.001", network=NETWORK
            )
        ],
        mime_type="application/json",
        description="Call this when an agent needs the current ETH price in USD to size a trade, convert gas cost to dollars, or value a position.",
        service_name="ETH Price Feed",
        tags=["price", "eth", "base", "coingecko"],
        extensions=declare_discovery_extension(
            input={},
            input_schema={
                "type": "object",
                "properties": {},
                "additionalProperties": False,
            },
            output=OutputConfig(example={"usd": 3450.12, "timestamp": 1710000000}),
        ),
    ),
    "GET /block-number": RouteConfig(
        accepts=[
            PaymentOption(
                scheme="exact", pay_to=PAY_TO, price="$0.001", network=NETWORK
            )
        ],
        mime_type="application/json",
        description="Use this to get the latest Base block number for timing, syncing, or checking chain progress before submitting a transaction.",
        service_name="Base Block Number",
        tags=["block", "base", "chain", "ethereum"],
        extensions=declare_discovery_extension(
            input={},
            input_schema={
                "type": "object",
                "properties": {},
                "additionalProperties": False,
            },
            output=OutputConfig(example={"block_number": 12345678, "timestamp": 1710000000}),
        ),
    ),
    "GET /gas-predict": RouteConfig(
        accepts=[
            PaymentOption(
                scheme="exact", pay_to=PAY_TO, price="$0.001", network=NETWORK
            )
        ],
        mime_type="application/json",
        description="Call this to time transactions when Base gas is about to spike or drop over the next hour, based on recent block gas usage and base fee trend.",
        service_name="Base Gas Predictor",
        tags=["gas", "base", "prediction", "forecast", "oracle"],
        extensions=declare_discovery_extension(
            input={},
            input_schema={
                "type": "object",
                "properties": {},
                "additionalProperties": False,
            },
            output=OutputConfig(
                example={
                    "current_gwei": 12.4,
                    "predicted_gwei_1h": 14.1,
                    "trend": "up",
                    "confidence": 0.62,
                    "timestamp": 1710000000,
                }
            ),
        ),
    ),
    "GET /whale-watch": RouteConfig(
        accepts=[
            PaymentOption(
                scheme="exact", pay_to=PAY_TO, price="$0.001", network=NETWORK
            )
        ],
        mime_type="application/json",
        description="Call this when an agent needs to detect large whale transfers on Base above one thousand ETH equivalent to spot accumulation, rotation, or exit signals before trading.",
        service_name="Base Whale Watch",
        tags=["whale", "base", "on-chain", "intelligence", "transfers", "defi"],
        extensions=declare_discovery_extension(
            input={},
            input_schema={
                "type": "object",
                "properties": {},
                "additionalProperties": False,
            },
            output=OutputConfig(
                example={
                    "threshold_eth": 1000.0,
                    "transfers": [
                        {
                            "tx_hash": "0xabc123",
                            "from": "0x1111...",
                            "to": "0x2222...",
                            "value_eth": 2500.5,
                            "token": "ETH",
                        }
                    ],
                    "count": 1,
                    "timestamp": 1710000000,
                }
            ),
        ),
    ),
    "GET /x402-test": RouteConfig(
        accepts=[
            PaymentOption(
                scheme="exact", pay_to=PAY_TO, price="$0.001", network=NETWORK
            )
        ],
        mime_type="application/json",
        description="Use this to test your x402 client end to end on Base mainnet for $0.001 USDC. Returns a JSON receipt echoing what your client sent and what settled. Stores no data.",
        service_name="x402 Client Test",
        tags=["x402", "test", "receipt", "base", "usdc", "developer"],
        extensions=declare_discovery_extension(
            input={},
            input_schema={
                "type": "object",
                "properties": {},
                "additionalProperties": False,
            },
            output=OutputConfig(
                example={
                    "ok": True,
                    "x402Version": 2,
                    "scheme": "exact",
                    "network": "eip155:8453",
                    "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                    "amount": "1000",
                    "payer": "0x1111111111111111111111111111111111111111",
                    "settlement": {
                        "success": True,
                        "transaction": "0xabc123",
                        "network": "eip155:8453",
                        "payer": "0x1111111111111111111111111111111111111111",
                    },
                    "stored": False,
                    "timestamp": 1710000000,
                }
            ),
        ),
    ),
}

app = FastAPI(
    title="Multi-Chain Gas Oracle & Whale Watch",
    description="Live gas prices across Base, Ethereum, Arbitrum, and Optimism, plus ETH price, block number, gas prediction, and large Base whale transfers. Paid via x402 on Base mainnet. Free discovery at GET /oracle.",
    version="1.6.0",
    contact={"email": "gas@optical.example"},
    # Do not 307 "/gas/" -> "/gas": the x402 SDK treats "/gas/" as the paid route, verifies the
    # payment, sees a 307 (<400) and SETTLES. With redirects off the app answers 404 instead.
    redirect_slashes=False,
)

# Allow the x402 browser payment widget to read PAYMENT-REQUIRED and related headers.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["PAYMENT-REQUIRED", "PAYMENT-RESPONSE", "PAYMENT-REQUIRED-VERSION"],
)

app.add_middleware(PaymentMiddlewareASGI, routes=routes, server=server)


class X402TestReceiptMiddleware:
    """Pure-ASGI, /x402-test only: after PaymentMiddlewareASGI settles, copy the
    facilitator's settlement result (PAYMENT-RESPONSE header) into the JSON receipt
    body so builders see the tx hash. Any other path, non-200, or parse problem
    passes the original response through untouched."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("path") != "/x402-test":
            await self.app(scope, receive, send)
            return
        start = None
        chunks = []

        async def wrapped_send(message):
            nonlocal start
            if message["type"] == "http.response.start":
                start = message
                return
            if message["type"] == "http.response.body":
                chunks.append(message.get("body", b""))
                if message.get("more_body", False):
                    return
                body = b"".join(chunks)
                headers = list(start.get("headers", []))
                if start.get("status") == 200:
                    pr = next((v for k, v in headers if k.lower() == b"payment-response"), None)
                    if pr is not None:
                        try:
                            settle = decode_payment_response_header(pr.decode("ascii"))
                            data = json.loads(body)
                            data["settlement"] = {
                                "success": settle.success,
                                "transaction": settle.transaction or None,
                                "network": settle.network,
                                "payer": settle.payer,
                                "amount": settle.amount,
                            }
                            if not data.get("payer") and settle.payer:
                                data["payer"] = settle.payer
                            body = json.dumps(data).encode()
                            headers = [(k, v) for k, v in headers if k.lower() != b"content-length"]
                            headers.append((b"content-length", str(len(body)).encode()))
                        except Exception:
                            pass
                await send(dict(start, headers=headers))
                await send({"type": "http.response.body", "body": body, "more_body": False})
                return
            await send(message)

        await self.app(scope, receive, wrapped_send)


app.add_middleware(X402TestReceiptMiddleware)


class ForwardedProtoMiddleware:
    """Pure-ASGI: when the TLS-terminating proxy (Railway edge) says the client used
    https, set scope["scheme"]="https" so request.url, and therefore the x402
    resource.url in 402 responses, is https://. Touches nothing else. Added last so
    it is the outermost middleware and runs before PaymentMiddlewareASGI."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] in ("http", "websocket"):
            for name, value in scope.get("headers", []):
                if name == b"x-forwarded-proto":
                    if value.split(b",")[0].strip().lower() == b"https":
                        scope = dict(scope, scheme="https" if scope["type"] == "http" else "wss")
                    break
        await self.app(scope, receive, send)


app.add_middleware(ForwardedProtoMiddleware)

# Exact paid routes (must match the keys in `routes`, minus the "GET " verb).
PAID_CANONICAL = {"/gas", "/eth-price", "/block-number", "/gas-predict", "/whale-watch", "/x402-test", "/v1/token-security"}


class CanonicalPaidPathMiddleware:
    """Pure-ASGI, outermost (added last). The x402 SDK matches paid routes case-insensitively and
    with repeated/trailing slashes collapsed, but FastAPI routes exact paths. A non-canonical form
    of a paid path (trailing or doubled slash, upper/mixed case) gets 404 BEFORE any 402 challenge,
    verify or settle. Exact paths, free routes and every other path pass through untouched."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            path = scope.get("path", "")
            # The SDK drops anything after "?" or "#" in the decoded path, so do the same here.
            bare = path.split("?")[0].split("#")[0]
            norm = (re.sub(r"/+", "/", bare).rstrip("/") or "/").lower()
            if norm in PAID_CANONICAL and path != norm:
                resp = JSONResponse({"detail": "Not Found"}, status_code=404)
                return await resp(scope, receive, send)
        await self.app(scope, receive, send)


app.add_middleware(CanonicalPaidPathMiddleware)

CHAINS = {
    "base": "https://mainnet.base.org",
    "ethereum": "https://eth.llamarpc.com",
    "arbitrum": "https://arb1.arbitrum.io/rpc",
    "optimism": "https://mainnet.optimism.io",
}

# In-memory ring buffer of recent Base gas samples for trend prediction.
GAS_HISTORY: deque = deque(maxlen=60)  # ~last 60 samples

# Short-lived response cache so agents get sub-200ms replies without hammering RPCs.
CACHE_TTL = 8  # seconds
_cache: dict = {}

# Known exchange / liquidity hot wallets on Base to filter noise.
KNOWN_WHALE_WALLETS = {
    "0x0000000000000000000000000000000000000000",
}

# x402 payment metadata for the OpenAPI spec (x402scan discovery).
PAID_PATHS = {
    "/gas": {"amount": "0.001", "asset": "USDC", "network": "base", "payTo": PAY_TO, "summary": "Live multi-chain gas prices"},
    "/eth-price": {"amount": "0.001", "asset": "USDC", "network": "base", "payTo": PAY_TO, "summary": "Live ETH price in USD"},
    "/block-number": {"amount": "0.001", "asset": "USDC", "network": "base", "payTo": PAY_TO, "summary": "Latest Base block number"},
    "/gas-predict": {"amount": "0.001", "asset": "USDC", "network": "base", "payTo": PAY_TO, "summary": "One-hour Base gas forecast"},
    "/whale-watch": {"amount": "0.001", "asset": "USDC", "network": "base", "payTo": PAY_TO, "summary": "Large Base whale transfers"},
    "/x402-test": {"amount": "0.001", "asset": "USDC", "network": "base", "payTo": PAY_TO, "summary": "x402 client test: JSON receipt of what was sent and settled"},
    "/v1/token-security": {"amount": TOKEN_SECURITY_PRICE_DECIMAL, "asset": "USDC", "network": "base", "payTo": TOKEN_SECURITY_PAY_TO, "summary": "Base mainnet token security oracle (CLEAR/WATCH/RISK/TOXIC)"},
}

PAYMENT_402 = {
    "description": "Payment required. See PAYMENT-REQUIRED header for the x402 payment challenge.",
    "headers": {
        "PAYMENT-REQUIRED": {
            "description": "x402 payment challenge (base64-encoded JSON)",
            "schema": {"type": "string"},
        }
    },
}


def custom_openapi():
    if app.openapi_schema:
        return app.openapi_schema
    schema = get_openapi(
        title=app.title,
        version=app.version,
        description=app.description,
        routes=app.routes,
    )
    schema.setdefault("info", {})["x-guidance"] = (
        "Start with free GET /oracle for catalog and agent status. "
        "Then pay via x402 on Base to call GET /gas, GET /eth-price, GET /block-number, "
        "GET /gas-predict, or GET /whale-watch ($0.001 USDC each). "
        "Test your x402 client with GET /x402-test ($0.001), which returns a JSON receipt."
    )
    for path, op in schema.get("paths", {}).items():
        if path not in PAID_PATHS:
            for method, operation in op.items():
                if method in ("get", "post", "put", "delete", "patch"):
                    operation["security"] = []
            continue
        meta = PAID_PATHS[path]
        for method, operation in op.items():
            if method not in ("get", "post", "put", "delete", "patch"):
                continue
            operation["x-payment-info"] = {
                "price": meta["amount"],
                "asset": meta["asset"],
                "network": meta["network"],
                "payTo": meta["payTo"],
                "protocol": "x402",
            }
            operation.setdefault("responses", {})["402"] = PAYMENT_402
    app.openapi_schema = schema
    return schema


app.openapi = custom_openapi


def _cache_get(key: str):
    entry = _cache.get(key)
    if entry is None:
        return None
    value, expires = entry
    if time.time() >= expires:
        _cache.pop(key, None)
        return None
    return value


def _cache_set(key: str, value, ttl: float = CACHE_TTL):
    _cache[key] = (value, time.time() + ttl)
    return value


def _upstream_unavailable(endpoint: str) -> JSONResponse:
    """O2: an upstream data source failed or returned nothing. Answer 503 (>= 400) so the x402
    middleware does not settle: the buyer is verified but never charged. Never cached."""
    return JSONResponse(
        status_code=503,
        content={"error": "upstream_unavailable", "endpoint": endpoint, "charged": False},
        headers={"Cache-Control": "no-store"},
    )


async def fetch_gas_gwei(rpc: str) -> float:
    payload = {"jsonrpc": "2.0", "method": "eth_gasPrice", "params": [], "id": 1}
    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.post(rpc, json=payload)
        resp.raise_for_status()
        wei = int(resp.json()["result"], 16)
    return wei / 1e9


async def fetch_eth_price_usd() -> float:
    url = "https://api.coingecko.com/api/v3/simple/price?ids=ethereum&vs_currencies=usd"
    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.get(url)
        resp.raise_for_status()
        return float(resp.json()["ethereum"]["usd"])


async def fetch_block_number() -> int:
    payload = {"jsonrpc": "2.0", "method": "eth_blockNumber", "params": [], "id": 1}
    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.post(CHAINS["base"], json=payload)
        resp.raise_for_status()
        return int(resp.json()["result"], 16)


async def fetch_base_fee_gwei() -> float | None:
    """Return the latest base fee in gwei, if the node exposes it."""
    payload = {"jsonrpc": "2.0", "method": "eth_getBlockByNumber", "params": ["latest", False], "id": 1}
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(CHAINS["base"], json=payload)
            resp.raise_for_status()
            base_fee = resp.json().get("result", {}).get("baseFeePerGas")
        if base_fee is None:
            return None
        return int(base_fee, 16) / 1e9
    except Exception:
        return None


async def fetch_whale_transfers(threshold_eth: float = 1000.0, limit: int = 20) -> list:
    """Scan recent Base blocks for large native ETH transfers above threshold."""
    payload = {"jsonrpc": "2.0", "method": "eth_getBlockByNumber", "params": ["latest", True], "id": 1}
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.post(CHAINS["base"], json=payload)
        resp.raise_for_status()
        block = resp.json().get("result")
    if not isinstance(block, dict):  # O2: RPC error / null result is an upstream failure, not "zero whales"
        raise ValueError("eth_getBlockByNumber returned no block")

    transfers = []
    for tx in block.get("transactions", []):
        if not isinstance(tx, dict):
            continue
        value_wei = int(tx.get("value", "0x0"), 16)
        value_eth = value_wei / 1e18
        if value_eth < threshold_eth:
            continue
        transfers.append(
            {
                "tx_hash": tx.get("hash"),
                "from": tx.get("from"),
                "to": tx.get("to"),
                "value_eth": round(value_eth, 4),
                "token": "ETH",
            }
        )
        if len(transfers) >= limit:
            break
    return transfers


@app.get("/gas")
async def gas():
    cached = _cache_get("gas")
    if cached is not None:
        return cached
    result = {}
    for name, rpc in CHAINS.items():
        try:
            gwei = await fetch_gas_gwei(rpc)
            result[name] = round(gwei, 4)
            if name == "base":
                GAS_HISTORY.append({"t": time.time(), "gwei": gwei})
        except Exception:
            result[name] = None
    if any(v is None for v in result.values()):  # O2: null chain value -> 503, no settle
        return _upstream_unavailable("gas")
    payload = {**result, "timestamp": int(time.time())}
    return _cache_set("gas", payload)


@app.get("/eth-price")
async def eth_price():
    cached = _cache_get("eth-price")
    if cached is not None:
        return cached
    try:
        usd = await fetch_eth_price_usd()
    except Exception:
        usd = None
    if usd is None:  # O2
        return _upstream_unavailable("eth-price")
    payload = {"usd": usd, "timestamp": int(time.time())}
    return _cache_set("eth-price", payload)


@app.get("/block-number")
async def block_number():
    cached = _cache_get("block-number")
    if cached is not None:
        return cached
    try:
        n = await fetch_block_number()
    except Exception:
        n = None
    if n is None:  # O2
        return _upstream_unavailable("block-number")
    payload = {"block_number": n, "timestamp": int(time.time())}
    return _cache_set("block-number", payload)


@app.get("/gas-predict")
async def gas_predict():
    """Forecast Base gas direction over the next hour from recent samples."""
    try:
        current = await fetch_gas_gwei(CHAINS["base"])
        GAS_HISTORY.append({"t": time.time(), "gwei": current})
        base_fee = await fetch_base_fee_gwei()
    except Exception:
        current = None
        base_fee = None
    if current is None:  # O2
        return _upstream_unavailable("gas-predict")

    samples = list(GAS_HISTORY)
    if len(samples) >= 3 and current is not None:
        recent = [s["gwei"] for s in samples[-5:]]
        older = [s["gwei"] for s in samples[:-5]] or recent
        avg_recent = sum(recent) / len(recent)
        avg_older = sum(older) / len(older)
        delta = avg_recent - avg_older
        # Simple linear extrapolation scaled to a one-hour horizon.
        predicted = max(0.0, current + delta * 2)
        if predicted > current * 1.05:
            trend = "up"
        elif predicted < current * 0.95:
            trend = "down"
        else:
            trend = "flat"
        confidence = min(0.85, 0.4 + 0.1 * len(samples))
    else:
        predicted = current
        trend = "unknown"
        confidence = 0.2

    return {
        "current_gwei": current,
        "base_fee_gwei": base_fee,
        "predicted_gwei_1h": round(predicted, 4) if predicted is not None else None,
        "trend": trend,
        "confidence": round(confidence, 2),
        "samples_used": len(samples),
        "timestamp": int(time.time()),
    }


@app.get("/whale-watch")
async def whale_watch():
    """Return large native ETH transfers on the latest Base block."""
    cached = _cache_get("whale-watch")
    if cached is not None:
        return cached
    try:
        transfers = await fetch_whale_transfers(threshold_eth=1000.0, limit=20)
    except Exception:
        return _upstream_unavailable("whale-watch")  # O2
    payload = {
        "threshold_eth": 1000.0,
        "transfers": transfers,
        "count": len(transfers),
        "timestamp": int(time.time()),
    }
    return _cache_set("whale-watch", payload, ttl=15)


@app.get("/x402-test")
async def x402_test(request: Request):
    """Paid $0.001 test route. Echoes the verified x402 payment; stores nothing.
    The settlement result is added by X402TestReceiptMiddleware after settle."""
    payload = getattr(request.state, "payment_payload", None)
    reqs = getattr(request.state, "payment_requirements", None)
    inner = (payload.payload if payload is not None else None) or {}
    auth = inner.get("authorization") or (inner.get("permit2Authorization") or {})
    payer = auth.get("from") if isinstance(auth, dict) else None
    return {
        "ok": True,
        "x402Version": payload.x402_version if payload is not None else None,
        "scheme": reqs.scheme if reqs is not None else None,
        "network": reqs.network if reqs is not None else None,
        "asset": reqs.asset if reqs is not None else None,
        "amount": reqs.amount if reqs is not None else None,
        "payTo": reqs.pay_to if reqs is not None else None,
        "payer": payer,
        "stored": False,
        "timestamp": int(time.time()),
    }


@app.get("/oracle")
async def oracle():
    """Free discovery endpoint. Catalog + last Oracle sidecar if present."""
    sidecar = None
    try:
        with open(ORACLE_SUMMARY_FILE) as f:
            sidecar = json.load(f)
    except Exception:
        sidecar = None

    return {
        "free": True,
        "name": "Multi-Chain Gas Oracle & Whale Watch",
        "network": "base",
        "pay_asset": "USDC",
        "guidance": (
            "This route is free. Live data is paid via x402 on Base. "
            "Call GET /gas, GET /eth-price, GET /block-number, GET /gas-predict, or "
            "GET /whale-watch for $0.001 USDC each. New to x402? Pay test USDC on the free "
            "Base Sepolia sandbox first (see sandbox), then call GET /x402-test ($0.001 on "
            "Base mainnet), which returns a JSON receipt of what your client sent and what settled."
        ),
        "paid_endpoints": [
            {"method": "GET", "path": "/gas", "url": f"{PUBLIC_URL}/gas", "price_usd": "0.001", "pay_to": PAY_TO},
            {"method": "GET", "path": "/eth-price", "url": f"{PUBLIC_URL}/eth-price", "price_usd": "0.001", "pay_to": PAY_TO},
            {"method": "GET", "path": "/block-number", "url": f"{PUBLIC_URL}/block-number", "price_usd": "0.001", "pay_to": PAY_TO},
            {"method": "GET", "path": "/gas-predict", "url": f"{PUBLIC_URL}/gas-predict", "price_usd": "0.001", "pay_to": PAY_TO},
            {"method": "GET", "path": "/whale-watch", "url": f"{PUBLIC_URL}/whale-watch", "price_usd": "0.001", "pay_to": PAY_TO},
            {"method": "GET", "path": "/x402-test", "url": f"{PUBLIC_URL}/x402-test", "price_usd": "0.001", "pay_to": PAY_TO},
            {"method": "GET", "path": "/v1/token-security", "url": f"{PUBLIC_URL}/v1/token-security", "price_usd": TOKEN_SECURITY_PRICE_DECIMAL, "pay_to": TOKEN_SECURITY_PAY_TO},
        ],
        "sandbox": {
            "network": "eip155:84532",
            "asset": "USDC (Base Sepolia test USDC)",
            "url": SANDBOX_URL or None,
            "status": "live" if SANDBOX_URL else "coming soon",
        },
        "oracle_sidecar": sidecar,
        "timestamp": int(time.time()),
    }


@app.get("/v1/token-security")
async def token_security(
    request: Request,
    chain: str | None = None,
    address: str | None = None,
):
    """Paid ($0.03 USDC on Base) token security oracle with Redis AOF recovery and L600 fixes."""
    payment_header = request.headers.get("payment-signature") or request.headers.get("x-payment")
    return await token_security_coordinator.handle_request(
        chain=chain,
        address=address,
        query_params=dict(request.query_params),
        payment_header=payment_header,
        resource_url=f"{PUBLIC_URL}/v1/token-security",
    )


@app.get("/v1/token-security/methodology")
async def token_security_methodology():
    """Free scoring methodology and reason_code catalogue for /v1/token-security."""
    return JSONResponse(get_methodology_payload())


def _x402_manifest_payload() -> dict:
    return {
        "version": 1,
        "resources": [
            f"{PUBLIC_URL}/gas",
            f"{PUBLIC_URL}/eth-price",
            f"{PUBLIC_URL}/block-number",
            f"{PUBLIC_URL}/gas-predict",
            f"{PUBLIC_URL}/whale-watch",
            f"{PUBLIC_URL}/x402-test",
            f"{PUBLIC_URL}/v1/token-security",
        ],
        "instructions": (
            "Start free at GET /oracle. Gas routes cost $0.001 USDC on Base (payTo: gas oracle). "
            "GET /v1/token-security?chain=base&address=0x... costs $0.03 USDC on Base (payTo: dedicated Safe). "
            "See PAYMENT-REQUIRED header on each route."
        ),
    }


@app.get("/.well-known/x402")
async def well_known_x402():
    return JSONResponse(_x402_manifest_payload())


@app.get("/.well-known/x402.json")
async def well_known_x402_json():
    return JSONResponse(_x402_manifest_payload())


@app.get("/x402.json")
async def x402_json():
    return JSONResponse(_x402_manifest_payload())


if __name__ == "__main__":
    import uvicorn

    print(f"Receiving payments at {PAY_TO}")
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8080")))
