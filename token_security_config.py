"""Deploy-time configuration for /v1/token-security.

SECURITY / GOVERNANCE INVARIANT:
- RECOMMENDED_ACTION_ENABLED is a deploy-time constant committed to the repo.
- There is NO runtime toggle, NO environment variable override, and NO admin endpoint.
- Enabling it requires a separate owner-authorized deploy plus a signed clearance
  file verified in CI by scripts/check_clearance.py against the pinned Ed25519 public key.
"""

from __future__ import annotations

import os
import re

# Feature flag: MUST remain False at launch until attorney review clears and owner signs clearance.
RECOMMENDED_ACTION_ENABLED: bool = False

# Network & payment constants (Base mainnet USDC, flat $0.03 = 30000 atomic units)
BASE_NETWORK: str = "eip155:8453"
BASE_CHAIN_ID: int = 8453
USDC_BASE_ADDRESS: str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
TOKEN_SECURITY_PRICE_USD: str = "$0.03"
TOKEN_SECURITY_PRICE_DECIMAL: str = "0.03"
TOKEN_SECURITY_AMOUNT_RAW: str = "30000"
TOKEN_SECURITY_MAX_TIMEOUT_SECONDS: int = 300

# Cache & durability bounds
TOKEN_SECURITY_CACHE_TTL_SECONDS: int = 60
TOKEN_SECURITY_RECOVERY_TTL_SECONDS: int = 86400  # >= 24 hours after settlement
TOKEN_SECURITY_MIN_PENDING_TTL_SECONDS: int = 30   # lower bound for short-lived authorizations
TOKEN_SECURITY_MAX_PENDING_TTL_SECONDS: int = 300  # hard ceiling matching facilitator maxTimeoutSeconds (DA O2a / Ripsaw HIGH-4)
TOKEN_SECURITY_MEMORY_RECOVERY_MAX_ITEMS: int = 2048

# Concurrency & timeout isolation from /gas routes
TOKEN_SECURITY_MAX_CONCURRENCY: int = int(os.environ.get("TOKEN_SECURITY_MAX_CONCURRENCY", "16"))
TOKEN_SECURITY_HTTP_TIMEOUT_SECONDS: float = float(os.environ.get("TOKEN_SECURITY_HTTP_TIMEOUT_SECONDS", "6.0"))
TOKEN_SECURITY_REDIS_TIMEOUT_SECONDS: float = float(os.environ.get("TOKEN_SECURITY_REDIS_TIMEOUT_SECONDS", "1.5"))

# RPC & data provider URLs
BASE_RPC_URL: str = os.environ.get("TOKEN_SECURITY_BASE_RPC_URL", "https://mainnet.base.org")
GOPLUS_BASE_URL: str = os.environ.get("TOKEN_SECURITY_GOPLUS_URL", "https://api.gopluslabs.io/api/v1/token_security/8453")

# Legacy gas oracle payTo that MUST NEVER be reused for token-security (G1)
GAS_ORACLE_LEGACY_PAY_TO: str = "0x398e82d93748e54af6434bd854473f95b5de64cc"
ZERO_ADDRESS: str = "0x0000000000000000000000000000000000000000"

METHODOLOGY_VERSION: str = "1.0.0"

# Demand gate constants
DEMAND_GATE_SPEC = {
    "min_settlements": 100,
    "min_distinct_external_wallets": 10,
    "min_calls_on_different_days_per_wallet": 3,
    "rolling_window_days": 7,
    "eligible_step_up_price_usd": "$0.05",
    "eligible_step_up_amount_raw": "50000",
    "requires_owner_explicit_approval": True,
}

ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")


def get_token_security_pay_to() -> str:
    return os.environ.get("TOKEN_SECURITY_PAY_TO", "").strip()


def get_token_security_redis_url() -> str:
    return os.environ.get("TOKEN_SECURITY_REDIS_URL", os.environ.get("REDIS_URL", "")).strip()


def validate_pay_to_isolation(token_pay_to: str, gas_pay_to: str) -> None:
    """Startup guard (G1 + XTRS D2): block token_payTo == zero or the USDC contract, and block gas_payTo except the temporarily allowed legacy 0x398e...64cc."""
    if not token_pay_to:
        return  # Route stays unconfigured / fails closed with 503 if not set
    if not ADDRESS_RE.match(token_pay_to):
        raise RuntimeError(f"Invalid TOKEN_SECURITY_PAY_TO address format: {token_pay_to!r}")
    norm_token = token_pay_to.lower()
    if norm_token == ZERO_ADDRESS:
        raise RuntimeError("TOKEN_SECURITY_PAY_TO cannot be the zero address")
    if norm_token == USDC_BASE_ADDRESS.lower():
        raise RuntimeError("Startup guard: TOKEN_SECURITY_PAY_TO cannot be the Base USDC token contract")
    if (
        gas_pay_to
        and norm_token == gas_pay_to.lower()
        and norm_token != GAS_ORACLE_LEGACY_PAY_TO.lower()  # temporary relaxation, see below
    ):
        raise RuntimeError("Startup guard: TOKEN_SECURITY_PAY_TO must not equal gas oracle X402_PAY_TO")
    # TEMPORARY owner-directed relaxation (Bryan Provencal, Sun Dec 20, 2026 10:58 PM ET):
    # "Relax the startup guard and route Token Security Oracle to 0x398e82d93748e54af6434bd854473f95b5de64cc for now".
    # The legacy gas oracle payTo 0x398e...64cc is allowed for now, including when it equals the gas X402_PAY_TO.
    # Zero address and the Base USDC token contract remain strictly blocked above.
