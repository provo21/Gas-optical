#!/usr/bin/env python3
"""G2 Consistency Check: Manifests / OpenAPI / Bazaar / unpaid 402 across all 7 routes."""

from __future__ import annotations

import base64
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

os.environ.setdefault("X402_PAY_TO", "0x398e82d93748e54af6434bd854473f95b5de64cc")
os.environ.setdefault("TOKEN_SECURITY_PAY_TO", "0x1111111111111111111111111111111111111111")

from fastapi.testclient import TestClient
from x402.schemas import SupportedKind, SupportedResponse
import server as srv
import token_security_config as cfg

FORBIDDEN_WHEN_OFF = (
    "recommended_action",
    "trade_size",
    "risk_tolerance",
    "ROUTE_SAFE_POOL",
    "TRADE_WITH_CAP",
    "HOLD_MANUAL_REVIEW",
    "BLOCK_DO_NOT_TRADE",
)

GAS_ROUTES = ["/gas", "/eth-price", "/block-number", "/gas-predict", "/whale-watch", "/x402-test"]


def _install_offline_supported_stub() -> None:
    """Allow CI to verify decoded unpaid 402 headers without live CDP API keys."""
    if os.environ.get("CDP_API_KEY_ID"):
        return
    supported = SupportedResponse(
        kinds=[SupportedKind(x402_version=2, scheme="exact", network="eip155:8453")],
        extensions=["bazaar"],
        signers={},
    )
    srv._facilitator_client.get_supported = lambda: supported  # type: ignore[method-assign]
    srv.server.initialize()


def decode_402_header(hdr: str) -> dict:
    padded = hdr + "=" * (-len(hdr) % 4)
    return json.loads(base64.b64decode(padded).decode("utf-8"))


def run_g2_check() -> list[str]:
    _install_offline_supported_stub()
    errors: list[str] = []
    client = TestClient(srv.app)

    gas_pay_to = srv.PAY_TO.lower()
    sec_pay_to = srv.TOKEN_SECURITY_PAY_TO.lower()
    if gas_pay_to == sec_pay_to:
        errors.append("Gas payTo and token-security payTo must be distinct")

    for path in ("/.well-known/x402", "/.well-known/x402.json", "/x402.json"):
        r = client.get(path)
        if r.status_code != 200:
            errors.append(f"{path} returned {r.status_code}")
            continue
        data = r.json()
        if len(data.get("resources", [])) != 7:
            errors.append(f"{path} expected 7 resources, got {len(data.get('resources', []))}")
        if not cfg.RECOMMENDED_ACTION_ENABLED:
            for forbidden in FORBIDDEN_WHEN_OFF:
                if forbidden in r.text:
                    errors.append(f"{path} advertises forbidden routing token {forbidden!r} while flag OFF")

    r_oracle = client.get("/oracle")
    if r_oracle.status_code != 200:
        errors.append(f"/oracle returned {r_oracle.status_code}")
    else:
        eps = {ep["path"]: ep for ep in r_oracle.json().get("paid_endpoints", [])}
        if len(eps) != 7:
            errors.append(f"/oracle expected 7 paid_endpoints, got {len(eps)}")
        for gr in GAS_ROUTES:
            if eps.get(gr, {}).get("price_usd") != "0.001" or eps.get(gr, {}).get("pay_to", "").lower() != gas_pay_to:
                errors.append(f"/oracle mismatch for {gr}: {eps.get(gr)}")
        ts_ep = eps.get("/v1/token-security", {})
        if ts_ep.get("price_usd") != "0.03" or ts_ep.get("pay_to", "").lower() != sec_pay_to:
            errors.append(f"/oracle mismatch for /v1/token-security: {ts_ep}")
        if not cfg.RECOMMENDED_ACTION_ENABLED:
            for forbidden in FORBIDDEN_WHEN_OFF:
                if forbidden in r_oracle.text:
                    errors.append(f"/oracle advertises {forbidden!r} while flag OFF")

    r_oa = client.get("/openapi.json")
    if r_oa.status_code != 200:
        errors.append(f"/openapi.json returned {r_oa.status_code}")
    else:
        oa = r_oa.json()
        for gr in GAS_ROUTES:
            pi = oa["paths"][gr]["get"].get("x-payment-info", {})
            if pi.get("price") != "0.001" or pi.get("payTo", "").lower() != gas_pay_to:
                errors.append(f"/openapi.json mismatch for {gr}: {pi}")
        pi_ts = oa["paths"]["/v1/token-security"]["get"].get("x-payment-info", {})
        if pi_ts.get("price") != "0.03" or pi_ts.get("payTo", "").lower() != sec_pay_to:
            errors.append(f"/openapi.json mismatch for /v1/token-security: {pi_ts}")
        if not cfg.RECOMMENDED_ACTION_ENABLED:
            for forbidden in FORBIDDEN_WHEN_OFF:
                if forbidden in r_oa.text:
                    errors.append(f"/openapi.json advertises {forbidden!r} while flag OFF")

    for gr in GAS_ROUTES:
        r = client.get(gr)
        if r.status_code != 402:
            errors.append(f"Unpaid {gr} returned {r.status_code}, expected 402")
            continue
        hdr = r.headers.get("payment-required") or r.headers.get("PAYMENT-REQUIRED")
        if not hdr:
            errors.append(f"Unpaid {gr} missing PAYMENT-REQUIRED header")
            continue
        dec = decode_402_header(hdr)
        acc = dec["accepts"][0]
        if acc.get("amount") != "1000" or acc.get("payTo", "").lower() != gas_pay_to:
            errors.append(f"Unpaid {gr} 402 mismatch: {acc}")

    r_ts = client.get("/v1/token-security?chain=base&address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913")
    if r_ts.status_code != 402:
        errors.append(f"Unpaid /v1/token-security returned {r_ts.status_code}, expected 402")
    else:
        hdr = r_ts.headers.get("payment-required") or r_ts.headers.get("PAYMENT-REQUIRED")
        dec = decode_402_header(hdr)
        acc = dec["accepts"][0]
        if acc.get("amount") != "30000" or acc.get("payTo", "").lower() != sec_pay_to:
            errors.append(f"Unpaid /v1/token-security 402 mismatch: {acc}")
        extensions = dec.get("extensions") or {}
        if "bazaar" not in extensions or not isinstance(extensions["bazaar"], dict):
            errors.append("Unpaid /v1/token-security missing Bazaar discovery extension")
        else:
            bazaar = extensions["bazaar"]
            if "bazaar" in bazaar:
                errors.append("Unpaid /v1/token-security has double-nested extensions.bazaar.bazaar")
            if not isinstance(bazaar.get("info"), dict) or not isinstance(bazaar.get("schema"), dict):
                errors.append(f"Unpaid /v1/token-security Bazaar extension missing info/schema keys: {list(bazaar.keys())}")
            else:
                if "input" not in bazaar["info"] or "output" not in bazaar["info"]:
                    errors.append("Unpaid /v1/token-security Bazaar info missing input/output")
                if "properties" not in bazaar["schema"]:
                    errors.append("Unpaid /v1/token-security Bazaar schema missing properties")
        if not cfg.RECOMMENDED_ACTION_ENABLED:
            dec_txt = json.dumps(dec)
            for forbidden in FORBIDDEN_WHEN_OFF:
                if forbidden in dec_txt:
                    errors.append(f"Unpaid /v1/token-security 402 advertises {forbidden!r} while flag OFF")

    return errors


def main() -> int:
    errors = run_g2_check()
    if errors:
        for e in errors:
            print("G2 FAIL:", e)
        return 1
    print("G2 PASS: all 7 routes, manifests, OpenAPI, Bazaar, and decoded 402s are consistent; routing fields hidden while OFF.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
