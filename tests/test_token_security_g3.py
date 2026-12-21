"""Comprehensive G2, G3, and Devil's Advocate L600 (Fixes 1-7) automated test suite."""

from __future__ import annotations

import base64
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

import fakeredis.aioredis
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient
from x402.schemas import SupportedKind, SupportedResponse

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

os.environ["X402_PAY_TO"] = "0x398e82d93748e54af6434bd854473f95b5de64cc"
os.environ["TOKEN_SECURITY_PAY_TO"] = "0x2222222222222222222222222222222222222222"
os.environ["TOKEN_SECURITY_REDIS_URL"] = "redis://127.0.0.1:1/0"  # intentionally unreachable at boot

import server as srv
import token_security_config as cfg
from scripts import check_clearance, check_g2_consistency
from token_security_engine import (
    ChecksUnavailableError,
    TokenNotContractError,
    TokenNotERC20Error,
    compute_verdict_hash,
    score_and_grade,
)
from token_security_store import (
    OnChainNonceStatus,
    ParsedPaymentAuth,
    TokenSecurityPaymentCoordinator,
    TokenSecurityRecoveryStore,
    compute_request_fingerprint,
)

TOKEN_A = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
TOKEN_B = "0x4200000000000000000000000000000000000006"
PAYER_1 = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
NONCE_1 = "0x" + "11" * 32
NONCE_2 = "0x" + "22" * 32
NONCE_3 = "0x" + "33" * 32
NONCE_4 = "0x" + "44" * 32


def make_payment_header(payer: str = PAYER_1, nonce: str = NONCE_1, valid_before: int | None = None) -> str:
    payload = {
        "x402Version": 2,
        "scheme": "exact",
        "network": "eip155:8453",
        "payload": {
            "authorization": {
                "from": payer,
                "to": os.environ["TOKEN_SECURITY_PAY_TO"],
                "value": "30000",
                "validAfter": "0",
                "validBefore": str(valid_before or (int(time.time()) + 300)),
                "nonce": nonce,
            },
            "signature": "0x" + "ab" * 65,
        },
    }
    return base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")


class ToggleableRedis:
    """Wraps fakeredis so tests can toggle Redis UP/DOWN mid-flight (real outage simulation)."""

    def __init__(self, appendonly: str = "yes") -> None:
        self._inner = fakeredis.aioredis.FakeRedis(decode_responses=True)
        self.down = False
        self.appendonly = appendonly

    async def get(self, key: str):
        if self.down:
            raise ConnectionError("Redis stopped")
        return await self._inner.get(key)

    async def set(self, key: str, value: str, nx: bool = False, ex: int | None = None):
        if self.down:
            raise ConnectionError("Redis stopped")
        return await self._inner.set(key, value, nx=nx, ex=ex)

    async def delete(self, key: str):
        if self.down:
            raise ConnectionError("Redis stopped")
        return await self._inner.delete(key)

    async def config_get(self, param: str):
        if self.down:
            raise ConnectionError("Redis stopped")
        return {param: self.appendonly}


class FakeNonceChecker:
    def __init__(self) -> None:
        self.used: dict[tuple[str, str], str] = {}
        self.calls: list[tuple[str, str]] = []

    async def check_nonce_settled(self, payer: str, nonce: str) -> OnChainNonceStatus:
        key = (payer.lower(), nonce.lower())
        self.calls.append(key)
        if key in self.used:
            return OnChainNonceStatus(used=True, settlement_tx=self.used[key])
        return OnChainNonceStatus(used=False)


class FakeFacilitator:
    def __init__(self) -> None:
        self.verify_result: tuple[bool, str | None] = (True, None)
        self.settle_result: tuple[bool, str | None, str | None] = (True, "0x" + "fe" * 32, None)
        self.verify_calls = 0
        self.settle_calls = 0

    async def verify(self, auth: ParsedPaymentAuth, requirements: dict[str, Any]):
        self.verify_calls += 1
        return self.verify_result

    async def settle(self, auth: ParsedPaymentAuth, requirements: dict[str, Any]):
        self.settle_calls += 1
        return self.settle_result


class FakeAnalyzer:
    def __init__(self) -> None:
        self.error: Exception | None = None
        self.calls = 0

    async def analyze(self, address: str, *, public_url: str) -> dict[str, Any]:
        self.calls += 1
        if self.error is not None:
            raise self.error
        return {
            "schema_version": "1.0",
            "chain": "base",
            "chain_id": 8453,
            "token": {"address": address, "name": "USD Coin", "symbol": "USDC", "decimals": 6, "is_contract": True},
            "grade": "CLEAR",
            "verdict": "SAFE",
            "risk_score": 0,
            "summary": "Grade CLEAR (SAFE, risk_score 0/100): No risk flags detected.",
            "reason_codes": [],
            "evidence": [],
            "checks": [{"name": "contract_code", "status": "completed"}],
            "freshness": {"block_number": 72330000, "checked_at": "2026-12-19T05:00:00Z", "cache_ttl_seconds": 60, "from_cache": False, "checks_completed": 1, "checks_failed": 0},
            "verdict_hash": "0x" + "aa" * 32,
            "methodology_url": f"{public_url}/v1/token-security/methodology",
            "disclaimer": "Automated on-chain signal, not financial advice.",
        }


def make_coordinator(appendonly: str = "yes"):
    fake_redis = ToggleableRedis(appendonly=appendonly)
    store = TokenSecurityRecoveryStore(redis_client=fake_redis)
    checker = FakeNonceChecker()
    fac = FakeFacilitator()
    analyzer = FakeAnalyzer()
    coord = TokenSecurityPaymentCoordinator(
        store=store,
        nonce_checker=checker,
        facilitator=fac,
        analyzer=analyzer,
        pay_to=os.environ["TOKEN_SECURITY_PAY_TO"],
        public_url="https://gas-optical-production-30aa.up.railway.app",
        bazaar_extension=srv.TOKEN_SECURITY_BAZAAR_EXTENSION,
    )
    return coord, fake_redis, store, checker, fac, analyzer


# ---------------------------------------------------------------------------
# G3-1: Startup & Redis isolation (/gas routes completely unaffected by Redis)
# ---------------------------------------------------------------------------
def test_g3_gas_routes_unaffected_when_redis_stopped():
    supported = SupportedResponse(
        kinds=[SupportedKind(x402_version=2, scheme="exact", network="eip155:8453")],
        extensions=["bazaar"],
        signers={},
    )
    srv._facilitator_client.get_supported = lambda: supported  # type: ignore[method-assign]
    srv.server.initialize()
    client = TestClient(srv.app)

    # Even though TOKEN_SECURITY_REDIS_URL points to dead port 1, all 6 gas routes serve 402 normally
    for path in ("/gas", "/eth-price", "/block-number", "/gas-predict", "/whale-watch", "/x402-test"):
        r = client.get(path)
        assert r.status_code == 402, f"{path} failed with {r.status_code} while Redis unreachable"
    assert client.get("/oracle").status_code == 200
    assert client.get("/v1/token-security/methodology").status_code == 200
    # Non-canonical path gets 404 before 402
    assert client.get("/v1/token-security/").status_code == 404


# ---------------------------------------------------------------------------
# G3-2 & L600 Fix 5: Fresh paid call with Redis down -> free 503, NO settlement
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_l600_fix5_fresh_paid_call_with_redis_down_returns_free_503():
    coord, fake_redis, _store, checker, fac, _analyzer = make_coordinator()
    fake_redis.down = True

    resp = await coord.handle_request(
        chain="base",
        address=TOKEN_A,
        query_params={"chain": "base", "address": TOKEN_A},
        payment_header=make_payment_header(PAYER_1, NONCE_1),
        resource_url="https://gas-optical-production-30aa.up.railway.app/v1/token-security",
    )
    assert resp.status_code == 503
    body = json.loads(resp.body)
    assert body["settled"] is False
    assert body["reason"] == "RECOVERY_STORE_UNAVAILABLE"
    assert fac.verify_calls == 0
    assert fac.settle_calls == 0
    # Verified nonce was checked on-chain BEFORE returning 503 (L600 Fix 1)
    assert len(checker.calls) == 1


# ---------------------------------------------------------------------------
# G3-3 & L600 Fix 5: Cached retry of settled call with Redis down -> 200 + X-Recovered-Response
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_l600_fix5_cached_retry_served_from_memory_when_redis_stopped():
    coord, fake_redis, _store, _checker, fac, _analyzer = make_coordinator()
    hdr = make_payment_header(PAYER_1, NONCE_1)

    # First call succeeds while Redis is UP
    r1 = await coord.handle_request(
        chain="base",
        address=TOKEN_A,
        query_params={"chain": "base", "address": TOKEN_A},
        payment_header=hdr,
        resource_url="https://gas-optical-production-30aa.up.railway.app/v1/token-security",
    )
    assert r1.status_code == 200
    assert fac.settle_calls == 1

    # Now STOP Redis completely!
    fake_redis.down = True

    # Retry with same nonce + matching fingerprint -> served from memory with X-Recovered-Response: true, NO new settlement
    r2 = await coord.handle_request(
        chain="base",
        address=TOKEN_A,
        query_params={"chain": "base", "address": TOKEN_A},
        payment_header=hdr,
        resource_url="https://gas-optical-production-30aa.up.railway.app/v1/token-security",
    )
    assert r2.status_code == 200
    assert r2.headers.get("X-Recovered-Response") == "true"
    assert fac.settle_calls == 1

    # Retry with same nonce + DIFFERENT token address -> 409 idempotency_conflict
    r3 = await coord.handle_request(
        chain="base",
        address=TOKEN_B,
        query_params={"chain": "base", "address": TOKEN_B},
        payment_header=hdr,
        resource_url="https://gas-optical-production-30aa.up.railway.app/v1/token-security",
    )
    assert r3.status_code == 409
    assert json.loads(r3.body)["error"] == "idempotency_conflict"
    assert fac.settle_calls == 1


# ---------------------------------------------------------------------------
# G3-4 & L600 Fix 1: Already-used nonce with Redis down & memory gone -> bypass 503, return 409
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_l600_fix1_used_nonce_bypasses_503_gate_when_redis_down():
    coord, fake_redis, store, checker, fac, _analyzer = make_coordinator()
    fake_redis.down = True
    store.clear_memory_settled()
    # Nonce was settled on-chain previously
    tx = "0x" + "99" * 32
    checker.used[(PAYER_1, NONCE_2)] = tx

    resp = await coord.handle_request(
        chain="base",
        address=TOKEN_A,
        query_params={"chain": "base", "address": TOKEN_A},
        payment_header=make_payment_header(PAYER_1, NONCE_2),
        resource_url="https://gas-optical-production-30aa.up.railway.app/v1/token-security",
    )
    assert resp.status_code == 409
    body = json.loads(resp.body)
    assert body["settled"] is True
    assert body["result_unavailable"] is True
    assert body["settlement_tx"] == tx
    assert body["nonce"] == NONCE_2
    assert fac.settle_calls == 0


# ---------------------------------------------------------------------------
# G3-5 & L600 Fix 2: Crash window (settled on-chain, no SETTLED write, PENDING expired) -> 409
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_l600_fix2_crash_window_recovers_to_409_via_onchain_lookup():
    coord, _fake_redis, _store, checker, fac, _analyzer = make_coordinator()
    tx = "0x" + "cc" * 32
    # Simulate: settlement confirmed on-chain before crash; PENDING expired; facilitator rejects used nonce
    checker.used[(PAYER_1, NONCE_3)] = tx
    fac.settle_result = (False, None, "authorization_already_used")

    resp = await coord.handle_request(
        chain="base",
        address=TOKEN_A,
        query_params={"chain": "base", "address": TOKEN_A},
        payment_header=make_payment_header(PAYER_1, NONCE_3),
        resource_url="https://gas-optical-production-30aa.up.railway.app/v1/token-security",
    )
    assert resp.status_code == 409
    body = json.loads(resp.body)
    assert body["settled"] is True
    assert body["result_unavailable"] is True
    assert body["settlement_tx"] == tx


# ---------------------------------------------------------------------------
# G3-6 & L600 Fix 3: Failed settlement immediately clears PENDING (no 202 for dead payment)
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_l600_fix3_failed_settlement_clears_pending_immediately():
    coord, _fake_redis, store, _checker, fac, _analyzer = make_coordinator()
    fac.settle_result = (False, None, "insufficient_funds")

    r1 = await coord.handle_request(
        chain="base",
        address=TOKEN_A,
        query_params={"chain": "base", "address": TOKEN_A},
        payment_header=make_payment_header(PAYER_1, NONCE_4),
        resource_url="https://gas-optical-production-30aa.up.railway.app/v1/token-security",
    )
    assert r1.status_code == 402
    assert json.loads(r1.body)["settled"] is False

    # PENDING must already be gone from Redis!
    rec = await store.get_record(PAYER_1, NONCE_4)
    assert rec is None

    # Immediate retry does NOT get 202; once buyer fixes funds, it settles cleanly!
    fac.settle_result = (True, "0x" + "dd" * 32, None)
    r2 = await coord.handle_request(
        chain="base",
        address=TOKEN_A,
        query_params={"chain": "base", "address": TOKEN_A},
        payment_header=make_payment_header(PAYER_1, NONCE_4),
        resource_url="https://gas-optical-production-30aa.up.railway.app/v1/token-security",
    )
    assert r2.status_code == 200


# ---------------------------------------------------------------------------
# G3-7 & L600 Fix 4: PENDING checks request fingerprint (202 match, 409 conflict)
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_l600_fix4_pending_checks_fingerprint_202_and_409():
    coord, _fake_redis, store, _checker, fac, _analyzer = make_coordinator()
    fp_a = compute_request_fingerprint("base", TOKEN_A.lower())
    acquired = await store.try_write_pending(payer=PAYER_1, nonce=NONCE_1, fingerprint=fp_a, ttl_seconds=300)
    assert acquired is True

    # Matching fingerprint while PENDING -> HTTP 202
    r_match = await coord.handle_request(
        chain="base",
        address=TOKEN_A,
        query_params={"chain": "base", "address": TOKEN_A},
        payment_header=make_payment_header(PAYER_1, NONCE_1),
        resource_url="https://gas-optical-production-30aa.up.railway.app/v1/token-security",
    )
    assert r_match.status_code == 202
    assert json.loads(r_match.body)["status"] == "pending"

    # Different token (different fingerprint) with same nonce -> HTTP 409 idempotency_conflict
    r_diff = await coord.handle_request(
        chain="base",
        address=TOKEN_B,
        query_params={"chain": "base", "address": TOKEN_B},
        payment_header=make_payment_header(PAYER_1, NONCE_1),
        resource_url="https://gas-optical-production-30aa.up.railway.app/v1/token-security",
    )
    assert r_diff.status_code == 409
    assert json.loads(r_diff.body)["error"] == "idempotency_conflict"
    assert fac.settle_calls == 0


# ---------------------------------------------------------------------------
# G3-8: Redis AOF check (CONFIG GET appendonly == yes)
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_g3_redis_appendonly_check():
    _, _, store_yes, _, _, _ = make_coordinator(appendonly="yes")
    ok_yes, val_yes = await store_yes.check_appendonly()
    assert ok_yes is True and val_yes == "yes"

    _, _, store_no, _, _, _ = make_coordinator(appendonly="no")
    ok_no, val_no = await store_no.check_appendonly()
    assert ok_no is False and val_no == "no"


# ---------------------------------------------------------------------------
# G3-9: Grade labels, flag OFF behavior, uncharged 400/404/422/503, payTo guard
# ---------------------------------------------------------------------------
def test_grade_labels_precedence_and_verdict_hash():
    assert score_and_grade([]) == (0, "CLEAR", "SAFE")
    assert score_and_grade([{"code": "LP_UNLOCKED"}, {"code": "OWNER_NOT_RENOUNCED"}]) == (35, "WATCH", "CAUTION")
    # Any high code overrides to at least RISK (score >= 60)
    assert score_and_grade([{"code": "OWNER_CAN_PAUSE"}]) == (60, "RISK", "DANGER")
    # Any critical code overrides to TOXIC (score >= 85)
    assert score_and_grade([{"code": "HONEYPOT_SELL_REVERT"}]) == (90, "TOXIC", "DANGER")

    h1 = compute_verdict_hash(schema_version="1.0", chain_id=8453, token_address_lower=TOKEN_A.lower(), block_number=100, grade="CLEAR", verdict="SAFE", risk_score=0, reason_codes=[])
    h2 = compute_verdict_hash(schema_version="1.0", chain_id=8453, token_address_lower=TOKEN_A.lower(), block_number=100, grade="CLEAR", verdict="SAFE", risk_score=0, reason_codes=[])
    assert h1 == h2 and h1.startswith("0x") and len(h1) == 66


@pytest.mark.asyncio
async def test_flag_off_rejects_trade_params_free_400_and_uncharged_errors():
    coord, _fake_redis, store, _checker, fac, analyzer = make_coordinator()
    assert cfg.RECOMMENDED_ACTION_ENABLED is False

    # trade_size / risk_tolerance -> free 400 before payment
    r_trade = await coord.handle_request(
        chain="base",
        address=TOKEN_A,
        query_params={"chain": "base", "address": TOKEN_A, "trade_size": "1000"},
        payment_header=None,
        resource_url="https://gas-optical-production-30aa.up.railway.app/v1/token-security",
    )
    assert r_trade.status_code == 400
    assert "omit trade_size and risk_tolerance" in json.loads(r_trade.body)["detail"]

    # Non-base chain -> free 400
    r_sol = await coord.handle_request(
        chain="solana",
        address=TOKEN_A,
        query_params={"chain": "solana", "address": TOKEN_A},
        payment_header=None,
        resource_url="https://gas-optical-production-30aa.up.railway.app/v1/token-security",
    )
    assert r_sol.status_code == 400

    # Uncharged 404 / 422 / 503 UNKNOWN must clear PENDING and NEVER settle
    for err, expected_status in [
        (TokenNotContractError("no code"), 404),
        (TokenNotERC20Error("not erc20"), 422),
        (ChecksUnavailableError("goplus down"), 503),
    ]:
        analyzer.error = err
        r = await coord.handle_request(
            chain="base",
            address=TOKEN_A,
            query_params={"chain": "base", "address": TOKEN_A},
            payment_header=make_payment_header(PAYER_1, NONCE_1),
            resource_url="https://gas-optical-production-30aa.up.railway.app/v1/token-security",
        )
        assert r.status_code == expected_status
        assert json.loads(r.body)["settled"] is False
        assert await store.get_record(PAYER_1, NONCE_1) is None
    assert fac.settle_calls == 0


def test_startup_guard_blocks_payto_collision():
    # Temporary owner-directed relaxation (Dec 20, 2026): legacy gas payTo 0x398e...64cc allowed for now.
    cfg.validate_pay_to_isolation(cfg.GAS_ORACLE_LEGACY_PAY_TO, "0x9999999999999999999999999999999999999999")
    cfg.validate_pay_to_isolation(cfg.GAS_ORACLE_LEGACY_PAY_TO.upper().replace("0X", "0x"), cfg.GAS_ORACLE_LEGACY_PAY_TO)
    with pytest.raises(RuntimeError):
        cfg.validate_pay_to_isolation("0x1111111111111111111111111111111111111111", "0x1111111111111111111111111111111111111111")
    cfg.validate_pay_to_isolation("0x2222222222222222222222222222222222222222", cfg.GAS_ORACLE_LEGACY_PAY_TO)


# ---------------------------------------------------------------------------
# L600 Fix 6: Clearance Governance Gate (Ed25519 signature verification)
# ---------------------------------------------------------------------------
def test_l600_fix6_clearance_governance_gate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    # Flag OFF -> passes
    ok, _ = check_clearance.verify_clearance(tmp_path / "missing.json")
    assert ok is True

    # Flag ON + missing file -> FAILS
    monkeypatch.setattr(cfg, "RECOMMENDED_ACTION_ENABLED", True)
    ok_missing, _ = check_clearance.verify_clearance(tmp_path / "missing.json")
    assert ok_missing is False

    # Generate test owner Ed25519 keypair
    priv = Ed25519PrivateKey.generate()
    pub_pem = priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    pinned_path = tmp_path / "bryan_public_key.pem"

    payload = {"action": "ENABLE_RECOMMENDED_ACTION", "attorney_review_cleared": True, "signed_by": "test-owner"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    good_sig = base64.b64encode(priv.sign(canonical)).decode("ascii")

    good_file = tmp_path / "good.json"
    good_file.write_text(json.dumps({"payload": payload, "signature_b64": good_sig}))

    # DA L632 O2: Env-var-only key MUST FAIL when git-tracked clearance/bryan_public_key.pem is missing
    monkeypatch.setenv("BRYAN_CLEARANCE_PUBLIC_KEY", pub_pem.decode("utf-8"))
    ok_env_only, msg_env_only = check_clearance.verify_clearance(good_file, pinned_pubkey_path=tmp_path / "missing_key.pem")
    assert ok_env_only is False and "not pinned" in msg_env_only

    # Write pinned key file
    pinned_path.write_bytes(pub_pem)

    # Forged signature -> FAILS
    bad_file = tmp_path / "bad.json"
    bad_file.write_text(json.dumps({"payload": payload, "signature_b64": base64.b64encode(b"0" * 64).decode("ascii")}))
    ok_bad, _ = check_clearance.verify_clearance(bad_file, pinned_pubkey_path=pinned_path)
    assert ok_bad is False

    # Valid owner-signed clearance file verified against pinned PEM -> PASSES
    ok_good, _ = check_clearance.verify_clearance(good_file, pinned_pubkey_path=pinned_path)
    assert ok_good is True


# ---------------------------------------------------------------------------
# G2: Full manifest / OpenAPI / Bazaar / 7-route unpaid 402 consistency check
# ---------------------------------------------------------------------------
def test_g2_full_consistency():
    errors = check_g2_consistency.run_g2_check()
    assert errors == [], f"G2 consistency errors: {errors}"


# ---------------------------------------------------------------------------
# Post-audit hardening tests (DA L617 O2/O3, Ripsaw HIGH-1..4/MED-1, XTRS D2, HBCT H1/H3)
# ---------------------------------------------------------------------------
def test_startup_guard_blocks_usdc_contract_xtrs_d2():
    with pytest.raises(RuntimeError):
        cfg.validate_pay_to_isolation(cfg.USDC_BASE_ADDRESS, cfg.GAS_ORACLE_LEGACY_PAY_TO)


def test_clearance_pinned_file_overrides_env_da_o3(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(cfg, "RECOMMENDED_ACTION_ENABLED", True)
    pinned_priv = Ed25519PrivateKey.generate()
    pinned_pub = pinned_priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    pinned_path = tmp_path / "bryan_public_key.pem"
    pinned_path.write_bytes(pinned_pub)

    attacker_priv = Ed25519PrivateKey.generate()
    attacker_pub = attacker_priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode("utf-8")
    monkeypatch.setenv("BRYAN_CLEARANCE_PUBLIC_KEY", attacker_pub)

    payload = {"action": "ENABLE_RECOMMENDED_ACTION", "attorney_review_cleared": True, "signed_by": "test-owner"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    attacker_sig = base64.b64encode(attacker_priv.sign(canonical)).decode("ascii")
    clr = tmp_path / "clearance.json"
    clr.write_text(json.dumps({"payload": payload, "signature_b64": attacker_sig}))

    ok_attacker, _ = check_clearance.verify_clearance(clr, pinned_pubkey_path=pinned_path)
    assert ok_attacker is False  # Pinned git file MUST reject env-var attacker key

    real_sig = base64.b64encode(pinned_priv.sign(canonical)).decode("ascii")
    clr.write_text(json.dumps({"payload": payload, "signature_b64": real_sig}))
    ok_real, _ = check_clearance.verify_clearance(clr, pinned_pubkey_path=pinned_path)
    assert ok_real is True


@pytest.mark.asyncio
async def test_pending_ttl_bounded_and_unexpired_pending_checks_onchain_da_o2():
    coord, fake_redis, store, checker, _fac, _analyzer = make_coordinator()
    nonce = "0x" + "91" * 32
    checker.used[(PAYER_1.lower(), nonce)] = "0xdeadbeef"

    fp = compute_request_fingerprint("base", TOKEN_A.lower())
    await store.try_write_pending(
        payer=PAYER_1,
        nonce=nonce,
        fingerprint=fp,
        ttl_seconds=99_999_999,
        chain="base",
        address=TOKEN_A.lower(),
    )
    ttl = await fake_redis._inner.ttl(store.key_for(PAYER_1, nonce))
    assert 0 < ttl <= cfg.TOKEN_SECURITY_MAX_PENDING_TTL_SECONDS

    # DA O2(b)+(f): Retry while PENDING is unexpired and nonce is already settled on-chain -> immediate 409 with original_request & Retry-After
    resp = await coord.handle_request(
        chain="base",
        address=TOKEN_A,
        query_params={"chain": "base", "address": TOKEN_A},
        payment_header=make_payment_header(PAYER_1, nonce),
        resource_url="https://example.test/v1/token-security",
    )
    assert resp.status_code == 409
    assert resp.headers.get("retry-after") == "60"
    body = json.loads(resp.body)
    assert body["settled"] is True
    assert body["settlement_tx"] == "0xdeadbeef"
    assert body["original_request"] == {"chain": "base", "address": TOKEN_A.lower()}


@pytest.mark.asyncio
async def test_rpc_failure_never_claims_settled_false_da_o2c_ripsaw_high1():
    class BrokenNonceChecker:
        async def check_nonce_settled(self, payer: str, nonce: str) -> OnChainNonceStatus:
            raise RuntimeError("Base RPC 429 rate limited")

    coord, fake_redis, _store, _checker, _fac, _analyzer = make_coordinator()
    fake_redis.down = True
    coord.nonce_checker = BrokenNonceChecker()
    resp = await coord.handle_request(
        chain="base",
        address=TOKEN_A,
        query_params={"chain": "base", "address": TOKEN_A},
        payment_header=make_payment_header(PAYER_1, "0x" + "92" * 32),
        resource_url="https://example.test/v1/token-security",
    )
    assert resp.status_code == 503
    body = json.loads(resp.body)
    assert body["settled"] is None
    assert body["reason"] == "RECOVERY_AND_RPC_UNAVAILABLE"


@pytest.mark.asyncio
async def test_unexpected_analyzer_exception_clears_pending_da_o2e_and_settle_timeout_ripsaw_high2():
    coord, _fake_redis, store, _checker, fac, analyzer = make_coordinator()
    nonce1 = "0x" + "93" * 32
    analyzer.error = ValueError("malformed upstream float")

    resp = await coord.handle_request(
        chain="base",
        address=TOKEN_A,
        query_params={"chain": "base", "address": TOKEN_A},
        payment_header=make_payment_header(PAYER_1, nonce1),
        resource_url="https://example.test/v1/token-security",
    )
    assert resp.status_code == 503
    assert json.loads(resp.body)["settled"] is False
    assert await store.get_record(PAYER_1, nonce1) is None  # PENDING cleaned up!

    # Ripsaw HIGH-2: Ambiguous settle timeout keeps PENDING and returns 503 settled:None
    analyzer.error = None
    nonce2 = "0x" + "94" * 32
    fac.settle_result = (False, None, "facilitator_settle_timeout")
    resp2 = await coord.handle_request(
        chain="base",
        address=TOKEN_A,
        query_params={"chain": "base", "address": TOKEN_A},
        payment_header=make_payment_header(PAYER_1, nonce2),
        resource_url="https://example.test/v1/token-security",
    )
    assert resp2.status_code == 503
    assert json.loads(resp2.body)["settled"] is None
    assert await store.get_record(PAYER_1, nonce2) is not None  # PENDING retained!


@pytest.mark.asyncio
async def test_lease_safe_delete_pending_ripsaw_high3_and_aof_gate_da_o3():
    coord, _fake_redis, store, _checker, _fac, _analyzer = make_coordinator(appendonly="no")
    nonce = "0x" + "95" * 32
    fp = compute_request_fingerprint("base", TOKEN_A.lower())

    await store.try_write_pending(payer=PAYER_1, nonce=nonce, fingerprint=fp, ttl_seconds=60, lease_id="lease-B")
    # Slow worker with stale lease-A MUST NOT delete lease-B
    await store.delete_pending(PAYER_1, nonce, lease_id="lease-A")
    rec = await store.get_record(PAYER_1, nonce)
    assert rec is not None and rec["lease_id"] == "lease-B"

    # Write SETTLED -> delete_pending MUST NOT delete SETTLED
    await store.write_settled(payer=PAYER_1, nonce=nonce, fingerprint=fp, tx_hash="0x1", response_body={"ok": True})
    await store.delete_pending(PAYER_1, nonce, lease_id="lease-B")
    rec2 = await store.get_record(PAYER_1, nonce)
    assert rec2 is not None and rec2["state"] == "SETTLED"

    # DA O3: enforce_aof=True blocks fresh paid calls when appendonly != yes
    coord.enforce_aof = True
    resp = await coord.handle_request(
        chain="base",
        address=TOKEN_A,
        query_params={"chain": "base", "address": TOKEN_A},
        payment_header=make_payment_header(PAYER_1, "0x" + "96" * 32),
        resource_url="https://example.test/v1/token-security",
    )
    assert resp.status_code == 503
    assert json.loads(resp.body)["reason"] == "REDIS_AOF_DISABLED"


def test_parse_payment_header_hardening_ripsaw_med1_and_methodology_hbct_h1():
    from token_security_store import parse_payment_header
    from token_security_engine import get_methodology_payload

    for bad in ("[]", '"hello"', '{"payload": "not-a-dict"}', '{"authorization": {"from": "0x" + "z"*40, "nonce": "0x" + "a"*64}}'):
        with pytest.raises(ValueError):
            parse_payment_header(bad)

    parsed = parse_payment_header(json.dumps({"authorization": {"from": PAYER_1, "nonce": "0x" + "97" * 32, "validBefore": 0}}))
    assert parsed.valid_before == 0

    meth = get_methodology_payload()
    bands = {b["grade"]: b["rule"] for b in meth["grade_bands"]}
    assert "0-24" in bands["CLEAR"] and "no high or critical" in bands["CLEAR"].lower()
    assert "25-59" in bands["WATCH"] and "no high or critical" in bands["WATCH"].lower()


@pytest.mark.asyncio
async def test_facilitator_adapter_real_http_client_contract_rte_blocker1():
    """Verify X402FacilitatorAdapter passes real Pydantic models to HTTPFacilitatorClient (RTE BLOCKER-1)."""
    from x402.http import HTTPFacilitatorClient
    from x402.schemas import SettleResponse, VerifyResponse
    from token_security_facilitator import X402FacilitatorAdapter
    from token_security_store import build_payment_required_payload, parse_payment_header

    real_client = HTTPFacilitatorClient()
    captured: list[tuple[str, int, dict, dict]] = []

    async def fake_verify_http(version, pay_dict, req_dict):
        captured.append(("verify", version, pay_dict, req_dict))
        return VerifyResponse(is_valid=True, payer=PAYER_1)

    async def fake_settle_http(version, pay_dict, req_dict):
        captured.append(("settle", version, pay_dict, req_dict))
        return SettleResponse(success=True, transaction="0x" + "ab" * 32, network="eip155:8453", payer=PAYER_1)

    real_client._verify_http = fake_verify_http  # type: ignore[method-assign]
    real_client._settle_http = fake_settle_http  # type: ignore[method-assign]

    adapter = X402FacilitatorAdapter(real_client)
    auth = parse_payment_header(make_payment_header(PAYER_1, NONCE_1))
    req = build_payment_required_payload(
        resource_url="https://example.test/v1/token-security",
        pay_to=os.environ["TOKEN_SECURITY_PAY_TO"],
        bazaar_extension={},
    )["accepts"][0]

    v_ok, v_err = await adapter.verify(auth, req)
    assert v_ok is True and v_err is None

    s_ok, s_tx, s_err = await adapter.settle(auth, req)
    assert s_ok is True and s_tx == "0x" + "ab" * 32 and s_err is None
    assert len(captured) == 2
    assert captured[0][1] == 2 and captured[1][1] == 2


# ---------------------------------------------------------------------------
# DA L632 Post-Patch Regression Tests (O1: Bazaar nesting, production AOF, 402 error headers; O2: pinned key)
# ---------------------------------------------------------------------------
def test_l632_o1_bazaar_not_double_nested_and_production_aof_enabled():
    from token_security_store import build_payment_required_payload

    payload = build_payment_required_payload(
        resource_url="https://gas-optical-production-30aa.up.railway.app/v1/token-security",
        pay_to=os.environ["TOKEN_SECURITY_PAY_TO"],
        bazaar_extension=srv.TOKEN_SECURITY_BAZAAR_EXTENSION,
    )
    bazaar = payload["extensions"]["bazaar"]
    assert "bazaar" not in bazaar, f"Double-nested extensions.bazaar.bazaar: {list(bazaar.keys())}"
    assert isinstance(bazaar.get("info"), dict) and "input" in bazaar["info"] and "output" in bazaar["info"]
    assert isinstance(bazaar.get("schema"), dict) and "properties" in bazaar["schema"]

    # Production coordinator MUST have enforce_aof=True wired on by default
    assert srv.token_security_coordinator.enforce_aof is True


@pytest.mark.asyncio
async def test_l632_o1_aof_default_enforced_pass_and_fail_closed():
    # appendonly=yes -> passes by default (enforce_aof defaults to True)
    coord_ok, _r1, _s1, _c1, fac_ok, _a1 = make_coordinator(appendonly="yes")
    assert coord_ok.enforce_aof is True
    r_ok = await coord_ok.handle_request(
        chain="base",
        address=TOKEN_A,
        query_params={"chain": "base", "address": TOKEN_A},
        payment_header=make_payment_header(PAYER_1, "0x" + "a1" * 32),
        resource_url="https://gas-optical-production-30aa.up.railway.app/v1/token-security",
    )
    assert r_ok.status_code == 200
    assert fac_ok.settle_calls == 1

    # appendonly=no -> fails closed with 503 REDIS_AOF_DISABLED without calling settle
    coord_no, _r2, _s2, _c2, fac_no, _a2 = make_coordinator(appendonly="no")
    assert coord_no.enforce_aof is True
    r_no = await coord_no.handle_request(
        chain="base",
        address=TOKEN_A,
        query_params={"chain": "base", "address": TOKEN_A},
        payment_header=make_payment_header(PAYER_1, "0x" + "a2" * 32),
        resource_url="https://gas-optical-production-30aa.up.railway.app/v1/token-security",
    )
    assert r_no.status_code == 503
    assert json.loads(r_no.body)["reason"] == "REDIS_AOF_DISABLED"
    assert fac_no.settle_calls == 0


@pytest.mark.asyncio
async def test_l632_o1_error_402s_include_valid_payment_required_header():
    # 1. payment_verification_failed 402 MUST include PAYMENT-REQUIRED header
    coord_v, _r1, _s1, _c1, fac_v, _a1 = make_coordinator(appendonly="yes")
    fac_v.verify_result = (False, "invalid signature")
    rv = await coord_v.handle_request(
        chain="base",
        address=TOKEN_A,
        query_params={"chain": "base", "address": TOKEN_A},
        payment_header=make_payment_header(PAYER_1, "0x" + "a3" * 32),
        resource_url="https://gas-optical-production-30aa.up.railway.app/v1/token-security",
    )
    assert rv.status_code == 402
    assert json.loads(rv.body)["error"] == "payment_verification_failed"
    hdr_v = rv.headers.get("payment-required") or rv.headers.get("PAYMENT-REQUIRED")
    assert hdr_v, "payment_verification_failed 402 missing PAYMENT-REQUIRED header"
    dec_v = json.loads(base64.b64decode(hdr_v).decode("utf-8"))
    assert "bazaar" not in dec_v["extensions"]["bazaar"]
    assert "info" in dec_v["extensions"]["bazaar"] and "schema" in dec_v["extensions"]["bazaar"]

    # 2. settlement_failed 402 MUST include PAYMENT-REQUIRED header
    coord_s, _r2, _s2, _c2, fac_s, _a2 = make_coordinator(appendonly="yes")
    fac_s.settle_result = (False, None, "insufficient funds")
    rs = await coord_s.handle_request(
        chain="base",
        address=TOKEN_A,
        query_params={"chain": "base", "address": TOKEN_A},
        payment_header=make_payment_header(PAYER_1, "0x" + "a4" * 32),
        resource_url="https://gas-optical-production-30aa.up.railway.app/v1/token-security",
    )
    assert rs.status_code == 402
    assert json.loads(rs.body)["error"] == "settlement_failed"
    hdr_s = rs.headers.get("payment-required") or rs.headers.get("PAYMENT-REQUIRED")
    assert hdr_s, "settlement_failed 402 missing PAYMENT-REQUIRED header"
    dec_s = json.loads(base64.b64decode(hdr_s).decode("utf-8"))
    assert "bazaar" not in dec_s["extensions"]["bazaar"]
    assert "info" in dec_s["extensions"]["bazaar"] and "schema" in dec_s["extensions"]["bazaar"]


def test_startup_guard_still_blocks_zero_and_usdc_after_relaxation():
    for gas in (cfg.GAS_ORACLE_LEGACY_PAY_TO, "0x9999999999999999999999999999999999999999", ""):
        with pytest.raises(RuntimeError):
            cfg.validate_pay_to_isolation(cfg.ZERO_ADDRESS, gas)
        with pytest.raises(RuntimeError):
            cfg.validate_pay_to_isolation(cfg.USDC_BASE_ADDRESS, gas)
        with pytest.raises(RuntimeError):
            cfg.validate_pay_to_isolation(cfg.USDC_BASE_ADDRESS.lower(), gas)
