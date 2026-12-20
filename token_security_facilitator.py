"""CDP x402 facilitator adapter for /v1/token-security."""

from __future__ import annotations

import asyncio
from typing import Any

from x402.schemas import (
    PaymentPayload,
    PaymentPayloadV1,
    PaymentRequirements,
    PaymentRequirementsV1,
)

from token_security_config import TOKEN_SECURITY_HTTP_TIMEOUT_SECONDS
from token_security_store import ParsedPaymentAuth


def _coerce_x402_models(
    auth: ParsedPaymentAuth,
    requirements: dict[str, Any] | PaymentRequirements | PaymentRequirementsV1,
) -> tuple[PaymentPayload | PaymentPayloadV1, PaymentRequirements | PaymentRequirementsV1]:
    """Convert raw dicts into x402 Pydantic models expected by HTTPFacilitatorClient (RTE BLOCKER-1)."""
    raw_payload = dict(auth.payload)
    version = int(raw_payload.get("x402Version") or raw_payload.get("x402_version") or 2)

    if isinstance(requirements, (PaymentRequirements, PaymentRequirementsV1)):
        req_model = requirements
    elif version == 1:
        req_model = PaymentRequirementsV1.model_validate(requirements)
    else:
        req_model = PaymentRequirements.model_validate(requirements)

    if version == 1:
        pay_model: PaymentPayload | PaymentPayloadV1 = PaymentPayloadV1.model_validate(raw_payload)
    else:
        if "accepted" not in raw_payload:
            raw_payload["accepted"] = req_model.model_dump(by_alias=True, exclude_none=True)
        pay_model = PaymentPayload.model_validate(raw_payload)

    return pay_model, req_model


class X402FacilitatorAdapter:
    """Wraps x402.http.HTTPFacilitatorClient so /v1/token-security uses the
    exact same CDP facilitator authentication as the gas oracle routes, with
    Pydantic model coercion (RTE BLOCKER-1) and explicit bounded timeouts."""

    def __init__(self, facilitator_client: Any, timeout: float = TOKEN_SECURITY_HTTP_TIMEOUT_SECONDS) -> None:
        self._client = facilitator_client
        self._timeout = timeout

    async def verify(self, auth: ParsedPaymentAuth, requirements: dict[str, Any]) -> tuple[bool, str | None]:
        try:
            pay_model, req_model = _coerce_x402_models(auth, requirements)
            res = await asyncio.wait_for(self._client.verify(pay_model, req_model), timeout=self._timeout)
            is_valid = getattr(res, "is_valid", None)
            if is_valid is None and isinstance(res, dict):
                is_valid = bool(res.get("isValid") or res.get("is_valid"))
            reason = getattr(res, "invalid_reason", None)
            if reason is None and isinstance(res, dict):
                reason = res.get("invalidReason") or res.get("invalid_reason")
            return bool(is_valid), reason
        except asyncio.TimeoutError:
            return False, "facilitator_verify_timeout"
        except Exception as exc:
            return False, str(exc)

    async def settle(self, auth: ParsedPaymentAuth, requirements: dict[str, Any]) -> tuple[bool, str | None, str | None]:
        try:
            pay_model, req_model = _coerce_x402_models(auth, requirements)
            res = await asyncio.wait_for(self._client.settle(pay_model, req_model), timeout=self._timeout)
            success = getattr(res, "success", None)
            if success is None and isinstance(res, dict):
                success = bool(res.get("success"))
            tx = getattr(res, "transaction", None)
            if tx is None and isinstance(res, dict):
                tx = res.get("transaction") or res.get("txHash")
            err = getattr(res, "error_reason", None)
            if err is None and isinstance(res, dict):
                err = res.get("errorReason") or res.get("error")
            return bool(success), tx, err
        except asyncio.TimeoutError:
            return False, None, "facilitator_settle_timeout"
        except Exception as exc:
            return False, None, f"facilitator_transport_error: {exc}"
