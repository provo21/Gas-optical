#!/usr/bin/env python3
"""CI clearance gate for RECOMMENDED_ACTION_ENABLED.

Single trust-root policy (DA L632 O2 hardening):
- When RECOMMENDED_ACTION_ENABLED is False (launch state): passes immediately.
- When RECOMMENDED_ACTION_ENABLED is True: FAILS the build unless
  clearance/recommended_action_clearance.json exists AND carries a valid Ed25519
  signature verified strictly against the git-tracked pinned key at
  clearance/bryan_public_key.pem (protected by CODEOWNERS + main branch protection).
- Environment-variable key fallbacks (e.g. BRYAN_CLEARANCE_PUBLIC_KEY) are
  explicitly rejected so repo-variable editors cannot swap the clearance trust root.
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import token_security_config as cfg

CLEARANCE_FILE = ROOT / "clearance" / "recommended_action_clearance.json"
PINNED_PUBKEY_FILE = ROOT / "clearance" / "bryan_public_key.pem"


def load_bryan_public_key(pinned_pubkey_path: Path = PINNED_PUBKEY_FILE) -> Ed25519PublicKey:
    """Load the owner's Ed25519 public key strictly from the git-tracked pinned PEM file."""
    if not pinned_pubkey_path.exists():
        raise RuntimeError(
            f"Owner's registered Ed25519 public key is not pinned at {pinned_pubkey_path} "
            "(env-var fallback is disabled; commit clearance/bryan_public_key.pem under CODEOWNERS + branch protection)."
        )
    raw = pinned_pubkey_path.read_bytes()
    key = load_pem_public_key(raw)
    if not isinstance(key, Ed25519PublicKey):
        raise RuntimeError("Pinned clearance public key must be an Ed25519 public key")
    return key


def verify_clearance(
    clearance_path: Path = CLEARANCE_FILE,
    pinned_pubkey_path: Path = PINNED_PUBKEY_FILE,
) -> tuple[bool, str]:
    if not cfg.RECOMMENDED_ACTION_ENABLED:
        return True, "OK: RECOMMENDED_ACTION_ENABLED is False (routing directives inert at launch)."

    if not clearance_path.exists():
        return False, f"FAIL: RECOMMENDED_ACTION_ENABLED is True but {clearance_path} is missing."

    try:
        data = json.loads(clearance_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return False, f"FAIL: clearance file is not valid JSON: {exc}"

    if not isinstance(data, dict):
        return False, "FAIL: clearance file must be a JSON object."

    payload = data.get("payload")
    sig_b64 = data.get("signature_b64")
    if not isinstance(payload, dict) or not isinstance(sig_b64, str) or not sig_b64.strip():
        return False, "FAIL: clearance file must contain 'payload' object and 'signature_b64'."

    if payload.get("action") != "ENABLE_RECOMMENDED_ACTION" or payload.get("attorney_review_cleared") is not True:
        return False, "FAIL: clearance payload must set action='ENABLE_RECOMMENDED_ACTION' and attorney_review_cleared=true."

    signed_by = str(payload.get("signed_by") or "").strip()
    if not signed_by:
        return False, "FAIL: clearance payload must include a non-empty 'signed_by' signer identifier."

    try:
        pub = load_bryan_public_key(pinned_pubkey_path=pinned_pubkey_path)
    except Exception as exc:
        return False, f"FAIL: {exc}"

    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    try:
        sig = base64.b64decode(sig_b64, validate=True)
    except Exception as exc:
        return False, f"FAIL: invalid base64 in signature_b64: {exc}"

    try:
        pub.verify(sig, canonical)
    except Exception as exc:
        return False, f"FAIL: invalid Ed25519 signature on clearance file: {exc}"

    return True, f"OK: valid signed clearance file verified against pinned public key (signed_by={signed_by})."


def main() -> int:
    ok, msg = verify_clearance()
    print(msg)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
