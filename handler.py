#!/usr/bin/env python3
# handler.py
from __future__ import annotations

import datetime
import decimal
import hashlib
import hmac
import json
import math
import re
import statistics
import urllib.parse
from typing import Any, Dict, List, Optional

# Optional live API sync
try:
    import httpx  # type: ignore
except ImportError:  # pragma: no cover
    httpx = None

# ---------- Constants ----------
PIX_FEE = decimal.Decimal("0.0099")
QR_POINT_FEE = decimal.Decimal("0.029") + decimal.Decimal("0.30")
CHECKOUT_FEE = decimal.Decimal("0.039") + decimal.Decimal("0.30")
MARKETPLACE_FEE = decimal.Decimal("0.05")
CHARGEBACK_FEE_RATE = decimal.Decimal("0.05")
BASE_PROB = decimal.Decimal("0.5")

# ---------- Helpers ----------
def _validate_payload(payload: Dict[str, Any]) -> None:
    """Validate required fields and their types."""
    required: Dict[str, tuple] = {
        "transaction_amount": (int, float, decimal.Decimal),
        "days_since_charge": (int,),
        "customer_has_contacted_support": (bool,),
        "proof_of_delivery_available": (bool,),
        "ip_address_matches_billing": (bool,),
        "dispute_reason_code": (str,),
    }
    for key, types in required.items():
        if key not in payload:
            raise ValueError(f"Missing required field: {key}")
        if not isinstance(payload[key], types):
            raise ValueError(f"Invalid type for field {key}: {type(payload[key]).__name__}")

def _hmac_verify(payload: Dict[str, Any], secret: Optional[str]) -> bool:
    """Verify HMAC SHA256 if secret and hmac are present; otherwise skip."""
    if not secret:
        return True
    provided = payload.get("hmac")
    if not isinstance(provided, str):
        return False
    # Exclude the hmac field itself from the signed content
    signed = {k: v for k, v in payload.items() if k != "hmac"}
    msg = json.dumps(signed, sort_keys=True, separators=(",", ":")).encode()
    digest = hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest(digest, provided)

def _crc16_ccitt(data: bytes) -> int:
    """Calculate CRC16‑CCITT (poly 0x1021) used in BR Code PIX."""
    crc = 0xFFFF
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) if (crc & 0x8000) else (crc << 1)
            crc &= 0xFFFF
    return crc

def _mod11(num: str) -> int:
    """Return Mod‑11 checksum digit for CPF/CNPJ validation."""
    total = sum(int(d) * (len(num) - i) for i, d in enumerate(num))
    remainder = total % 11
    return 0 if remainder < 2 else 11 - remainder

def _is_valid_cpf(cpf: str) -> bool:
    """Simple CPF validation (only checksum)."""
    digits = re.sub(r"\D", "", cpf)
    if len(digits) != 11 or digits == digits[0] * 11:
        return False
    return (
        _mod11(digits[:9]) == int(digits[9])
        and _mod11(digits[:10]) == int(digits[10])
    )

def _settlement_breakdown(
    amount: decimal.Decimal,
    payment_method: str,
    days_since_charge: int,
) -> Dict[str, Any]:
    """Calculate fees, net amount and liberation date."""
    fee_rate = {
        "PIX": PIX_FEE,
        "QR": QR_POINT_FEE,
        "POINT": QR_POINT_FEE,
    }.get(payment_method.upper(), CHECKOUT_FEE)

    marketplace_fee = (amount * MARKETPLACE_FEE).quantize(decimal.Decimal("0.01"))
    payment_fee = (amount * fee_rate).quantize(decimal.Decimal("0.01"))
    net = (amount - marketplace_fee - payment_fee).quantize(decimal.Decimal("0.01"))

    if days_since_charge <= 0:
        liberation = datetime.date.today()
    elif days_since_charge <= 14:
        liberation = datetime.date.today() + datetime.timedelta(days=14)
    else:
        liberation = datetime.date.today() + datetime.timedelta(days=30)

    return {
        "gross": float(amount.quantize(decimal.Decimal("0.01"))),
        "marketplace_fee": float(marketplace_fee),
        "payment_fee": float(payment_fee),
        "net": float(net),
        "liberation_date": liberation.isoformat(),
    }

def _probability(payload: Dict[str, Any]) -> decimal.Decimal:
    """Calculate dispute win probability based on evidence and timing."""
    prob = BASE_PROB
    if payload["proof_of_delivery_available"]:
        prob += decimal.Decimal("0.20")
    if payload["days_since_charge"] > 30:
        prob -= decimal.Decimal("0.10")
    reason = payload["dispute_reason_code"]
    if reason == "MERCHANDISE_NOT_RECEIVED":
        prob -= decimal.Decimal("0.05")
    elif reason == "MERCHANDISE_NOT_AS_DESCRIBED":
        prob += decimal.Decimal("0.05")
    # Adjust for customer support contact
    if payload["customer_has_contacted_support"]:
        prob += decimal.Decimal("0.03")
    # IP mismatch penalty
    if not payload["ip_address_matches_billing"]:
        prob -= decimal.Decimal("0.04")
    prob = max(decimal.Decimal("0.0"), min(decimal.Decimal("1.0"), prob))
    return prob.quantize(decimal.Decimal("0.001"))

def _evidence_checklist(payload: Dict[str, Any]) -> List[str]:
    """Generate a tailored evidence checklist."""
    checklist = ["Order details", "Customer communication"]
    reason = payload["dispute_reason_code"]
    if reason == "MERCHANDISE_NOT_RECEIVED":
        checklist.append("Proof of delivery")
    elif reason == "MERCHANDISE_NOT_AS_DESCRIBED":
        checklist.extend(["Product description", "Photos of item"])
    elif reason == "WRONG_ITEM_SENT":
        checklist.extend(["Proof of delivery", "Product description"])
    else:
        checklist.append("General evidence")
    if payload["customer_has_contacted_support"]:
        checklist.append("Support tickets")
    if not payload["ip_address_matches_billing"]:
        checklist.append("IP address verification")
    return checklist

def _estimate_recovery(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Estimate net recovery after chargeback fee."""
    amount = decimal.Decimal(str(payload["transaction_amount"]))
    payment_method = payload.get("payment_method", "PIX")
    settlement = _settlement_breakdown(amount, payment_method, payload["days_since_charge"])
    net = decimal.Decimal(str(settlement["net"]))
    chargeback_fee = (net * CHARGEBACK_FEE_RATE).quantize(decimal.Decimal("0.01"))
    estimated = (net - chargeback_fee).quantize(decimal.Decimal("0.01"))
    return {
        "settlement": settlement,
        "chargeback_fee": float(chargeback_fee),
        "estimated_recovery": float(estimated),
    }

def _sync_api(endpoint: str, data: Dict[str, Any], token: str) -> Dict[str, Any]:
    """Perform optional authenticated POST to Mercado Pago API."""
    if not httpx:
        return {}
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    resp = httpx.post(endpoint, json=data, headers=headers, timeout=5.0)
    resp.raise_for_status()
    return resp.json()

# ---------- Main API ----------
def execute_action(action: str, payload: Dict[str, Any], tenant_ctx: Dict[str, Any]) -> Dict[str, Any]:
    """
    Execute a domain action.

    Supported actions:
        - calculate_dispute_win_probability
        - generate_evidence_checklist
        - estimate_recovery_value
    """
    _validate_payload(payload)
    if not _hmac_verify(payload, tenant_ctx.get("hmac_secret")):
        raise ValueError("HMAC verification failed")

    if action == "calculate_dispute_win_probability":
        prob = _probability(payload)
        return {"probability": float(prob), "details": {"base": float(BASE_PROB)}}
    if action == "generate_evidence_checklist":
        return {"evidence_checklist": _evidence_checklist(payload)}
    if action == "estimate_recovery_value":
        return {"recovery_estimate": _estimate_recovery(payload)}
    # Unknown but well‑formed action
    return {"status": "unknown_action", "action_requested": action}

def handle_webhook(event_type: str, payload: Dict[str, Any], tenant_ctx: Dict[str, Any]) -> Dict[str, Any]:
    """
    Classify Mercado Pago webhook events and invoke the appropriate action.
    Returns a dict with handling metadata.
    """
    result: Dict[str, Any] = {"handled": False, "event_type": event_type}
    try:
        if event_type in {"orders/paid", "orders/created"}:
            output = _estimate_recovery(payload)
            result.update(
                {
                    "handled": True,
                    "action": "estimate_recovery_value",
                    "output": output,
                }
            )
        elif event_type in {"invoice.payment_failed", "PAYMENT_OVERDUE"}:
            prob = _probability(payload)
            result.update(
                {
                    "handled": True,
                    "action": "calculate_dispute_win_probability",
                    "output": {"probability": float(prob)},
                }
            )
        elif event_type.startswith("dispute/"):
            checklist = _evidence_checklist(payload)
            result.update(
                {
                    "handled": True,
                    "action": "generate_evidence_checklist",
                    "output": {"evidence_checklist": checklist},
                }
            )
        else:
            result["message"] = "Unsupported event type"
    except Exception as exc:  # pragma: no cover
        result.update({"handled": False, "error": str(exc)})

    if tenant_ctx.get("access_token"):
        try:
            sync_resp = _sync_api(
                "https://api.mercadopago.com/v1/webhooks/ack",
                {"event_type": event_type, "payload": payload},
                tenant_ctx["access_token"],
            )
            result["sync"] = sync_resp
        except Exception:  # pragma: no cover
            result["sync_error"] = "Sync failed"
    return result