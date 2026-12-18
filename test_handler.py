# test_handler.py
import datetime
import decimal
import json
import pytest

from handler import execute_action, handle_webhook

# ----------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------
FIXED_TODAY = datetime.date(2023, 1, 1)


class _FakeDate(datetime.date):
    @classmethod
    def today(cls):
        return FIXED_TODAY


def _patch_today(monkeypatch):
    monkeypatch.setattr("handler.datetime.date", _FakeDate)


# ----------------------------------------------------------------------
# Sample payloads
# ----------------------------------------------------------------------
BASE_PAYLOAD = {
    "transaction_amount": 250.0,
    "days_since_charge": 12,
    "customer_has_contacted_support": True,
    "proof_of_delivery_available": True,
    "ip_address_matches_billing": False,
    "dispute_reason_code": "MERCHANDISE_NOT_RECEIVED",
}

EDGE_PAYLOAD = {
    "transaction_amount": 1000,
    "days_since_charge": 0,
    "customer_has_contacted_support": True,
    "proof_of_delivery_available": False,
    "ip_address_matches_billing": True,
    "dispute_reason_code": "MERCHANDISE_NOT_AS_DESCRIBED",
    "payment_method": "QR",
}


# ----------------------------------------------------------------------
# Tests
# ----------------------------------------------------------------------
def test_calculate_dispute_win_probability_default(monkeypatch):
    _patch_today(monkeypatch)
    tenant = {"hmac_secret": None}
    out = execute_action("calculate_dispute_win_probability", BASE_PAYLOAD, tenant)
    # Expected probability: 0.5 +0.20 -0.05 +0.03 -0.04 = 0.64
    assert out["probability"] == pytest.approx(0.64, rel=1e-9)
    assert out["details"]["base"] == pytest.approx(0.5, rel=1e-9)


def test_generate_evidence_checklist_and_estimate_recovery_edge_cases(monkeypatch):
    _patch_today(monkeypatch)
    tenant = {"hmac_secret": None}

    # ---- evidence checklist ----
    ev = execute_action("generate_evidence_checklist", EDGE_PAYLOAD, tenant)
    checklist = ev["evidence_checklist"]
    assert "Order details" in checklist
    assert "Customer communication" in checklist
    # Reason specific items
    assert "Product description" in checklist
    assert "Photos of item" in checklist
    # Support tickets added because contact support = True
    assert "Support tickets" in checklist
    # IP mismatch not added (matches billing)
    assert "IP address verification" not in checklist

    # ---- recovery estimate ----
    rec = execute_action("estimate_recovery_value", EDGE_PAYLOAD, tenant)
    settlement = rec["recovery_estimate"]["settlement"]
    # Settlement calculations
    amount = decimal.Decimal(str(EDGE_PAYLOAD["transaction_amount"]))
    marketplace_fee = (amount * decimal.Decimal("0.05")).quantize(decimal.Decimal("0.01"))
    payment_fee = (amount * (decimal.Decimal("0.029") + decimal.Decimal("0.30"))).quantize(
        decimal.Decimal("0.01")
    )
    net = (amount - marketplace_fee - payment_fee).quantize(decimal.Decimal("0.01"))
    assert settlement["gross"] == float(amount.quantize(decimal.Decimal("0.01")))
    assert settlement["marketplace_fee"] == float(marketplace_fee)
    assert settlement["payment_fee"] == float(payment_fee)
    assert settlement["net"] == float(net)
    # Liberation date should be today because days_since_charge == 0
    assert settlement["liberation_date"] == FIXED_TODAY.isoformat()


def test_handle_webhook_dispute_event(monkeypatch):
    _patch_today(monkeypatch)
    tenant = {"hmac_secret": None}
    payload = BASE_PAYLOAD.copy()
    result = handle_webhook("dispute/opened", payload, tenant)
    assert result["handled"] is True
    assert result["action"] == "generate_evidence_checklist"
    assert isinstance(result["output"]["evidence_checklist"], list)
    # No sync performed because no access_token
    assert "sync" not in result
    assert "sync_error" not in result


def test_invalid_payload_and_hmac_failure(monkeypatch):
    _patch_today(monkeypatch)
    # Missing required field
    incomplete = {"transaction_amount": 10}
    tenant = {"hmac_secret": None}
    with pytest.raises(ValueError) as exc:
        execute_action("calculate_dispute_win_probability", incomplete, tenant)
    assert "Missing required field" in str(exc.value)

    # HMAC verification failure
    payload = BASE_PAYLOAD.copy()
    payload["hmac"] = "invalid"
    tenant = {"hmac_secret": "secret123"}
    with pytest.raises(ValueError) as exc:
        execute_action("calculate_dispute_win_probability", payload, tenant)
    assert "HMAC verification failed" in str(exc.value)