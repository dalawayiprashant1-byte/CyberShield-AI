from __future__ import annotations

import hashlib
import re

from sqlalchemy.orm import Session

from app.models.models import CommunityReport
from app.threat_intelligence.base import EngineCheckResult, IndicatorItem


UPI_VPA_RE = re.compile(r"^[a-zA-Z0-9._-]{2,256}@[a-zA-Z0-9]{2,64}$")

KNOWN_PSP_HANDLES: dict[str, str] = {
    "okicici": "Google Pay (ICICI Bank)",
    "okaxis": "Google Pay (Axis Bank)",
    "oksbi": "Google Pay (SBI)",
    "okhdfcbank": "Google Pay (HDFC Bank)",
    "ybl": "PhonePe (Yes Bank)",
    "ibl": "PhonePe (ICICI Bank)",
    "axl": "PhonePe (Axis Bank)",
    "paytm": "Paytm Payments / Partner Bank",
    "ptsbi": "Paytm (SBI)",
    "pthdfc": "Paytm (HDFC)",
    "ptaxis": "Paytm (Axis)",
    "ptyes": "Paytm (Yes Bank)",
    "apl": "Amazon Pay (Axis)",
    "rapl": "Amazon Pay (RBL)",
    "upi": "BHIM Official Handle",
    "sbi": "State Bank of India YONO/BHIM",
    "icici": "ICICI iMobile",
    "hdfcbank": "HDFC PayZapp",
    "axisbank": "Axis Mobile",
    "kotak": "Kotak Mobile Banking",
    "barodampay": "Bank of Baroda",
    "cnrb": "Canara Bank",
    "pnb": "Punjab National Bank",
    "fbl": "Federal Bank",
    "indus": "IndusInd Bank",
    "idfcfirst": "IDFC FIRST Bank",
    "waaxis": "WhatsApp Pay (Axis)",
    "wahdfcbank": "WhatsApp Pay (HDFC)",
    "waicici": "WhatsApp Pay (ICICI)",
    "wasbi": "WhatsApp Pay (SBI)",
    "ikwik": "MobiKwik",
    "airtel": "Airtel Payments Bank",
    "jio": "JioPay",
    "postbank": "India Post Payments Bank",
}

SUSPICIOUS_HANDLE_TOKENS = {
    "refund",
    "cashback",
    "support",
    "helpline",
    "customercare",
    "care",
    "kyc",
    "lottery",
    "prize",
    "winner",
    "reward",
    "claim",
    "cbi",
    "police",
    "trai",
    "rbi",
    "army",
    "olx",
    "verify",
}


async def scan_upi_request(
    raw_upi_id: str,
    request_type: str,
    amount_inr: float | None,
    note: str | None,
    db: Session,
) -> tuple[str, str, list[EngineCheckResult], dict]:
    """Validate UPI VPA format, PSP handle registry, collect-request risks, and fraud reports."""
    upi_id = raw_upi_id.strip().lower()
    indicators: list[IndicatorItem] = []

    if not UPI_VPA_RE.match(upi_id):
        indicators.append(
            IndicatorItem(
                id="upi-invalid-syntax",
                dedup_key="upi:invalid_syntax",
                correlation_group="upi_structure",
                title="Invalid UPI ID (VPA) Format",
                description="UPI ID must follow 'username@bankhandle' without spaces or special characters.",
                severity="medium",
                weight=45.0,
                confidence=0.95,
                source_reliability=0.95,
                freshness_factor=1.0,
                engine="UPI VPA & PSP Registry Analyzer",
                evidence=f"upi_id={upi_id}",
            )
        )
        handle = ""
        user_part = upi_id
        psp_name = None
    else:
        user_part, handle = upi_id.split("@", 1)
        psp_name = KNOWN_PSP_HANDLES.get(handle)
        if psp_name is None:
            indicators.append(
                IndicatorItem(
                    id="upi-unknown-psp",
                    dedup_key=f"upi:unknown_psp:{handle}",
                    correlation_group="upi_structure",
                    title=f"Unrecognized or Uncommon UPI Handle '@{handle}'",
                    description=(
                        f"Handle '@{handle}' is not in CyberShield's verified major NPCI PSP handle list. "
                        "Verify inside your official UPI app before proceeding."
                    ),
                    severity="medium",
                    weight=44.0,
                    confidence=0.78,
                    source_reliability=0.82,
                    freshness_factor=0.95,
                    engine="UPI VPA & PSP Registry Analyzer",
                    evidence=f"handle=@{handle}",
                )
            )

    combined_text = f"{user_part} {note or ''}".lower()
    matched_tokens = [tok for tok in SUSPICIOUS_HANDLE_TOKENS if tok in combined_text]
    if matched_tokens:
        indicators.append(
            IndicatorItem(
                id="upi-deceptive-tokens",
                dedup_key="upi:impersonation_keywords",
                correlation_group="upi_impersonation",
                title="Support / Refund / Authority Keyword in UPI ID or Note",
                description=(
                    f"UPI ID or payment note includes suspicious lure/impersonation keywords ({', '.join(matched_tokens[:4])}). "
                    "Fraudsters create VPAs containing words like 'refund', 'customer-care', or 'police' to trick victims."
                ),
                severity="high",
                weight=74.0,
                confidence=0.88,
                source_reliability=0.88,
                freshness_factor=1.0,
                engine="UPI VPA & PSP Registry Analyzer",
                evidence=f"tokens={','.join(matched_tokens)}",
            )
        )

    if request_type == "collect":
        indicators.append(
            IndicatorItem(
                id="upi-collect-request",
                dedup_key="upi:collect_request_risk",
                correlation_group="payment_collect_risk",
                title="UPI Collect Request Always DEBITS Your Account",
                description=(
                    "Approving a UPI Collect Request and entering your UPI PIN sends money OUT of your bank account. "
                    "You NEVER approve a collect request or enter your PIN to receive money or refunds."
                ),
                severity="high",
                weight=70.0,
                confidence=0.95,
                source_reliability=0.95,
                freshness_factor=1.0,
                engine="UPI Payment Flow Risk Analyzer",
                evidence=f"request_type=collect, amount_inr={amount_inr}",
            )
        )

    vpa_engine = EngineCheckResult(
        engine_id="upi_vpa_analyzer",
        engine_name="UPI VPA & Payment Flow Analyzer",
        status="completed",
        source="NPCI Handle Reference & Payment-Flow Rules (Authorized bank name lookup requires NPCI/PSP integration)",
        confidence=0.88,
        raw_summary=(
            f"VPA='{upi_id}', PSP='{psp_name or 'Unrecognized'}', flow='{request_type}'. "
            "Note: Live payee legal-name verification requires authorized banking/PSP API integration."
        ),
        indicators=indicators,
        metadata={"upi_id": upi_id, "handle": handle, "psp_provider": psp_name, "request_type": request_type},
    )

    # Community Fraud DB check
    upi_hash = hashlib.sha256(upi_id.encode("utf-8")).hexdigest()
    reports = (
        db.query(CommunityReport)
        .filter(CommunityReport.report_type == "upi", CommunityReport.target_hash == upi_hash)
        .all()
    )
    verified_reps = sum(r.report_count for r in reports if r.status == "verified")
    unverified_reps = sum(r.report_count for r in reports if r.status in {"unverified", "under_review"})

    comm_inds: list[IndicatorItem] = []
    if verified_reps > 0:
        comm_inds.append(
            IndicatorItem(
                id="upi-verified-fraud",
                dedup_key="community:verified_upi",
                correlation_group="community_intelligence",
                title=f"Moderator-Verified UPI Fraud Reports ({verified_reps})",
                description="This UPI ID matches verified scam reports submitted to CyberShield.",
                severity="critical",
                weight=86.0,
                confidence=0.9,
                source_reliability=0.88,
                freshness_factor=0.95,
                engine="Community UPI Fraud Registry",
                evidence=f"verified_reports={verified_reps}",
            )
        )
    elif unverified_reps > 0:
        comm_inds.append(
            IndicatorItem(
                id="upi-unverified-fraud",
                dedup_key="community:unverified_upi",
                correlation_group="community_intelligence",
                title=f"Unverified Community Reports ({unverified_reps})",
                description="Unverified community report(s) reference this UPI ID. Verify the verified payee name inside your UPI app.",
                severity="low",
                weight=25.0,
                confidence=0.45,
                source_reliability=0.45,
                freshness_factor=0.9,
                engine="Community UPI Fraud Registry",
                evidence=f"unverified_reports={unverified_reps}",
            )
        )

    comm_engine = EngineCheckResult(
        engine_id="community_upi_db",
        engine_name="Community UPI Fraud Registry",
        status="completed",
        source="CyberShield Moderated UPI Registry",
        confidence=0.8,
        raw_summary=f"Verified reports: {verified_reps}; Unverified reports: {unverified_reps}.",
        indicators=comm_inds,
    )

    # Honest unconfigured external PSP verification engine
    psp_api_engine = EngineCheckResult(
        engine_id="npci_psp_verify",
        engine_name="Authorized Banking / NPCI VPA Name Verification",
        status="unavailable",
        source="NPCI / Sponsor Bank API (Requires Authorized Merchant Credentials)",
        confidence=0.0,
        raw_summary="Live registered account-holder name lookup could not run without sponsor-bank NPCI credentials; verify the displayed receiver name inside your UPI app before confirming.",
        error_reason="Authorized NPCI/PSP merchant credentials not configured.",
    )

    scam_cat = "upi_fraud" if indicators or verified_reps > 0 else "benign_or_inconclusive"
    sum_en = (
        f"Checked UPI ID '{upi_id}' (PSP: {psp_name or 'Unverified handle'}, request type: {request_type}). "
        "Remember: NEVER enter your UPI PIN or approve a collect request to receive money."
    )
    sum_kn = (
        f"UPI ID '{upi_id}' (PSP: {psp_name or 'ಅಪರಿಚಿತ ಹ್ಯಾಂಡಲ್'}) ಪರಿಶೀಲಿಸಲಾಗಿದೆ. "
        "ನೆನಪಿಡಿ: ಹಣ ಪಡೆಯಲು ಎಂದಿಗೂ UPI PIN ನಮೂದಿಸಬೇಡಿ ಅಥವಾ Collect ವಿನಂತಿಯನ್ನು ಅನುಮೋದಿಸಬೇಡಿ."
    )
    sum_hi = (
        f"UPI ID '{upi_id}' (PSP: {psp_name or 'असत्यापित हैंडल'}) की जांच की गई। "
        "याद रखें: पैसे प्राप्त करने के लिए कभी भी UPI PIN दर्ज न करें और Collect रिक्वेस्ट स्वीकार न करें।"
    )

    ai_payload = {
        "provider": "local_upi_analyzer",
        "mode": "local_deterministic_fallback",
        "scam_category": scam_cat,
        "confidence": 0.86,
        "manipulation_tactics": ["Payment Collect Abuse"] if request_type == "collect" else [],
        "summary_en": sum_en,
        "summary_kn": sum_kn,
        "summary_hi": sum_hi,
        "error_reason": None,
    }

    return (
        f"UPI Check: {upi_id}",
        upi_id,
        [vpa_engine, comm_engine, psp_api_engine],
        {"ai": ai_payload, "scam_category": scam_cat},
    )
