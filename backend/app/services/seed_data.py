from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import hash_password
from app.models.models import ThreatAlert, User, VerifiedContact
from app.threat_intelligence.advisories import get_official_baseline_advisories


VERIFIED_CONTACTS_SEED: list[dict] = [
    {
        "name": "National Cyber Financial Fraud Helpline (I4C / MHA)",
        "institution_type": "government_helpline",
        "is_official_government": True,
        "phone_number": "1930",
        "toll_free_number": "1930",
        "official_website": "https://cybercrime.gov.in/",
        "reporting_portal": "https://cybercrime.gov.in/",
        "state": "All India",
        "city": "National",
        "services_description": "24x7 national helpline to immediately report online financial, UPI, banking, and OTP fraud to freeze siphoned funds.",
        "source_url": "https://cybercrime.gov.in/",
    },
    {
        "name": "National Emergency Response Support System (ERSS)",
        "institution_type": "government_helpline",
        "is_official_government": True,
        "phone_number": "112",
        "toll_free_number": "112",
        "official_website": "https://112.gov.in/",
        "reporting_portal": "https://cybercrime.gov.in/",
        "state": "All India",
        "city": "National",
        "services_description": "Unified national emergency response helpline for police, extortion threats, sextortion, or immediate personal danger.",
        "source_url": "https://112.gov.in/",
    },
    {
        "name": "CERT-In (Indian Computer Emergency Response Team)",
        "institution_type": "government_helpline",
        "is_official_government": True,
        "phone_number": None,
        "toll_free_number": None,
        "official_website": "https://www.cert-in.org.in/",
        "reporting_portal": "https://www.cert-in.org.in/",
        "state": "All India",
        "city": "New Delhi",
        "services_description": "National nodal agency for cybersecurity incident reporting, malware advisories, and vulnerability alerts.",
        "source_url": "https://www.cert-in.org.in/",
    },
    {
        "name": "Reserve Bank of India (RBI) — Sachet & CMS Ombudsman",
        "institution_type": "regulator",
        "is_official_government": True,
        "phone_number": "14448",
        "toll_free_number": "14448",
        "official_website": "https://www.rbi.org.in/",
        "reporting_portal": "https://sachet.rbi.org.in/",
        "state": "All India",
        "city": "Mumbai",
        "services_description": "Verify authorized financial entities on RBI Sachet, report illegal loan apps, and escalate unresolved bank complaints via CMS (cms.rbi.org.in).",
        "source_url": "https://www.rbi.org.in/",
    },
    {
        "name": "NPCI — UPI & Digital Payments Dispute Portal",
        "institution_type": "npci_upi",
        "is_official_government": False,
        "phone_number": None,
        "toll_free_number": None,
        "official_website": "https://www.npci.org.in/",
        "reporting_portal": "https://www.npci.org.in/what-we-do/upi/dispute-redressal-mechanism",
        "state": "All India",
        "city": "Mumbai",
        "services_description": "Official National Payments Corporation of India portal for UPI transaction grievance redressal and DigiSaathi payment guidance.",
        "source_url": "https://www.npci.org.in/",
    },
    {
        "name": "DoT Sanchar Saathi — Chakshu Fraud Reporting",
        "institution_type": "government_helpline",
        "is_official_government": True,
        "phone_number": None,
        "toll_free_number": None,
        "official_website": "https://sancharsaathi.gov.in/",
        "reporting_portal": "https://sancharsaathi.gov.in/sfc/",
        "state": "All India",
        "city": "New Delhi",
        "services_description": "Department of Telecommunications portal to report suspected scam calls, SMS, and WhatsApp fraud communications and lost mobile handsets.",
        "source_url": "https://sancharsaathi.gov.in/",
    },
    {
        "name": "Bengaluru City Cyber Crime Police Station (CEN)",
        "institution_type": "cyber_police",
        "is_official_government": True,
        "phone_number": "080-22267868",
        "toll_free_number": "1930",
        "official_website": "https://ksp.karnataka.gov.in/",
        "reporting_portal": "https://cybercrime.gov.in/",
        "state": "Karnataka",
        "city": "Bengaluru",
        "services_description": "Bengaluru City CEN Cyber Crime Police Station for local cyber fraud complaints and FIR assistance (Email: cenpsbng@ksp.gov.in).",
        "source_url": "https://ksp.karnataka.gov.in/",
    },
    {
        "name": "Karnataka State Cyber Crime CID Unit",
        "institution_type": "cyber_police",
        "is_official_government": True,
        "phone_number": "1930",
        "toll_free_number": "1930",
        "official_website": "https://ksp.karnataka.gov.in/",
        "reporting_portal": "https://cybercrime.gov.in/",
        "state": "Karnataka",
        "city": "Bengaluru",
        "services_description": "Karnataka State Police CID Cyber Crime Division, Carlton House, Palace Road, Bengaluru (Email: spctrcid@ksp.gov.in).",
        "source_url": "https://ksp.karnataka.gov.in/",
    },
    {
        "name": "State Bank of India (SBI) Customer Care & Fraud Desk",
        "institution_type": "bank",
        "is_official_government": False,
        "phone_number": "1800 11 1109",
        "toll_free_number": "1800 1234 / 1800 2100",
        "official_website": "https://sbi.co.in/",
        "reporting_portal": "https://crcf.sbi.co.in/ccf/",
        "state": "All India",
        "city": "Mumbai",
        "services_description": "Official SBI 24x7 toll-free banking helpline (1800 1234 / 1800 2100) and unauthorized electronic transaction reporting (1800 11 1109).",
        "source_url": "https://sbi.co.in/",
    },
    {
        "name": "HDFC Bank Official Customer Care",
        "institution_type": "bank",
        "is_official_government": False,
        "phone_number": "1800 1600",
        "toll_free_number": "1800 1600 / 1800 2600",
        "official_website": "https://www.hdfcbank.com/",
        "reporting_portal": "https://www.hdfcbank.com/personal/need-help/contact-us",
        "state": "All India",
        "city": "Mumbai",
        "services_description": "Official HDFC Bank 24x7 toll-free phone banking and card-blocking helpline.",
        "source_url": "https://www.hdfcbank.com/",
    },
    {
        "name": "ICICI Bank Official Customer Care",
        "institution_type": "bank",
        "is_official_government": False,
        "phone_number": "1800 1080",
        "toll_free_number": "1800 1080",
        "official_website": "https://www.icicibank.com/",
        "reporting_portal": "https://www.icicibank.com/customer-care",
        "state": "All India",
        "city": "Mumbai",
        "services_description": "Official ICICI Bank 24x7 toll-free customer care and unauthorized transaction blocking.",
        "source_url": "https://www.icicibank.com/",
    },
    {
        "name": "Axis Bank Official Fraud & Card Blocking Helpline",
        "institution_type": "bank",
        "is_official_government": False,
        "phone_number": "1800 209 5577",
        "toll_free_number": "1800 209 5577",
        "official_website": "https://www.axisbank.com/",
        "reporting_portal": "https://www.axisbank.com/support",
        "state": "All India",
        "city": "Mumbai",
        "services_description": "Official Axis Bank toll-free helpline for emergency debit/credit card blocking and fraud alerts.",
        "source_url": "https://www.axisbank.com/",
    },
    {
        "name": "Kotak Mahindra Bank Fraud & Card Blocking Helpline",
        "institution_type": "bank",
        "is_official_government": False,
        "phone_number": "1800 209 0000",
        "toll_free_number": "1800 4100 / 1800 209 0000",
        "official_website": "https://www.kotak.com/",
        "reporting_portal": "https://www.kotak.com/en/customer-service/contact-us.html",
        "state": "All India",
        "city": "Mumbai",
        "services_description": "Kotak Mahindra Bank general toll-free care (1800 4100) and fraud/card blocking helpline (1800 209 0000).",
        "source_url": "https://www.kotak.com/",
    },
    {
        "name": "Bank of Baroda Official Customer Care",
        "institution_type": "bank",
        "is_official_government": False,
        "phone_number": "1800 5700",
        "toll_free_number": "1800 5700 / 1800 5000",
        "official_website": "https://www.bankofbaroda.in/",
        "reporting_portal": "https://www.bankofbaroda.in/contact-us",
        "state": "All India",
        "city": "Vadodara",
        "services_description": "Official Bank of Baroda 24x7 toll-free banking support and card blocking.",
        "source_url": "https://www.bankofbaroda.in/",
    },
    {
        "name": "Punjab National Bank (PNB) Customer Care",
        "institution_type": "bank",
        "is_official_government": False,
        "phone_number": "1800 1800",
        "toll_free_number": "1800 1800 / 1800 2021",
        "official_website": "https://www.pnbindia.in/",
        "reporting_portal": "https://www.pnbindia.in/contact-us.html",
        "state": "All India",
        "city": "New Delhi",
        "services_description": "Official Punjab National Bank 24x7 toll-free helpline and fraud escalation desk.",
        "source_url": "https://www.pnbindia.in/",
    },
    {
        "name": "Canara Bank Official Customer Care",
        "institution_type": "bank",
        "is_official_government": False,
        "phone_number": "1800 1030",
        "toll_free_number": "1800 1030",
        "official_website": "https://canarabank.com/",
        "reporting_portal": "https://canarabank.com/pages/Contact-Us",
        "state": "All India",
        "city": "Bengaluru",
        "services_description": "Official Canara Bank 24x7 toll-free customer care helpline.",
        "source_url": "https://canarabank.com/",
    },
]


def seed_initial_data(db: Session) -> None:
    """Idempotently populate verified contacts, official baseline alerts, and optional env admin."""
    settings = get_settings()

    if db.query(VerifiedContact).count() == 0:
        for item in VERIFIED_CONTACTS_SEED:
            db.add(VerifiedContact(**item, verified_at=datetime.now(timezone.utc)))

    if db.query(ThreatAlert).count() == 0:
        for alert in get_official_baseline_advisories():
            db.add(ThreatAlert(**alert))

    if settings.admin_bootstrap_email.strip() and settings.admin_bootstrap_password.strip():
        existing_admin = (
            db.query(User)
            .filter(User.email == settings.admin_bootstrap_email.strip().lower())
            .first()
        )
        if not existing_admin:
            db.add(
                User(
                    email=settings.admin_bootstrap_email.strip().lower(),
                    full_name="Platform Administrator",
                    password_hash=hash_password(settings.admin_bootstrap_password),
                    role="admin",
                    is_active=True,
                    is_verified=True,
                    preferred_language="en",
                )
            )

    db.commit()
