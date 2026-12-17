from __future__ import annotations

import re

from pydantic import BaseModel, Field

from app.ai.client import AIClientError, call_structured_llm
from app.core.config import get_settings
from app.models.models import ScanRecord


class AssistantStructuredReply(BaseModel):
    answer: str = Field(min_length=2, max_length=2500)
    suggested_replies: list[str] = Field(default_factory=list, max_length=4)


_SAFETY_REMINDER = {
    "en": "CyberShield AI will NEVER ask for your OTP, ATM PIN, UPI PIN, CVV, or banking passwords.",
    "kn": "CyberShield AI ಎಂದಿಗೂ ನಿಮ್ಮ OTP, ATM PIN, UPI PIN, CVV ಅಥವಾ ಬ್ಯಾಂಕ್ ಪಾಸ್‌ವರ್ಡ್‌ಗಳನ್ನು ಕೇಳುವುದಿಲ್ಲ.",
    "hi": "CyberShield AI आपसे कभी भी आपका OTP, ATM PIN, UPI PIN, CVV या बैंक पासवर्ड नहीं मांगेगा।",
}

_GREETING_RE = re.compile(
    r"^\s*(hi+|hello+|hey+|hlo|hola|namaste|namaskara|good\s*(morning|afternoon|evening)|ಹಾಯ್|ನಮಸ್ಕಾರ|नमस्ते|हेलो)\b[!?. ]*$",
    re.IGNORECASE,
)

_THANKS_RE = re.compile(
    r"\b(thanks|thank\s*you|thx|ok\s*thanks|okay\s*thanks|bye|goodbye|ಧನ್ಯವಾದ|ಥ್ಯಾಂಕ್ಸ್|धन्यवाद|शुक्रिया)\b",
    re.IGNORECASE,
)

_GENERIC_HELP_RE = re.compile(
    r"^\s*(i\s*)?(need\s*help|help(\s*me)?|can\s*you\s*help|please\s*help|what\s*can\s*you\s*do|ಸಹಾಯ|ಮದದ್|मदद)\b[!?. ]*$",
    re.IGNORECASE,
)


def _default_suggestions(language: str, scan: ScanRecord | None) -> list[str]:
    if scan is not None:
        if language == "kn":
            return [
                "ಇದು ಏಕೆ ಅನುಮಾನಾಸ್ಪದವಾಗಿದೆ?",
                "ನಾನು ತಕ್ಷಣ ಏನು ಮಾಡಬೇಕು?",
                "ಬ್ಯಾಂಕ್ ಅಥವಾ ಪೊಲೀಸರಿಗೆ ತಿಳಿಸಬೇಕೇ?",
            ]
        if language == "hi":
            return [
                "यह संदिग्ध क्यों है?",
                "मुझे तुरंत क्या करना चाहिए?",
                "क्या बैंक या पुलिस को कॉल करूं?",
            ]
        return [
            "Why is this suspicious?",
            "What should I do immediately?",
            "Should I contact my bank?",
        ]

    if language == "kn":
        return [
            "ಸಹಾಯ ಬೇಕು",
            "ಅನುಮಾನಾಸ್ಪದ UPI / ಹಣ ವಂಚನೆ",
            "ನಕಲಿ ಪೊಲೀಸ್ ವೀಡಿಯೊ ಕರೆ",
            "ಈ ವೆಬ್‌ಸೈಟ್ ಹೇಗೆ ಬಳಸುವುದು?",
        ]
    if language == "hi":
        return [
            "मदद चाहिए",
            "संदिग्ध UPI या बैंक कॉल",
            "फर्जी पुलिस वीडियो कॉल (Digital Arrest)",
            "यह वेबसाइट कैसे इस्तेमाल करें?",
        ]
    return [
        "Need help",
        "Suspicious link or SMS",
        "UPI or bank fraud",
        "Fake police video call",
    ]


def _conversational_general_reply(
    question: str,
    language: str,
    history: list[dict[str, str]],
) -> tuple[str, list[str]]:
    q = question.strip().lower()
    prev_user = " ".join(
        turn.get("content", "").lower() for turn in history[-4:] if turn.get("role") == "user"
    )
    prev_assistant = " ".join(
        turn.get("content", "").lower() for turn in history[-2:] if turn.get("role") == "assistant"
    )

    # 1. Greeting ("hi", "hello", "namaste")
    if _GREETING_RE.match(question):
        if language == "kn":
            return (
                "ನಮಸ್ಕಾರ! ನಾನು CyberShield AI ಸಹಾಯಕ. ಇಂದು ನಾನು ನಿಮಗೆ ಹೇಗೆ ಸಹಾಯ ಮಾಡಲಿ? "
                "ನೀವು ಅನುಮಾನಾಸ್ಪದ ಲಿಂಕ್, ಸಂದೇಶ, UPI ವಿನಂತಿ ಅಥವಾ ವಂಚನೆಯ ಬಗ್ಗೆ ಕೇಳಬಹುದು.",
                ["ಸಹಾಯ ಬೇಕು", "UPI ವಂಚನೆ", "ಅನುಮಾನಾಸ್ಪದ ಲಿಂಕ್", "ಹಣ ಕಳೆದುಕೊಂಡಿದ್ದೇನೆ"],
            )
        if language == "hi":
            return (
                "नमस्ते! मैं CyberShield AI सहायक हूँ। आज मैं आपकी क्या मदद कर सकता हूँ? "
                "आप किसी संदिग्ध लिंक, SMS/WhatsApp, UPI रिक्वेस्ट या साइबर धोखाधड़ी के बारे में पूछ सकते हैं।",
                ["मदद चाहिए", "UPI धोखाधड़ी", "संदिग्ध लिंक/SMS", "पैसे कट गए हैं"],
            )
        return (
            "Hello! I'm CyberShield AI, your digital safety assistant. How can I help you today? "
            "You can tell me what happened, ask about a suspicious link/call/UPI request, or say if you need urgent help.",
            ["Need help", "Suspicious link or SMS", "UPI / QR payment", "Already lost money"],
        )

    # 2. Broad "need help" -> ask "what type" like ChatGPT
    if _GENERIC_HELP_RE.match(question):
        if language == "kn":
            return (
                "ಖಂಡಿತ — ನಿಮಗೆ ಯಾವ ರೀತಿಯ ಸಹಾಯ ಬೇಕು? ದಯವಿಟ್ಟು ತಿಳಿಸಿ:\n"
                "1) ಅನುಮಾನಾಸ್ಪದ ಲಿಂಕ್, SMS, PDF ಅಥವಾ QR ಕೋಡ್ ಪರಿಶೀಲಿಸಬೇಕೇ?\n"
                "2) UPI ಪಾವತಿ, ಬ್ಯಾಂಕ್ KYC ಅಥವಾ OTP ಕೇಳುತ್ತಿದ್ದಾರೆಯೇ?\n"
                "3) ನಕಲಿ ಪೊಲೀಸ್ / CBI 'ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್' ಕರೆ ಬಂದಿದೆಯೇ?\n"
                "4) ಈಗಾಗಲೇ ಹಣ ಕಳೆದುಕೊಂಡಿದ್ದೀರಾ?",
                ["ಅನುಮಾನಾಸ್ಪದ ಲಿಂಕ್", "UPI / ಬ್ಯಾಂಕ್ ವಂಚನೆ", "ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್ ಕರೆ", "ಹಣ ಕಳೆದುಕೊಂಡಿದ್ದೇನೆ"],
            )
        if language == "hi":
            return (
                "ज़रूर — आपको किस प्रकार की मदद चाहिए? कृपया बताएं:\n"
                "1) कोई संदिग्ध लिंक, SMS, WhatsApp संदेश, PDF या QR कोड जांचना है?\n"
                "2) कोई UPI PIN, रिफंड या बैंक KYC मांग रहा है?\n"
                "3) पुलिस / CBI / TRAI के नाम पर वीडियो कॉल ('Digital Arrest') आया है?\n"
                "4) क्या आपके पैसे पहले ही कट चुके हैं?",
                ["संदिग्ध लिंक / SMS", "UPI / बैंक फ्रॉड", "Digital Arrest कॉल", "पैसे कट चुके हैं"],
            )
        return (
            "Of course — what type of help do you need?\n"
            "• Checking a suspicious link, SMS, WhatsApp message, PDF, or QR code?\n"
            "• Someone asking for a UPI PIN, Collect approval, or bank KYC/OTP?\n"
            "• A threatening Police / CBI / TRAI video call ('Digital Arrest')?\n"
            "• Or did you already click, share an OTP, or lose money?",
            ["Suspicious link or SMS", "UPI or bank fraud", "Fake police video call", "Already lost money"],
        )

    # 3. Urgent money lost / already clicked / shared OTP
    if any(
        kw in q
        for kw in (
            "lost money",
            "debited",
            "money gone",
            "money cut",
            "transferred",
            "paid",
            "scammed",
            "victim",
            "shared otp",
            "gave otp",
            "hacked",
            "ಹಣ ಕಳೆದುಕೊಂಡ",
            "ಹಣ ಹೋಯಿತು",
            "पैसे कट",
            "पैसे चले गए",
            "ठगी हो गई",
        )
    ):
        if language == "kn":
            return (
                "ತಕ್ಷಣ ಈ 4 ಕ್ರಮಗಳನ್ನು ಕೈಗೊಳ್ಳಿ:\n"
                "1. ತಕ್ಷಣ 1930 (ಸೈಬರ್ ಆರ್ಥಿಕ ವಂಚನೆ ಸಹಾಯವಾಣಿ) ಗೆ ಕರೆ ಮಾಡಿ.\n"
                "2. https://cybercrime.gov.in/ ನಲ್ಲಿ ದೂರು ದಾಖಲಿಸಿ.\n"
                "3. ನಿಮ್ಮ ಬ್ಯಾಂಕಿನ ಅಧಿಕೃತ ಸಂಖ್ಯೆಗೆ ಕರೆ ಮಾಡಿ ಕಾರ್ಡ್/ನೆಟ್ ಬ್ಯಾಂಕಿಂಗ್ ಬ್ಲಾಕ್ ಮಾಡಿಸಿ.\n"
                "4. 12-ಅಂಕಿಯ UTR ಸಂಖ್ಯೆ ಮತ್ತು ಚಾಟ್ ಸ್ಕ್ರೀನ್‌ಶಾಟ್‌ಗಳನ್ನು ಉಳಿಸಿ.",
                ["ನನ್ನ ಬ್ಯಾಂಕ್ ಸಂಖ್ಯೆ ಹುಡುಕಿ", "ಸಾಕ್ಷ್ಯಗಳನ್ನು ಹೇಗೆ ಉಳಿಸಲಿ?"],
            )
        if language == "hi":
            return (
                "कृपया तुरंत ये 4 कदम उठाएं:\n"
                "1. तुरंत 1930 (साइबर फाइनेंशियल फ्रॉड हेल्पलाइन) पर कॉल करें।\n"
                "2. https://cybercrime.gov.in/ पर ऑनलाइन शिकायत दर्ज करें।\n"
                "3. अपने बैंक की आधिकारिक हेल्पलाइन पर कॉल करके कार्ड/नेट बैंकिंग ब्लॉक कराएं।\n"
                "4. 12-अंकीय UTR नंबर, फोन नंबर और स्क्रीनशॉट सबूत के तौर पर सुरक्षित रखें।",
                ["मेरे बैंक का नंबर दिखाएं", "क्या सबूत सुरक्षित रखें?"],
            )
        return (
            "Act immediately — time matters most:\n"
            "1. Call 1930 (India's 24x7 Cyber Financial Fraud Helpline) right now to request a fund freeze.\n"
            "2. Submit a report at https://cybercrime.gov.in/.\n"
            "3. Call your bank's official helpline (check our Verified Directory) to block cards, UPI, or net banking.\n"
            "4. Save the 12-digit UTR/transaction ID, phone numbers, and unedited chat screenshots.",
            ["How to find my bank helpline?", "What evidence should I save?"],
        )

    # 4. UPI / QR / Payment fraud
    if any(kw in q for kw in ("upi", "qr", "collect", "gpay", "phonepe", "paytm", "refund", "cashback")):
        if language == "kn":
            return (
                "UPI / QR ಸುರಕ್ಷತಾ ನಿಯಮ: ಹಣ ಪಡೆಯಲು ಅಥವಾ ರೀಫಂಡ್ ಪಡೆಯಲು ಎಂದಿಗೂ UPI PIN ನಮೂದಿಸಬೇಡಿ ಅಥವಾ QR ಸ್ಕ್ಯಾನ್ ಮಾಡಬೇಡಿ. "
                "UPI Verification Assistant ನಲ್ಲಿ UPI ID ಅಥವಾ QR Scanner ನಲ್ಲಿ ಚಿತ್ರವನ್ನು ಪರೀಕ್ಷಿಸಿ.",
                ["ಹಣ ಕಡಿತವಾಗಿದೆ", "ಯಾವ ಲಕ್ಷಣಗಳನ್ನು ಗಮನಿಸಬೇಕು?"],
            )
        if language == "hi":
            return (
                "UPI / QR का सुनहरा नियम: पैसे या रिफंड 'प्राप्त' करने के लिए कभी भी UPI PIN न डालें और न ही QR स्कैन करें। "
                "आप किसी संदिग्ध UPI ID या QR फोटो को हमारे UPI Verification Assistant या QR Code Scanner में चेक कर सकते हैं।",
                ["पैसे कट गए हैं", "नकली Collect रिक्वेस्ट कैसे पहचानें?"],
            )
        return (
            "Golden UPI Rule: Entering your UPI PIN or scanning a QR code ONLY sends money OUT — never IN. "
            "Never approve a 'Collect Request' to receive a refund, prize, or buyer advance. "
            "You can paste the UPI ID in our UPI Verification Assistant or upload the QR image in the QR Code Scanner before acting.",
            ["Already lost money", "How to spot fake collect requests?"],
        )

    # 5. Digital Arrest / Police / CBI / TRAI / Customs
    if any(
        kw in q
        for kw in ("digital arrest", "police", "cbi", "trai", "customs", "parcel", "skype", "video call", "arrest", "warrant", "ಪೊಲೀಸ್", "पुलिस")
    ):
        if language == "kn":
            return (
                "ಇದು 'ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್' ವಂಚನೆಯಾಗಿದೆ. ಭಾರತೀಯ ಪೊಲೀಸರು, CBI ಅಥವಾ ನ್ಯಾಯಾಲಯಗಳು ವೀಡಿಯೊ ಕರೆಯಲ್ಲಿ ಅರೆಸ್ಟ್ ಮಾಡುವುದಿಲ್ಲ ಅಥವಾ ಹಣ ಕೇಳುವುದಿಲ್ಲ. "
                "ತಕ್ಷಣ ಕರೆಯನ್ನು ಕಡಿತಗೊಳಿಸಿ, ಯಾರಿಗೂ ಹಣ ಕಳುಹಿಸಬೇಡಿ, ಮತ್ತು 1930 ಅಥವಾ 112 ಗೆ ವರದಿ ಮಾಡಿ.",
                ["ಹಣ ಕಳೆದುಕೊಂಡಿದ್ದೇನೆ", "ಇದನ್ನು ಎಲ್ಲಿ ವರದಿ ಮಾಡಬೇಕು?"],
            )
        if language == "hi":
            return (
                "यह 100% 'डिजिटल अरेस्ट' स्कैम है। भारतीय पुलिस, CBI, ED या कोर्ट कभी भी WhatsApp/Skype वीडियो कॉल पर गिरफ्तारी या पैसे की मांग नहीं करते। "
                "तुरंत कॉल काटें, कोई पैसा न भेजें और 1930 या 112 पर सूचित करें।",
                ["पैसे भेज दिए हैं", "कहाँ रिपोर्ट करूं?"],
            )
        return (
            "Hang up immediately — this matches a 'Digital Arrest' extortion scam. Indian Police, CBI, ED, Customs, and Courts NEVER conduct arrests, "
            "interrogations, or 'account verification transfers' over WhatsApp or Skype video calls. "
            "Do not transfer money or stay isolated on the call. Report the caller number on 1930 or https://cybercrime.gov.in/.",
            ["Already lost money", "Where should I report this?"],
        )

    # 6. Banking / KYC / OTP / Link / SMS / APK
    if any(
        kw in q
        for kw in ("link", "url", "sms", "whatsapp", "email", "kyc", "bank", "otp", "apk", "job", "loan", "investment", "crypto", "ಲಿಂಕ್", "ಬ್ಯಾಂಕ್", "लिंक", "बैंक", "नौकरी")
    ):
        if language == "kn":
            return (
                "ಅನುಮಾನಾಸ್ಪದ ಲಿಂಕ್ ಅಥವಾ ಸಂದೇಶವನ್ನು ಕ್ಲಿಕ್ ಮಾಡಬೇಡಿ ಮತ್ತು OTP/ಪಾಸ್‌ವರ್ಡ್ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ. "
                "ಪರಿಶೀಲಿಸಲು ಮುಖಪುಟದ ಸ್ಕ್ಯಾನರ್‌ನಲ್ಲಿ ಲಿಂಕ್, ಸಂದೇಶ ಅಥವಾ ಫೈಲ್ ಅನ್ನು ಅಂಟಿಸಿ 'Scan Now' ಒತ್ತಿರಿ.",
                ["ಸಹಾಯ ಬೇಕು", "ನನ್ನ ಬ್ಯಾಂಕ್ ಸಂಖ್ಯೆ ಎಲ್ಲಿ ಸಿಗುತ್ತದೆ?"],
            )
        if language == "hi":
            return (
                "किसी भी संदिग्ध लिंक पर क्लिक न करें, न ही कोई `.apk` फाइल इंस्टॉल करें और न OTP साझा करें। "
                "जांचने के लिए उस लिंक, SMS या फाइल को हमारे Universal Scan Center में पेस्ट करके 'अभी स्कैन करें' पर क्लिक करें।",
                ["मदद चाहिए", "आधिकारिक बैंक नंबर कहाँ देखें?"],
            )
        return (
            "Do NOT click the link, install any `.apk` file, or share an OTP. "
            "Paste the link or full message into our All-in-One Scan Center on the Home Dashboard and click 'Scan Now' for an instant 0–100 risk breakdown. "
            "For banking queries, always call the official toll-free helpline from our Verified Bank & Police Directory.",
            ["How do I use the scanner?", "Already lost money"],
        )

    # 7. How to use the website / PDF guide
    if any(kw in q for kw in ("how to use", "website", "guide", "tutorial", "feature", "ಹೇಗೆ ಬಳಸುವುದು", "कैसे इस्तेमाल", "वेबसाइट")):
        if language == "kn":
            return (
                "CyberShield AI ಬಳಸುವ ವಿಧಾನ:\n"
                "1) ಮುಖಪುಟದ ಸ್ಕ್ಯಾನರ್‌ನಲ್ಲಿ URL, PDF, ಚಿತ್ರ, ವೀಡಿಯೊ, ಫೋನ್, ಸಂದೇಶ, QR ಅಥವಾ UPI ಆಯ್ಕೆಮಾಡಿ.\n"
                "2) 'Scan Now' ಒತ್ತಿ 0–100 ರಿಸ್ಕ್ ಸ್ಕೋರ್ ಮತ್ತು ಕಾರಣಗಳನ್ನು ನೋಡಿ.\n"
                "3) 'Download PDF Report' ಮೂಲಕ ವರದಿ ಉಳಿಸಿ ಅಥವಾ ತುರ್ತು ಸಹಾಯಕ್ಕೆ 1930 ಗೆ ಕರೆ ಮಾಡಿ."
            ), ["ಅನುಮಾನಾಸ್ಪದ ಲಿಂಕ್", "ತುರ್ತು ಸಹಾಯ 1930"]
        if language == "hi":
            return (
                "CyberShield AI का उपयोग कैसे करें:\n"
                "1) Home Dashboard पर URL, PDF, Image, Video, Phone, Message, QR या UPI चुनें।\n"
                "2) सामग्री डालकर 'अभी स्कैन करें' दबाएं और 0–100 जोखिम स्कोर व कारण देखें।\n"
                "3) आप PDF रिपोर्ट डाउनलोड कर सकते हैं और आपात स्थिति में 1930 पर कॉल कर सकते हैं।"
            ), ["संदिग्ध लिंक जांचना है", "आपातकालीन सहायता 1930"]
        return (
            "How to use CyberShield AI:\n"
            "1) On the Home Dashboard or Scan Center, choose URL, PDF, Image, Video, Phone, Message, QR, or UPI.\n"
            "2) Enter the suspicious item (or drop a file) and click 'Scan Now' — links are never opened and files never run.\n"
            "3) Review the 0–100 risk score, warning signals, step-by-step advice, and download a PDF report if saved.\n"
            "4) You can also download the full Website Guide PDF from the 'About Platform' page.",
            ["Need help", "Suspicious link or SMS", "UPI or bank fraud"],
        )

    # 8. Evidence question follow-up or Bank directory question
    if any(kw in q for kw in ("evidence", "proof", "helpline", "directory", "bank number", "ಸಾಕ್ಷ್ಯ", "सबूत")):
        return (
            "Preserve unedited screenshots of chats/SMS, caller numbers, 12-digit UPI UTR numbers, and suspicious URLs. "
            "Open the 'Bank & Police Directory' in the left menu to look up verified toll-free bank helplines and state cyber police contacts.",
            ["Need help", "Already lost money"],
        )

    # 9. Polite closing
    if _THANKS_RE.search(question):
        if language == "kn":
            return ("ಸ್ವಾಗತ! ಸುರಕ್ಷಿತವಾಗಿರಿ — ನಿಲ್ಲಿಸಿ. ಸ್ಕ್ಯಾನ್ ಮಾಡಿ. ಪರಿಶೀಲಿಸಿ. ಸುರಕ್ಷಿತವಾಗಿರಿ.", [])
        if language == "hi":
            return ("आपका स्वागत है! सतर्क और सुरक्षित रहें — रुकें। स्कैन करें। सत्यापित करें।", [])
        return ("You're welcome! Stay alert and remember: STOP. SCAN. VERIFY. STAY SAFE.", [])

    # 10. Context-aware fallback when user gives a short reply after we asked "what type"
    if "what type" in prev_assistant or "किस प्रकार" in prev_assistant or "ಯಾವ ರೀತಿಯ" in prev_assistant:
        return (
            f"Got it — you mentioned '{question.strip()[:120]}'. Please paste the exact suspicious link, SMS/WhatsApp text, "
            "phone number, or UPI ID into the Scan Center (or describe whether money/OTP was shared) so I can give exact next steps.",
            ["Suspicious link or SMS", "UPI or bank fraud", "Already lost money"],
        )

    if language == "kn":
        return (
            "ನಾನು ನಿಮಗೆ ಸಹಾಯ ಮಾಡಲು ಇಲ್ಲಿದ್ದೇನೆ. ದಯವಿಟ್ಟು ಅನುಮಾನಾಸ್ಪದ ಲಿಂಕ್, SMS, UPI ID ಅಥವಾ ಏನಾಯಿತು ಎಂಬುದನ್ನು ವಿವರಿಸಿ, "
            "ಅಥವಾ ಸ್ಕ್ಯಾನರ್‌ನಲ್ಲಿ ಪರಿಶೀಲಿಸಿ. ಹಣ ಕಳೆದುಕೊಂಡಿದ್ದರೆ ತಕ್ಷಣ 1930 ಗೆ ಕರೆ ಮಾಡಿ.",
            _default_suggestions(language, None),
        )
    if language == "hi":
        return (
            "मैं आपकी मदद के लिए यहाँ हूँ। कृपया बताएं कि क्या हुआ (जैसे कोई संदिग्ध लिंक, SMS, UPI मांग या कॉल) "
            "या पहले All-in-One Scan Center में जांचें। पैसे कटने पर तुरंत 1930 पर कॉल करें।",
            _default_suggestions(language, None),
        )
    return (
        "I'm here to help! Tell me what happened — for example: 'I got a suspicious KYC SMS', 'Someone sent a QR code for a refund', "
        "or 'Fake police video call' — or paste the suspicious item in the Scan Center. If money was already lost, call 1930 right away.",
        _default_suggestions(language, None),
    )


def _deterministic_assistant_answer(
    question: str,
    language: str,
    scan: ScanRecord | None,
    history: list[dict[str, str]] | None = None,
) -> tuple[str, list[str]]:
    q = question.lower()
    hist = history or []

    if scan is None:
        return _conversational_general_reply(question, language, hist)

    # Allow natural greetings or thanks even when a scan is open
    if _GREETING_RE.match(question):
        if language == "kn":
            return (
                f"ನಮಸ್ಕಾರ! ನಾನು ನಿಮ್ಮ ಸ್ಕ್ಯಾನ್ {scan.scan_ref} ({scan.risk_score}/100) ಕುರಿತು ಸಹಾಯ ಮಾಡಲು ಸಿದ್ಧನಿದ್ದೇನೆ. ಏನು ತಿಳಿಯಲು ಬಯಸುತ್ತೀರಿ?",
                _default_suggestions(language, scan),
            )
        if language == "hi":
            return (
                f"नमस्ते! मैं आपके स्कैन {scan.scan_ref} ({scan.risk_score}/100) के बारे में मदद करने के लिए तैयार हूँ। आप क्या जानना चाहते हैं?",
                _default_suggestions(language, scan),
            )
        return (
            f"Hello! I have your scan {scan.scan_ref} (Risk: {scan.risk_score}/100 — {scan.risk_category.replace('_', ' ')}) loaded. What would you like to know?",
            _default_suggestions(language, scan),
        )

    if _GENERIC_HELP_RE.match(question):
        return (
            f"Sure! For scan {scan.scan_ref} ({scan.risk_score}/100), what would you like help with: why it was flagged, whether to call your bank/1930, or what to do right now?",
            _default_suggestions(language, scan),
        )

    if _THANKS_RE.search(question):
        return ("You're welcome! Stay safe and never share OTPs, PINs, or passwords.", [])

    rec_lang = (scan.recommendations_json or {}).get(language) or (scan.recommendations_json or {}).get("en", {})
    indicators = [ind.get("title", "") for ind in (scan.indicators_json or [])[:4] if ind.get("title")]
    ind_text = "; ".join(indicators) if indicators else "No critical indicators triggered"

    if any(w in q for w in ("why", "suspicious", "reason", "ಏಕೆ", "ಅನುಮಾನ", "ಕ್ಯೋಂ", "क्यों")):
        if language == "kn":
            return f"ಸ್ಕ್ಯಾನ್ ಉಲ್ಲೇಖ {scan.scan_ref} (ರಿಸ್ಕ್: {scan.risk_score}/100 - {scan.risk_category}). ಕಾರಣಗಳು: {ind_text}. {scan.summary_kn}", _default_suggestions(language, scan)
        if language == "hi":
            return f"स्कैन संदर्भ {scan.scan_ref} (जोखिम: {scan.risk_score}/100 - {scan.risk_category})। प्रमुख संकेत: {ind_text}। {scan.summary_hi}", _default_suggestions(language, scan)
        return f"Scan {scan.scan_ref} scored {scan.risk_score}/100 ({scan.risk_category}). Key findings: {ind_text}. {scan.summary_en}", _default_suggestions(language, scan)

    if any(w in q for w in ("type", "category", "scam is this", "ಯಾವ ರೀತಿ", "किस प्रकार")):
        cat = scan.scam_category.replace("_", " ")
        ans = (
            f"ವರ್ಗ: {cat}. {rec_lang.get('what_happened', scan.summary_kn)}"
            if language == "kn"
            else (
                f"श्रेणी: {cat}। {rec_lang.get('what_happened', scan.summary_hi)}"
                if language == "hi"
                else f"Detected pattern category: {cat}. {rec_lang.get('what_happened', scan.summary_en)}"
            )
        )
        return ans, _default_suggestions(language, scan)

    if any(w in q for w in ("bank", "police", "report", "1930", "ಬ್ಯಾಂಕ್", "ಪೊಲೀಸ್", "बैंक", "पुलिस")):
        contacts = "; ".join(rec_lang.get("whom_to_contact", []))
        reports = "; ".join(rec_lang.get("where_to_report", []))
        if language == "kn":
            return f"ಸಂಪರ್ಕಿಸಬೇಕಾದವರು: {contacts}. ದೂರು ನೀಡಲು: {reports}. ಹಣ ಕಡಿತವಾಗಿದ್ದರೆ ಅಥವಾ OTP ಹಂಚಿಕೊಂಡಿದ್ದರೆ ತಕ್ಷಣ ಬ್ಯಾಂಕ್ ಮತ್ತು 1930 ಗೆ ಕರೆ ಮಾಡಿ.", _default_suggestions(language, scan)
        if language == "hi":
            return f"संपर्क करें: {contacts}। रिपोर्ट करें: {reports}। यदि पैसे कटे हैं या OTP साझा हुआ है तो तुरंत अपने बैंक और 1930 पर कॉल करें।", _default_suggestions(language, scan)
        return f"Whom to contact: {contacts}. Where to report: {reports}. Contact your bank immediately if you clicked, entered credentials, or transferred funds.", _default_suggestions(language, scan)

    if any(w in q for w in ("avoid", "next time", "protect", "immediate", "what should i do", "ಏನು ಮಾಡಬೇಕು", "क्या करूं", "बचें")):
        actions = " | ".join(rec_lang.get("immediate_actions", []))
        avoid = " | ".join(rec_lang.get("what_to_avoid", []))
        if language == "kn":
            return f"ತಕ್ಷಣದ ಕ್ರಮಗಳು: {actions}. ತಪ್ಪಿಸಬೇಕಾದವುಗಳು: {avoid}", _default_suggestions(language, scan)
        if language == "hi":
            return f"तत्काल कदम: {actions}। इनसे बचें: {avoid}", _default_suggestions(language, scan)
        return f"Immediate actions: {actions}. What to avoid: {avoid}", _default_suggestions(language, scan)

    summary = scan.summary_kn if language == "kn" else (scan.summary_hi if language == "hi" else scan.summary_en)
    actions = "; ".join(rec_lang.get("immediate_actions", [])[:2])
    if language == "kn":
        return f"ಸ್ಕ್ಯಾನ್ {scan.scan_ref} ({scan.risk_score}/100): {summary} ತಕ್ಷಣದ ಸಲಹೆ: {actions}", _default_suggestions(language, scan)
    if language == "hi":
        return f"स्कैन {scan.scan_ref} ({scan.risk_score}/100): {summary} तत्काल सलाह: {actions}", _default_suggestions(language, scan)
    return f"Scan {scan.scan_ref} ({scan.risk_score}/100 - {scan.risk_category}): {summary} Recommended next steps: {actions}", _default_suggestions(language, scan)


async def answer_scan_question(
    question: str,
    language: str,
    scan: ScanRecord | None,
    history: list[dict[str, str]] | None = None,
) -> dict[str, object]:
    """Answer user chat messages naturally (ChatGPT-style multi-turn) grounded in safety & optional scan evidence."""
    settings = get_settings()
    reminder = _SAFETY_REMINDER.get(language, _SAFETY_REMINDER["en"])
    hist = history or []

    if not settings.is_ai_configured:
        answer_text, suggestions = _deterministic_assistant_answer(question, language, scan, hist)
        return {
            "answer": answer_text,
            "language": language,
            "mode": "local_deterministic_fallback",
            "provider": "local_grounded_assistant",
            "grounded_in_scan_ref": scan.scan_ref if scan else None,
            "safety_reminder": reminder,
            "suggested_replies": suggestions,
        }

    lang_name = {"en": "English", "kn": "Kannada", "hi": "Hindi"}.get(language, "English")
    evidence_context = (
        {
            "scan_ref": scan.scan_ref,
            "scan_type": scan.scan_type,
            "risk_score": scan.risk_score,
            "risk_category": scan.risk_category,
            "scam_category": scan.scam_category,
            "confidence_level": scan.confidence_level,
            "indicators": [
                {"title": i.get("title"), "severity": i.get("severity"), "evidence": i.get("evidence")}
                for i in (scan.indicators_json or [])[:8]
            ],
            "sources_checked": [e.get("engine_name") for e in (scan.engines_json or []) if e.get("status") == "completed"],
            "sources_unavailable": [e.get("engine_name") for e in (scan.engines_json or []) if e.get("status") != "completed"],
        }
        if scan
        else "No scan attached — general cybersecurity awareness & support chat."
    )

    recent_turns = [
        {"role": t.get("role"), "content": str(t.get("content", ""))[:500]}
        for t in hist[-8:]
    ]

    system_prompt = (
        f"You are CyberShield AI, a helpful, warm, ChatGPT-style public cybersecurity assistant replying in {lang_name}. "
        "Keep answers concise, plain-language, and natural (greet back warmly on 'hi', ask 'what type of help' on 'need help', etc.). "
        "When scan evidence is provided, ground factual risk explanations strictly in that evidence. "
        "NEVER ask the user for OTP, PIN, password, CVV, or bank credentials. Never guarantee 100% safety. "
        "Mention India's 1930 helpline or https://cybercrime.gov.in/ when financial fraud risk is involved. "
        "Return JSON with keys: answer (string) and suggested_replies (array of 2-4 short follow-up prompts)."
    )
    user_payload = (
        f"Scan Context:\n{evidence_context}\n\n"
        f"Recent Conversation:\n{recent_turns}\n\n"
        f"<user_message>{question[:1200]}</user_message>"
    )

    try:
        reply, provider_label = await call_structured_llm(
            system_prompt, user_payload, AssistantStructuredReply
        )
        return {
            "answer": reply.answer,
            "language": language,
            "mode": "live_ai",
            "provider": provider_label,
            "grounded_in_scan_ref": scan.scan_ref if scan else None,
            "safety_reminder": reminder,
            "suggested_replies": reply.suggested_replies or _default_suggestions(language, scan),
        }
    except AIClientError:
        answer_text, suggestions = _deterministic_assistant_answer(question, language, scan, hist)
        return {
            "answer": answer_text,
            "language": language,
            "mode": "local_deterministic_fallback",
            "provider": "local_grounded_assistant",
            "grounded_in_scan_ref": scan.scan_ref if scan else None,
            "safety_reminder": reminder,
            "suggested_replies": suggestions,
        }
