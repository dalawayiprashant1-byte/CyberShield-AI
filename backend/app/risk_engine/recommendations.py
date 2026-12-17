from __future__ import annotations

from typing import Any


_COMMON_REPORT_CHANNELS = {
    "en": [
        "Call 1930 immediately for cyber financial fraud (India)",
        "Report online at https://cybercrime.gov.in/",
        "Call 112 in case of urgent threat, extortion, or personal safety emergency",
        "Report suspicious calls/SMS on DoT Chakshu (https://sancharsaathi.gov.in/)",
    ],
    "kn": [
        "ಸೈಬರ್ ಆರ್ಥಿಕ ವಂಚನೆಗೆ ತಕ್ಷಣ 1930 ಗೆ ಕರೆ ಮಾಡಿ",
        "https://cybercrime.gov.in/ ಪೋರ್ಟಲ್‌ನಲ್ಲಿ ಆನ್‌ಲೈನ್ ದೂರು ದಾಖಲಿಸಿ",
        "ತುರ್ತು ಬೆದರಿಕೆ ಅಥವಾ ವೈಯಕ್ತಿಕ ಸುರಕ್ಷತೆಗೆ 112 ಗೆ ಕರೆ ಮಾಡಿ",
        "ಅನುಮಾನಾಸ್ಪದ ಕರೆ/SMSಗಳನ್ನು DoT ಚಕ್ಷು (https://sancharsaathi.gov.in/) ಮೂಲಕ ವರದಿ ಮಾಡಿ",
    ],
    "hi": [
        "साइबर वित्तीय धोखाधड़ी के लिए तुरंत 1930 पर कॉल करें",
        "https://cybercrime.gov.in/ पोर्टल पर ऑनलाइन शिकायत दर्ज करें",
        "आपातकालीन धमकी या व्यक्तिगत सुरक्षा संकट में 112 पर कॉल करें",
        "संदिग्ध कॉल/SMS की रिपोर्ट DoT चक्षु (https://sancharsaathi.gov.in/) पर करें",
    ],
}


_CATEGORY_PLAYBOOKS: dict[str, dict[str, dict[str, Any]]] = {
    "banking_fraud": {
        "en": {
            "what_happened": "This content displays characteristics of a banking or KYC impersonation scam attempting to steal credentials or trigger unauthorized transactions.",
            "what_to_avoid": [
                "Never click login or KYC update links received over SMS, WhatsApp, or email.",
                "Never disclose your OTP, ATM PIN, CVV, net banking password, or Aadhaar OTP.",
                "Do not install remote-access apps (AnyDesk, TeamViewer, QuickSupport) for anyone claiming to be bank staff.",
            ],
            "immediate_actions": [
                "Contact your bank immediately using the official toll-free number on the back of your card or our Verified Directory.",
                "Block/freeze affected cards, net banking, or UPI access if any detail was shared.",
                "Capture screenshots, sender number/URL, and transaction reference IDs as evidence.",
            ],
            "whom_to_contact": [
                "Your bank's official 24x7 fraud & card-blocking helpline",
                "Cyber Financial Fraud Helpline: 1930",
            ],
        },
        "kn": {
            "what_happened": "ಈ ವಿಷಯವು ಬ್ಯಾಂಕಿಂಗ್ ಅಥವಾ KYC ಹೆಸರಿನಲ್ಲಿ ನಿಮ್ಮ ಪಾಸ್‌ವರ್ಡ್, OTP ಅಥವಾ ಹಣವನ್ನು ಕದಿಯಲು ಯತ್ನಿಸುವ ವಂಚನೆಯ ಲಕ್ಷಣಗಳನ್ನು ತೋರಿಸುತ್ತದೆ.",
            "what_to_avoid": [
                "SMS, WhatsApp ಅಥವಾ ಇಮೇಲ್‌ನಲ್ಲಿ ಬಂದ ಲಿಂಕ್‌ಗಳ ಮೂಲಕ ಬ್ಯಾಂಕ್ ಅಥವಾ KYC ಮಾಹಿತಿ ನಮೂದಿಸಬೇಡಿ.",
                "OTP, ATM PIN, CVV ಅಥವಾ ನೆಟ್-ಬ್ಯಾಂಕಿಂಗ್ ಪಾಸ್‌ವರ್ಡ್ ಅನ್ನು ಯಾರಿಗೂ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ.",
                "ಬ್ಯಾಂಕ್ ಸಿಬ್ಬಂದಿ ಎಂದು ಹೇಳುವವರ ಮಾತಿನಂತೆ ಸ್ಕ್ರೀನ್-ಶೇರಿಂಗ್ ಆ್ಯಪ್‌ಗಳನ್ನು ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಬೇಡಿ.",
            ],
            "immediate_actions": [
                "ನಿಮ್ಮ ಕಾರ್ಡ್ ಹಿಂದಿರುವ ಅಥವಾ ನಮ್ಮ ಅಧಿಕೃತ ಡೈರೆಕ್ಟರಿಯಲ್ಲಿರುವ ಬ್ಯಾಂಕ್ ಟೋಲ್-ಫ್ರೀ ಸಂಖ್ಯೆಗೆ ತಕ್ಷಣ ಕರೆ ಮಾಡಿ.",
                "ಯಾವುದೇ ವಿವರ ಹಂಚಿಕೊಂಡಿದ್ದರೆ ತಕ್ಷಣ ಕಾರ್ಡ್ ಮತ್ತು ನೆಟ್ ಬ್ಯಾಂಕಿಂಗ್ ಬ್ಲಾಕ್ ಮಾಡಿಸಿ.",
                "ಸ್ಕ್ರೀನ್‌ಶಾಟ್‌ಗಳು, ಕಳುಹಿಸಿದವರ ಸಂಖ್ಯೆ ಮತ್ತು ವಹಿವಾಟು ID ಯನ್ನು ಸಾಕ್ಷ್ಯವಾಗಿ ಉಳಿಸಿ.",
            ],
            "whom_to_contact": [
                "ನಿಮ್ಮ ಬ್ಯಾಂಕಿನ ಅಧಿಕೃತ 24x7 ವಂಚನೆ ಸಹಾಯವಾಣಿ",
                "ಸೈಬರ್ ಆರ್ಥಿಕ ವಂಚನೆ ಸಹಾಯವಾಣಿ: 1930",
            ],
        },
        "hi": {
            "what_happened": "यह सामग्री बैंकिंग या KYC के नाम पर पासवर्ड, OTP या पैसे चुराने की धोखाधड़ी के लक्षण दिखाती है।",
            "what_to_avoid": [
                "SMS, WhatsApp या ईमेल में आए किसी भी बैंक या KYC लिंक पर क्लिक न करें।",
                "OTP, ATM PIN, CVV या नेट-बैंकिंग पासवर्ड किसी के साथ साझा न करें।",
                "बैंक कर्मचारी होने का दावा करने वालों के कहने पर स्क्रीन-शेयरिंग ऐप इंस्टॉल न करें।",
            ],
            "immediate_actions": [
                "अपने कार्ड के पीछे लिखे या हमारी वेरिफाइड डायरेक्टरी में दिए आधिकारिक टोल-फ्री नंबर पर बैंक को तुरंत कॉल करें।",
                "यदि कोई जानकारी साझा हुई है तो तुरंत कार्ड, नेट बैंकिंग या UPI ब्लॉक कराएं।",
                "स्क्रीनशॉट, सेंडर नंबर/लिंक और ट्रांजैक्शन रेफरेंस नंबर सबूत के तौर पर सुरक्षित रखें।",
            ],
            "whom_to_contact": [
                "आपके बैंक की आधिकारिक 24x7 फ्रॉड हेल्पलाइन",
                "साइबर वित्तीय धोखाधड़ी हेल्पलाइन: 1930",
            ],
        },
    },
    "upi_fraud": {
        "en": {
            "what_happened": "This request exhibits indicators of UPI payment manipulation, collect-request abuse, or payee impersonation.",
            "what_to_avoid": [
                "Do NOT enter your UPI PIN to 'receive' money, refunds, cashback, or buyer payments.",
                "Do NOT approve unknown or unexpected UPI collect requests.",
                "Do NOT scan unverified QR codes shared by strangers in marketplaces or chats.",
            ],
            "immediate_actions": [
                "Decline the collect request inside your UPI app and block the sender.",
                "If money was already debited, call 1930 immediately and raise a dispute inside your UPI app and bank.",
                "Save the UTR/UPI reference ID, VPA handle, and chat screenshots.",
            ],
            "whom_to_contact": [
                "Your UPI app's in-app dispute desk & your linked bank helpline",
                "National Cyber Financial Fraud Helpline: 1930 & NPCI (https://www.npci.org.in/)",
            ],
        },
        "kn": {
            "what_happened": "ಈ ವಿನಂತಿಯು UPI ಪಾವತಿ ವಂಚನೆ, ನಕಲಿ Collect ವಿನಂತಿ ಅಥವಾ ಹಣ ಪಡೆಯುವ ನೆಪದಲ್ಲಿ ಹಣ ಕದಿಯುವ ಲಕ್ಷಣಗಳನ್ನು ಹೊಂದಿದೆ.",
            "what_to_avoid": [
                "ಹಣ ಪಡೆಯಲು, ರೀಫಂಡ್ ಪಡೆಯಲು ಅಥವಾ ಕ್ಯಾಶ್‌ಬ್ಯಾಕ್ ಪಡೆಯಲು ಎಂದಿಗೂ UPI PIN ನಮೂದಿಸಬೇಡಿ.",
                "ಅಪರಿಚಿತರು ಕಳುಹಿಸಿದ UPI Collect ವಿನಂತಿಗಳನ್ನು ಅನುಮೋದಿಸಬೇಡಿ.",
                "ಚಾಟ್ ಅಥವಾ ಮಾರ್ಕೆಟ್‌ಪ್ಲೇಸ್‌ನಲ್ಲಿ ಅಪರಿಚಿತರು ಕಳುಹಿಸುವ QR ಕೋಡ್ ಸ್ಕ್ಯಾನ್ ಮಾಡಬೇಡಿ.",
            ],
            "immediate_actions": [
                "ನಿಮ್ಮ UPI ಆ್ಯಪ್‌ನಲ್ಲಿ ವಿನಂತಿಯನ್ನು ತಕ್ಷಣ ತಿರಸ್ಕರಿಸಿ (Decline) ಮತ್ತು ಕಳುಹಿಸಿದವರನ್ನು ಬ್ಲಾಕ್ ಮಾಡಿ.",
                "ಹಣ ಕಡಿತವಾಗಿದ್ದರೆ ತಕ್ಷಣ 1930 ಗೆ ಕರೆ ಮಾಡಿ ಹಾಗೂ UPI ಆ್ಯಪ್ ಮತ್ತು ಬ್ಯಾಂಕ್‌ನಲ್ಲಿ ದೂರು ದಾಖಲಿಸಿ.",
                "UTR/UPI ರೆಫರೆನ್ಸ್ ಸಂಖ್ಯೆ, VPA ID ಮತ್ತು ಚಾಟ್ ಸ್ಕ್ರೀನ್‌ಶಾಟ್‌ಗಳನ್ನು ಸಂಗ್ರಹಿಸಿ.",
            ],
            "whom_to_contact": [
                "ನಿಮ್ಮ UPI ಆ್ಯಪ್ ಸಹಾಯ ಕೇಂದ್ರ ಮತ್ತು ಲಿಂಕ್ ಮಾಡಿದ ಬ್ಯಾಂಕ್",
                "ರಾಷ್ಟ್ರೀಯ ಸೈಬರ್ ಸಹಾಯವಾಣಿ: 1930 ಮತ್ತು NPCI",
            ],
        },
        "hi": {
            "what_happened": "यह अनुरोध UPI भुगतान हेरफेर, नकली Collect रिक्वेस्ट या पैसे प्राप्त करने के बहाने धोखाधड़ी के संकेत देता है।",
            "what_to_avoid": [
                "पैसे, रिफंड या कैशबैक 'प्राप्त' करने के लिए कभी भी UPI PIN दर्ज न करें।",
                "किसी भी अनजान UPI Collect अनुरोध को स्वीकार (Approve) न करें।",
                "चैट या ऑनलाइन मार्केटप्लेस में अनजान लोगों द्वारा भेजे गए QR कोड स्कैन न करें।",
            ],
            "immediate_actions": [
                "अपने UPI ऐप में इस अनुरोध को तुरंत अस्वीकार (Decline) करें और भेजने वाले को ब्लॉक करें।",
                "यदि पैसे कट चुके हैं, तो तुरंत 1930 पर कॉल करें और UPI ऐप व बैंक में विवाद दर्ज करें।",
                "UTR/UPI रेफरेंस नंबर, VPA आईडी और चैट के स्क्रीनशॉट सुरक्षित रखें।",
            ],
            "whom_to_contact": [
                "आपका UPI ऐप सहायता केंद्र और संबंधित बैंक की हेल्पलाइन",
                "राष्ट्रीय साइबर हेल्पलाइन: 1930 और NPCI",
            ],
        },
    },
    "digital_arrest": {
        "en": {
            "what_happened": "This content matches 'Digital Arrest' extortion patterns where fraudsters impersonate Police, CBI, Customs, or TRAI to frighten victims into transferring money.",
            "what_to_avoid": [
                "Do NOT stay on coercive video calls or obey threats of immediate arrest.",
                "Do NOT transfer money for 'bail', 'verification', or 'safe government account' checks.",
                "Do NOT share Aadhaar, bank statements, or screen access over Skype/WhatsApp.",
            ],
            "immediate_actions": [
                "Disconnect the call or block the contact immediately — Indian law enforcement never conducts digital arrests or collects fines on video calls.",
                "Inform a trusted family member right away and verify directly with your local police station.",
                "Report the caller number, fake notice PDF, and call logs at 1930 and https://cybercrime.gov.in/.",
            ],
            "whom_to_contact": [
                "National Cyber Crime Helpline: 1930 / Emergency: 112",
                "Local Police Station or State Cyber Crime Cell",
            ],
        },
        "kn": {
            "what_happened": "ಈ ವಿಷಯವು ಪೊಲೀಸ್, CBI, ಕಸ್ಟಮ್ಸ್ ಅಥವಾ TRAI ಅಧಿಕಾರಿಗಳ ಸೋಗಿನಲ್ಲಿ ಬೆದರಿಸಿ ಹಣ ವಸೂಲಿ ಮಾಡುವ 'ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್' ವಂಚನೆಯಂತಿದೆ.",
            "what_to_avoid": [
                "ಬೆದರಿಕೆ ವೀಡಿಯೊ ಕರೆಗಳಲ್ಲಿ ಮುಂದುವರಿಯಬೇಡಿ ಮತ್ತು ಭಯದಿಂದ ಹಣ ವರ್ಗಾಯಿಸಬೇಡಿ.",
                "ತನಿಖೆ ಅಥವಾ ಜಾಮೀನಿಗಾಗಿ 'ಸರ್ಕಾರಿ ಖಾತೆಗೆ' ಹಣ ಕಳುಹಿಸಬೇಡಿ.",
                "ವೀಡಿಯೊ ಕರೆಯಲ್ಲಿ ಆಧಾರ್, ಬ್ಯಾಂಕ್ ವಿವರ ಅಥವಾ ಸ್ಕ್ರೀನ್ ಶೇರ್ ನೀಡಬೇಡಿ.",
            ],
            "immediate_actions": [
                "ತಕ್ಷಣ ಕರೆಯನ್ನು ಕಡಿತಗೊಳಿಸಿ — ಭಾರತೀಯ ಪೊಲೀಸರು ವೀಡಿಯೊ ಕರೆಯಲ್ಲಿ 'ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್' ಮಾಡುವುದಿಲ್ಲ.",
                "ಕುಟುಂಬದವರಿಗೆ ತಕ್ಷಣ ತಿಳಿಸಿ ಮತ್ತು ಸ್ಥಳೀಯ ಪೊಲೀಸ್ ಠಾಣೆಯ ಮೂಲಕ ಖಚಿತಪಡಿಸಿಕೊಳ್ಳಿ.",
                "ಕರೆ ಮಾಡಿದ ಸಂಖ್ಯೆ ಮತ್ತು ನಕಲಿ ನೋಟಿಸ್‌ಗಳನ್ನು 1930 ಮತ್ತು cybercrime.gov.in ನಲ್ಲಿ ವರದಿ ಮಾಡಿ.",
            ],
            "whom_to_contact": [
                "ರಾಷ್ಟ್ರೀಯ ಸೈಬರ್ ಸಹಾಯವಾಣಿ: 1930 / ತುರ್ತು ಸಹಾಯ: 112",
                "ಸ್ಥಳೀಯ ಪೊಲೀಸ್ ಠಾಣೆ ಅಥವಾ ಸೈಬರ್ ಕ್ರೈಮ್ ಘಟಕ",
            ],
        },
        "hi": {
            "what_happened": "यह सामग्री 'डिजिटल अरेस्ट' उगाही पैटर्न से मेल खाती है, जिसमें ठग पुलिस, CBI, कस्टम या TRAI अधिकारी बनकर डराते और पैसे मांगते हैं।",
            "what_to_avoid": [
                "धमकी भरे वीडियो कॉल पर न रुकें और गिरफ्तारी के डर से पैसे न भेजें।",
                "'वेरिफिकेशन' या 'जमानत' के नाम पर किसी भी खाते में पैसे ट्रांसफर न करें।",
                "वीडियो कॉल पर आधार, बैंक विवरण या स्क्रीन एक्सेस बिल्कुल न दें।",
            ],
            "immediate_actions": [
                "तुरंत कॉल काटें — भारतीय पुलिस या जांच एजेंसियां वीडियो कॉल पर डिजिटल अरेस्ट नहीं करतीं।",
                "परिवार के किसी सदस्य को बताएं और नजदीकी पुलिस थाने से सीधे सत्यापन करें।",
                "कॉलर नंबर, फर्जी नोटिस और कॉल रिकॉर्ड 1930 तथा cybercrime.gov.in पर रिपोर्ट करें।",
            ],
            "whom_to_contact": [
                "राष्ट्रीय साइबर हेल्पलाइन: 1930 / आपातकालीन सेवा: 112",
                "नजदीकी पुलिस स्टेशन या राज्य साइबर सेल",
            ],
        },
    },
    "fake_job": {
        "en": {
            "what_happened": "This looks like a fraudulent job or task-based income offer requesting upfront registration fees, deposits, or sensitive identity documents.",
            "what_to_avoid": [
                "Never pay registration fees, training charges, laptop deposits, or task-unlock top-ups for a job.",
                "Do not click unverified hiring links or share bank passwords/OTP for 'salary setup'.",
            ],
            "immediate_actions": [
                "Stop all payments and verify the employer through their official corporate careers portal.",
                "Preserve offer letters, Telegram/WhatsApp chats, and payment receipts for reporting.",
            ],
            "whom_to_contact": [
                "Cyber Crime Helpline: 1930 (if money was paid)",
                "Official HR portal of the named organization",
            ],
        },
        "kn": {
            "what_happened": "ಇದು ಉದ್ಯೋಗ ಅಥವಾ ಆನ್‌ಲೈನ್ ಟಾಸ್ಕ್ ಹೆಸರಿನಲ್ಲಿ ಮುಂಗಡ ಹಣ ಅಥವಾ ವೈಯಕ್ತಿಕ ದಾಖಲೆಗಳನ್ನು ಕೇಳುವ ನಕಲಿ ಉದ್ಯೋಗ ವಂಚನೆಯ ಲಕ್ಷಣಗಳನ್ನು ತೋರಿಸುತ್ತದೆ.",
            "what_to_avoid": [
                "ಉದ್ಯೋಗಕ್ಕಾಗಿ ನೋಂದಣಿ ಶುಲ್ಕ, ಠೇವಣಿ ಅಥವಾ ಟಾಸ್ಕ್ ಅನ್‌ಲಾಕ್ ಹಣವನ್ನು ಎಂದಿಗೂ ಪಾವತಿಸಬೇಡಿ.",
                "ಅನಧಿಕೃತ ಲಿಂಕ್‌ಗಳನ್ನು ಕ್ಲಿಕ್ ಮಾಡಬೇಡಿ ಮತ್ತು ಬ್ಯಾಂಕ್ ಪಾಸ್‌ವರ್ಡ್ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ.",
            ],
            "immediate_actions": [
                "ಎಲ್ಲಾ ಪಾವತಿಗಳನ್ನು ತಕ್ಷಣ ನಿಲ್ಲಿಸಿ ಮತ್ತು ಕಂಪನಿಯ ಅಧಿಕೃತ ವೆಬ್‌ಸೈಟ್‌ನಲ್ಲಿ ಉದ್ಯೋಗವನ್ನು ಪರಿಶೀಲಿಸಿ.",
                "ನಕಲಿ ಆಫರ್ ಲೆಟರ್, ಚಾಟ್ ಮತ್ತು ಪಾವತಿ ರಶೀದಿಗಳನ್ನು ಸಾಕ್ಷ್ಯವಾಗಿ ಸಂಗ್ರಹಿಸಿ.",
            ],
            "whom_to_contact": [
                "ಹಣ ಪಾವತಿಸಿದ್ದರೆ ಸೈಬರ್ ಸಹಾಯವಾಣಿ: 1930",
                "ಸಂಬಂಧಿತ ಕಂಪನಿಯ ಅಧಿಕೃತ HR ವಿಭಾಗ",
            ],
        },
        "hi": {
            "what_happened": "यह नौकरी या ऑनलाइन टास्क के नाम पर अग्रिम शुल्क, डिपॉज़िट या पहचान पत्र मांगने वाले फर्जी जॉब स्कैम जैसा दिखता है।",
            "what_to_avoid": [
                "नौकरी के लिए रजिस्ट्रेशन फीस, ट्रेनिंग चार्ज या टास्क डिपॉज़िट कभी न दें।",
                "संदिग्ध हायरिंग लिंक पर क्लिक न करें और सैलरी सेटअप के नाम पर बैंक OTP साझा न करें।",
            ],
            "immediate_actions": [
                "सभी भुगतान तुरंत रोकें और कंपनी के आधिकारिक करियर पोर्टल से भर्ती की पुष्टि करें।",
                "ऑफर लेटर, चैट और भुगतान रसीद को सबूत के रूप में सुरक्षित रखें।",
            ],
            "whom_to_contact": [
                "यदि भुगतान किया है तो साइबर हेल्पलाइन: 1930",
                "संबंधित कंपनी का आधिकारिक HR पोर्टल",
            ],
        },
    },
    "investment_scam": {
        "en": {
            "what_happened": "This content contains promises of guaranteed high returns, crypto doubling, or unverified trading groups typical of investment fraud.",
            "what_to_avoid": [
                "Avoid schemes promising guaranteed daily profits, insider stock tips, or unrealistic returns.",
                "Never transfer investment funds to personal bank accounts or unknown UPI IDs.",
            ],
            "immediate_actions": [
                "Check registration status on SEBI (https://www.sebi.gov.in/) and RBI Sachet (https://sachet.rbi.org.in/).",
                "Preserve bank transfers, Telegram group links, and app screenshots to report fraud.",
            ],
            "whom_to_contact": [
                "Cyber Crime Helpline: 1930",
                "RBI Sachet Portal & SEBI SCORES grievance portal",
            ],
        },
        "kn": {
            "what_happened": "ಇದು ಖಚಿತ ಹೆಚ್ಚಿನ ಲಾಭ, ಕ್ರಿಪ್ಟೋ ಡಬ್ಲಿಂಗ್ ಅಥವಾ ಅನಧಿಕೃತ ಟ್ರೇಡಿಂಗ್ ಗುಂಪುಗಳ ಮೂಲಕ ಹಣ ಸೆಳೆಯುವ ಹೂಡಿಕೆ ವಂಚನೆಯ ಲಕ್ಷಣಗಳನ್ನು ಹೊಂದಿದೆ.",
            "what_to_avoid": [
                "ಖಚಿತ ದೈನಂದಿನ ಲಾಭ ಅಥವಾ ಅಸಾಧ್ಯ ಆದಾಯದ ಭರವಸೆಗಳನ್ನು ನಂಬಬೇಡಿ.",
                "ಹೂಡಿಕೆ ಹೆಸರಿನಲ್ಲಿ ವೈಯಕ್ತಿಕ ಖಾತೆ ಅಥವಾ ಅಪರಿಚಿತ UPI IDಗಳಿಗೆ ಹಣ ಕಳುಹಿಸಬೇಡಿ.",
            ],
            "immediate_actions": [
                "SEBI ಮತ್ತು RBI Sachet (https://sachet.rbi.org.in/) ಮೂಲಕ ಸಂಸ್ಥೆಯ ನೋಂದಣಿಯನ್ನು ಪರಿಶೀಲಿಸಿ.",
                "ವಹಿವಾಟು ವಿವರಗಳು ಮತ್ತು ಚಾಟ್ ಸಾಕ್ಷ್ಯಗಳನ್ನು ಉಳಿಸಿ ತಕ್ಷಣ ದೂರು ನೀಡಿ.",
            ],
            "whom_to_contact": [
                "ಸೈಬರ್ ಸಹಾಯವಾಣಿ: 1930",
                "RBI Sachet ಪೋರ್ಟಲ್ ಮತ್ತು SEBI",
            ],
        },
        "hi": {
            "what_happened": "इस सामग्री में गारंटीड मुनाफे, क्रिप्टो डबल करने या अनधिकृत ट्रेडिंग ग्रुप जैसे निवेश धोखाधड़ी के संकेत हैं।",
            "what_to_avoid": [
                "गारंटीड दैनिक मुनाफे या अवास्तविक रिटर्न का वादा करने वाली योजनाओं से दूर रहें।",
                "निवेश के नाम पर किसी व्यक्तिगत खाते या अनजान UPI ID पर पैसे न भेजें।",
            ],
            "immediate_actions": [
                "SEBI और RBI Sachet (https://sachet.rbi.org.in/) पर कंपनी के पंजीकरण की जांच करें।",
                "बैंक ट्रांजैक्शन, ग्रुप लिंक और स्क्रीनशॉट सबूत के तौर पर सहेज कर रिपोर्ट करें।",
            ],
            "whom_to_contact": [
                "साइबर हेल्पलाइन: 1930",
                "RBI Sachet पोर्टल और SEBI",
            ],
        },
    },
    "deepfake_impersonation": {
        "en": {
            "what_happened": "Indicators suggest potential voice/video impersonation or urgent authority/relative manipulation. Note: automated tools flag indicators only and cannot conclusively prove media authenticity.",
            "what_to_avoid": [
                "Never transfer money solely because of an urgent voice note, video call, or cloned relative message.",
                "Do not rely on caller ID or profile picture alone as proof of identity.",
            ],
            "immediate_actions": [
                "Hang up and call the person back using a known, independently saved phone number.",
                "Ask a private verification question only the real person would know.",
            ],
            "whom_to_contact": [
                "Your family member/colleague directly via trusted offline contact",
                "Cyber Crime Helpline: 1930 (if money was transferred)",
            ],
        },
        "kn": {
            "what_happened": "ಧ್ವನಿ ಅಥವಾ ವೀಡಿಯೊ ಸೋಗಿನ ಸೂಚನೆಗಳು ಕಂಡುಬಂದಿವೆ. ಗಮನಿಸಿ: ಸ್ವಯಂಚಾಲಿತ ವ್ಯವಸ್ಥೆಯು ಅನುಮಾನಾಸ್ಪದ ಸೂಚನೆಗಳನ್ನು ಮಾತ್ರ ತೋರಿಸುತ್ತದೆ, ಅಂತಿಮ ಸತ್ಯಾಸತ್ಯತೆಯನ್ನು ದೃಢೀಕರಿಸುವುದಿಲ್ಲ.",
            "what_to_avoid": [
                "ತುರ್ತು ಧ್ವನಿ ಸಂದೇಶ ಅಥವಾ ವೀಡಿಯೊ ಕರೆಯ ಆಧಾರದ ಮೇಲೆ ಮಾತ್ರ ಹಣ ವರ್ಗಾಯಿಸಬೇಡಿ.",
                "ಪ್ರೊಫೈಲ್ ಚಿತ್ರ ಅಥವಾ ಕಾಲರ್ ID ಯನ್ನು ಮಾತ್ರ ನಂಬಬೇಡಿ.",
            ],
            "immediate_actions": [
                "ಕರೆ ಕಡಿತಗೊಳಿಸಿ, ನಿಮ್ಮ ಬಳಿ ಮೊದಲೇ ಉಳಿಸಿರುವ ಅಧಿಕೃತ ಸಂಖ್ಯೆಗೆ ನೀವೇ ಕರೆ ಮಾಡಿ ಖಚಿತಪಡಿಸಿಕೊಳ್ಳಿ.",
                "ನಿಜವಾದ ವ್ಯಕ್ತಿಗೆ ಮಾತ್ರ ತಿಳಿದಿರುವ ಪ್ರಶ್ನೆಯನ್ನು ಕೇಳಿ ದೃಢೀಕರಿಸಿ.",
            ],
            "whom_to_contact": [
                "ನಿಮ್ಮ ಕುಟುಂಬಸ್ಥರು ಅಥವಾ ಪರಿಚಯಸ್ಥರ ನೇರ ಫೋನ್ ಸಂಖ್ಯೆ",
                "ಹಣ ಕಳೆದುಕೊಂಡಿದ್ದರೆ ಸೈಬರ್ ಸಹಾಯವಾಣಿ: 1930",
            ],
        },
        "hi": {
            "what_happened": "इसमें आवाज़ या वीडियो के माध्यम से किसी के रूप धारण (इम्पर्सनेशन) के संकेत मिले हैं। ध्यान दें: स्वचालित टूल केवल संदिग्ध संकेत दिखाते हैं, प्रमाणिकता की अंतिम पुष्टि नहीं करते।",
            "what_to_avoid": [
                "केवल किसी अर्जेंट वॉइस नोट या वीडियो कॉल के आधार पर पैसे बिल्कुल न भेजें।",
                "केवल प्रोफाइल फोटो या कॉलर आईडी पर भरोसा न करें।",
            ],
            "immediate_actions": [
                "कॉल काटें और पहले से सेव किए गए असली नंबर पर खुद कॉल करके पुष्टि करें।",
                "कोई ऐसा निजी सवाल पूछें जिसका जवाब केवल असली व्यक्ति को पता हो।",
            ],
            "whom_to_contact": [
                "संबंधित व्यक्ति का आपका पहले से सुरक्षित नंबर",
                "पैसे भेज दिए हों तो साइबर हेल्पलाइन: 1930",
            ],
        },
    },
    "malware_apk": {
        "en": {
            "what_happened": "This file or link shows signs of malicious software, embedded active scripts, or dangerous APK/executable delivery.",
            "what_to_avoid": [
                "Do NOT open, run, enable macros/JavaScript, or install APK files from unknown links or chats.",
                "Do NOT grant Accessibility, SMS-read, or Device Admin permissions to unverified apps.",
            ],
            "immediate_actions": [
                "Delete the file without opening it; if already installed, turn off internet/Wi-Fi and uninstall the suspicious app immediately.",
                "Change banking and email passwords from a separate clean device and call your bank + 1930 if banking apps are on that phone.",
            ],
            "whom_to_contact": [
                "Your bank helpline & 1930 (if OTPs/accounts may be exposed)",
                "CERT-In guidance via https://www.cert-in.org.in/",
            ],
        },
        "kn": {
            "what_happened": "ಈ ಫೈಲ್ ಅಥವಾ ಲಿಂಕ್ ಹಾನಿಕಾರಕ ಸಾಫ್ಟ್‌ವೇರ್, ಗುಪ್ತ ಸ್ಕ್ರಿಪ್ಟ್‌ಗಳು ಅಥವಾ ಅಪಾಯಕಾರಿ APK ಆ್ಯಪ್ ಲಕ್ಷಣಗಳನ್ನು ತೋರಿಸುತ್ತದೆ.",
            "what_to_avoid": [
                "ಅಪರಿಚಿತ ಲಿಂಕ್ ಅಥವಾ ಚಾಟ್‌ಗಳಿಂದ ಬಂದ APK ಅಥವಾ ಅನುಮಾನಾಸ್ಪದ ಫೈಲ್‌ಗಳನ್ನು ತೆರೆಯಬೇಡಿ ಅಥವಾ ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಬೇಡಿ.",
                "ಅನಧಿಕೃತ ಆ್ಯಪ್‌ಗಳಿಗೆ SMS ಅಥವಾ Accessibility ಅನುಮತಿ ನೀಡಬೇಡಿ.",
            ],
            "immediate_actions": [
                "ಫೈಲ್ ಅನ್ನು ತೆರೆಯದೆ ಅಳಿಸಿ; ಈಗಾಗಲೇ ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಿದ್ದರೆ ಮೊಬೈಲ್ ಇಂಟರ್ನೆಟ್ ಆಫ್ ಮಾಡಿ ತಕ್ಷಣ ಅನ್‌ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಿ.",
                "ಬೇರೊಂದು ಸುರಕ್ಷಿತ ಸಾಧನದಿಂದ ಬ್ಯಾಂಕ್ ಮತ್ತು ಇಮೇಲ್ ಪಾಸ್‌ವರ್ಡ್‌ಗಳನ್ನು ಬದಲಾಯಿಸಿ.",
            ],
            "whom_to_contact": [
                "ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಸಹಾಯವಾಣಿ ಮತ್ತು 1930",
                "CERT-In ಮಾರ್ಗದರ್ಶನ: https://www.cert-in.org.in/",
            ],
        },
        "hi": {
            "what_happened": "इस फ़ाइल या लिंक में मैलवेयर, छिपी हुई स्क्रिप्ट या खतरनाक APK ऐप के लक्षण दिखाई दे रहे हैं।",
            "what_to_avoid": [
                "अनजान चैट या लिंक से आई किसी भी APK या संदिग्ध फ़ाइल को न खोलें और न इंस्टॉल करें।",
                "असत्यापित ऐप्स को SMS पढ़ने या Accessibility की अनुमति न दें।",
            ],
            "immediate_actions": [
                "फ़ाइल को बिना खोले डिलीट करें; यदि इंस्टॉल हो चुकी है तो तुरंत इंटरनेट बंद करें और ऐप अनइंस्टॉल करें।",
                "किसी दूसरे सुरक्षित फोन/कंप्यूटर से अपने बैंक और ईमेल पासवर्ड बदलें और 1930 पर सूचित करें।",
            ],
            "whom_to_contact": [
                "आपके बैंक की हेल्पलाइन और 1930",
                "CERT-In: https://www.cert-in.org.in/",
            ],
        },
    },
    "phishing": {
        "en": {
            "what_happened": "Suspicious link patterns, lookalike domain signals, or credential-harvesting language indicate a likely phishing attempt.",
            "what_to_avoid": [
                "Do not click shortened or lookalike links to sign in to accounts.",
                "Never enter passwords, OTPs, or payment card numbers on pages opened from messages.",
            ],
            "immediate_actions": [
                "Navigate manually by typing the organization's official website address in your browser.",
                "If you already entered credentials, change your password immediately and enable 2FA.",
            ],
            "whom_to_contact": [
                "Official support team of the impersonated service",
                "1930 (if financial data was entered)",
            ],
        },
        "kn": {
            "what_happened": "ಅನುಮಾನಾಸ್ಪದ ಲಿಂಕ್ ವಿನ್ಯಾಸ, ನಕಲಿ ಡೊಮೇನ್ ಅಥವಾ ಲಾಗಿನ್ ವಿವರ ಕದಿಯುವ ಭಾಷೆಯು ಫಿಶಿಂಗ್ ದಾಳಿಯ ಸೂಚನೆಯಾಗಿದೆ.",
            "what_to_avoid": [
                "ಸಂದೇಶದಲ್ಲಿರುವ ಚಿಕ್ಕ ಲಿಂಕ್ ಅಥವಾ ಹೋಲಿಕೆಯ ಲಿಂಕ್‌ಗಳನ್ನು ಕ್ಲಿಕ್ ಮಾಡಿ ಲಾಗಿನ್ ಆಗಬೇಡಿ.",
                "ಪಾಸ್‌ವರ್ಡ್, OTP ಅಥವಾ ಕಾರ್ಡ್ ವಿವರಗಳನ್ನು ಅಲ್ಲಿ ನಮೂದಿಸಬೇಡಿ.",
            ],
            "immediate_actions": [
                "ಬ್ರೌಸರ್‌ನಲ್ಲಿ ಸಂಸ್ಥೆಯ ಅಧಿಕೃತ ವೆಬ್‌ಸೈಟ್ ವಿಳಾಸವನ್ನು ನೀವೇ ಟೈಪ್ ಮಾಡಿ ಪರಿಶೀಲಿಸಿ.",
                "ಈಗಾಗಲೇ ಪಾಸ್‌ವರ್ಡ್ ನಮೂದಿಸಿದ್ದರೆ ತಕ್ಷಣ ಬದಲಾಯಿಸಿ ಮತ್ತು 2FA ಸಕ್ರಿಯಗೊಳಿಸಿ.",
            ],
            "whom_to_contact": [
                "ಸಂಬಂಧಿತ ಸಂಸ್ಥೆಯ ಅಧಿಕೃತ ಗ್ರಾಹಕ ಸೇವಾ ಕೇಂದ್ರ",
                "ಹಣಕಾಸು ವಿವರ ನೀಡಿದ್ದರೆ 1930",
            ],
        },
        "hi": {
            "what_happened": "संदिग्ध लिंक पैटर्न, नकली डोमेन या लॉगिन जानकारी मांगने वाली भाषा फ़िशिंग हमले का संकेत देती है।",
            "what_to_avoid": [
                "मैसेज में आए छोटे या मिलते-जुलते लिंक पर क्लिक करके लॉगिन न करें।",
                "ऐसे पेजों पर पासवर्ड, OTP या कार्ड विवरण बिल्कुल दर्ज न करें।",
            ],
            "immediate_actions": [
                "ब्राउज़र में खुद से संस्थान की आधिकारिक वेबसाइट का पता टाइप करके जांचें।",
                "यदि आपने पासवर्ड डाल दिया है, तो तुरंत पासवर्ड बदलें और 2FA चालू करें।",
            ],
            "whom_to_contact": [
                "संबंधित सेवा का आधिकारिक कस्टमर केयर",
                "वित्तीय जानकारी साझा होने पर 1930",
            ],
        },
    },
    "benign_or_inconclusive": {
        "en": {
            "what_happened": "No high-severity scam signatures were confirmed during automated analysis, though users should always remain cautious.",
            "what_to_avoid": [
                "Never treat a low automated risk score as a 100% guarantee of legitimacy.",
                "Avoid sharing OTPs, PINs, or urgent payments without independent verification.",
            ],
            "immediate_actions": [
                "Verify the sender or destination domain independently before entering passwords or transferring money.",
                "Keep your browser, OS, and banking apps up to date.",
            ],
            "whom_to_contact": [
                "Official organization contact from our Verified Directory if anything feels off",
                "1930 if any suspicious financial incident occurs",
            ],
        },
        "kn": {
            "what_happened": "ಸ್ವಯಂಚಾಲಿತ ಪರಿಶೀಲನೆಯಲ್ಲಿ ಗಂಭೀರ ವಂಚನೆಯ ಲಕ್ಷಣಗಳು ದೃಢಪಟ್ಟಿಲ್ಲ, ಆದರೆ ಸುರಕ್ಷತೆಗಾಗಿ ಎಚ್ಚರಿಕೆ ಅಗತ್ಯ.",
            "what_to_avoid": [
                "ಕಡಿಮೆ ರಿಸ್ಕ್ ಸ್ಕೋರ್ ಎಂದರೆ 100% ಸುರಕ್ಷಿತ ಎಂದು ಭಾವಿಸಬೇಡಿ.",
                "ಸ್ವತಂತ್ರವಾಗಿ ಪರಿಶೀಲಿಸದೆ OTP, PIN ಅಥವಾ ಹಣವನ್ನು ಹಂಚಿಕೊಳ್ಳಬೇಡಿ.",
            ],
            "immediate_actions": [
                "ಪಾಸ್‌ವರ್ಡ್ ನಮೂದಿಸುವ ಅಥವಾ ಹಣ ಕಳುಹಿಸುವ ಮೊದಲು ಅಧಿಕೃತ ಮೂಲದಿಂದ ಖಚಿತಪಡಿಸಿಕೊಳ್ಳಿ.",
                "ನಿಮ್ಮ ಫೋನ್ ಮತ್ತು ಬ್ಯಾಂಕಿಂಗ್ ಆ್ಯಪ್‌ಗಳನ್ನು ನವೀಕರಿಸಿ.",
            ],
            "whom_to_contact": [
                "ಅನುಮಾನವಿದ್ದಲ್ಲಿ ನಮ್ಮ ಪರಿಶೀಲಿತ ಡೈರೆಕ್ಟರಿಯಲ್ಲಿನ ಅಧಿಕೃತ ಸಂಪರ್ಕ",
                "ಯಾವುದೇ ಆರ್ಥಿಕ ವಂಚನೆಗೆ 1930",
            ],
        },
        "hi": {
            "what_happened": "स्वचालित जांच में कोई गंभीर धोखाधड़ी का संकेत पुष्ट नहीं हुआ, फिर भी सावधानी बरतना आवश्यक है।",
            "what_to_avoid": [
                "कम जोखिम स्कोर को 100% सुरक्षा की गारंटी न मानें।",
                "बिना स्वतंत्र पुष्टि के OTP, PIN या कोई भुगतान साझा न करें।",
            ],
            "immediate_actions": [
                "लॉगिन करने या पैसे भेजने से पहले आधिकारिक स्रोत से स्वयं जांच करें।",
                "अपने डिवाइस और बैंकिंग ऐप्स को हमेशा अपडेट रखें।",
            ],
            "whom_to_contact": [
                "संदेह होने पर हमारी वेरिफाइड डायरेक्टरी से आधिकारिक संपर्क",
                "किसी भी वित्तीय घटना पर 1930",
            ],
        },
    },
}


def build_recommendations(
    scam_category: str,
    indicators: list[dict],
    risk_score: int,
) -> dict[str, dict[str, Any]]:
    """Build structured 6-section personalized solutions in English, Kannada, and Hindi."""
    category_key = scam_category if scam_category in _CATEGORY_PLAYBOOKS else "phishing"
    if risk_score <= 20 and scam_category in {"benign_or_inconclusive", ""}:
        category_key = "benign_or_inconclusive"

    top_reasons = [ind.get("title", "") for ind in indicators[:3] if ind.get("title")]
    reason_en = (
        "Key signals detected: " + "; ".join(top_reasons) + "."
        if top_reasons
        else "No major known threat patterns matched, though unverified sources always carry residual risk."
    )
    reason_kn = (
        "ಪ್ರಮುಖವಾಗಿ ಕಂಡುಬಂದ ಸೂಚನೆಗಳು: " + "; ".join(top_reasons) + "."
        if top_reasons
        else "ಪ್ರಮುಖ ವಂಚನೆ ಲಕ್ಷಣಗಳು ಕಂಡುಬಂದಿಲ್ಲ, ಆದರೂ ಪರಿಶೀಲಿಸದ ಮೂಲಗಳಲ್ಲಿ ಎಚ್ಚರಿಕೆ ಅಗತ್ಯ."
    )
    reason_hi = (
        "प्रमुख संदिग्ध संकेत: " + "; ".join(top_reasons) + "."
        if top_reasons
        else "कोई बड़ा ज्ञात खतरा नहीं मिला, फिर भी असत्यापित स्रोतों से सावधानी आवश्यक है।"
    )
    reason_map = {"en": reason_en, "kn": reason_kn, "hi": reason_hi}

    result: dict[str, dict[str, Any]] = {}
    playbook = _CATEGORY_PLAYBOOKS[category_key]
    for lang in ("en", "kn", "hi"):
        entry = playbook[lang]
        result[lang] = {
            "what_happened": entry["what_happened"],
            "why_suspicious": reason_map[lang],
            "what_to_avoid": entry["what_to_avoid"],
            "immediate_actions": entry["immediate_actions"],
            "whom_to_contact": entry["whom_to_contact"],
            "where_to_report": _COMMON_REPORT_CHANNELS[lang],
        }
    return result
