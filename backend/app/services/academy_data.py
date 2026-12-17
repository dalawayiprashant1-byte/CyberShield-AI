from __future__ import annotations

ACADEMY_TOPICS: list[dict] = [
    {
        "id": "phishing",
        "title": "Phishing Scams",
        "title_kn": "ಫಿಶಿಂಗ್ ವಂಚನೆಗಳು",
        "title_hi": "फ़िशिंग स्कैम",
        "risk_level": "High",
        "what_is_it": "Deceptive messages, emails, or fake websites that mimic trusted banks, delivery companies, or government offices to steal passwords, OTPs, or card numbers.",
        "how_it_happens": "Fraudsters send an urgent SMS or email with a lookalike link (such as 'sbi-kyc-update.top'). When you enter your login details, attackers capture them instantly.",
        "safe_example": "Example SMS: 'Dear Customer, your account will be blocked today. Click http://example-bank-verify.invalid/kyc to verify PAN.'",
        "warning_signs": [
            "Mismatched or misspelled website domain names",
            "Urgent countdown threatening account suspension",
            "Requests for passwords, PINs, or OTPs on web forms",
        ],
        "what_not_to_do": [
            "Do not click shortened or unfamiliar links from SMS/WhatsApp",
            "Do not enter login details without checking the exact domain",
        ],
        "how_to_protect": [
            "Type your bank or service website manually or use its official app",
            "Enable two-factor authentication (2FA) and scan links in CyberShield first",
        ],
        "after_victim": [
            "Change compromised passwords immediately from a clean device",
            "Freeze cards/net banking and report to 1930 and cybercrime.gov.in",
        ],
    },
    {
        "id": "banking_kyc",
        "title": "Banking & KYC Scams",
        "title_kn": "ಬ್ಯಾಂಕಿಂಗ್ ಮತ್ತು KYC ವಂಚನೆ",
        "title_hi": "बैंकिंग और KYC स्कैम",
        "risk_level": "Critical",
        "what_is_it": "Scams claiming your bank account, PAN, or FASTag KYC has expired and must be updated immediately via a link, call, or APK.",
        "how_it_happens": "A caller or SMS warns that your account will freeze in 2 hours and asks for OTPs, debit card CVV, or screen-sharing to 'complete KYC'.",
        "safe_example": "Example message: 'Your YONO/HDFC KYC expired. Update within 30 mins via link or account will freeze.'",
        "warning_signs": [
            "Bank allegedly messaging from a personal 10-digit mobile number",
            "Threats of immediate account blockage",
            "Requests to share OTP or install support apps",
        ],
        "what_not_to_do": [
            "Never share OTP, CVV, ATM PIN, or net-banking passwords",
            "Never perform KYC through third-party links",
        ],
        "how_to_protect": [
            "Verify KYC status directly inside your bank's official mobile app or branch",
            "Use our Verified Bank Directory for official toll-free helplines",
        ],
        "after_victim": [
            "Call 1930 and your bank's fraud desk immediately",
            "Block your debit/credit cards and disable net banking",
        ],
    },
    {
        "id": "upi_qr",
        "title": "UPI & QR Code Scams",
        "title_kn": "UPI ಮತ್ತು QR ಕೋಡ್ ವಂಚನೆ",
        "title_hi": "UPI और QR कोड स्कैम",
        "risk_level": "Critical",
        "what_is_it": "Tricking users into approving UPI collect requests or scanning QR codes under the false promise of receiving money or refunds.",
        "how_it_happens": "On classifieds or support calls, a scammer sends a QR code or collect request saying 'Enter your UPI PIN to receive ₹5,000.' Entering the PIN actually sends money to them.",
        "safe_example": "Example: 'Buyer scanned wrong link — approve this ₹2,000 collect request to receive your advance payment.'",
        "warning_signs": [
            "Anyone asking you to enter UPI PIN or scan a QR code to RECEIVE money",
            "UPI handles containing words like 'refund', 'cashback', or 'support'",
        ],
        "what_not_to_do": [
            "Never enter your UPI PIN to accept money or claim a prize",
            "Never approve unexpected collect requests",
        ],
        "how_to_protect": [
            "Remember the golden rule: UPI PIN is ONLY for paying money OUT",
            "Always read the payee name and amount carefully before confirming",
        ],
        "after_victim": [
            "Call 1930 immediately with the 12-digit UTR number",
            "Raise a dispute in your UPI app and inform your bank",
        ],
    },
    {
        "id": "fake_job",
        "title": "Fake Job & Task Scams",
        "title_kn": "ನಕಲಿ ಉದ್ಯೋಗ ವಂಚನೆ",
        "title_hi": "फर्जी नौकरी और टास्क स्कैम",
        "risk_level": "High",
        "what_is_it": "Fraudulent work-from-home offers, Telegram 'like/review' tasks, or fake corporate offer letters demanding registration or security fees.",
        "how_it_happens": "Victims receive small initial payouts (₹150–₹500) for liking videos, then are asked to 'invest/recharge' larger prepaid tasks whose funds get locked.",
        "safe_example": "Example: 'Earn ₹3,000–₹8,000 daily liking YouTube videos. Deposit ₹2,000 to unlock VIP task tier.'",
        "warning_signs": [
            "Upfront payment required for offer letters, laptops, or task tiers",
            "Recruitment conducted purely via WhatsApp/Telegram without official interview",
        ],
        "what_not_to_do": [
            "Never pay money to get a job or unlock earned salary",
            "Do not share Aadhaar/PAN/bank selfies with unverified recruiters",
        ],
        "how_to_protect": [
            "Verify job postings directly on the employer's official careers page",
            "Legitimate employers pay you — they never ask you to deposit money first",
        ],
        "after_victim": [
            "Stop sending further funds immediately (sunk-cost trap)",
            "Save Telegram handles, bank accounts, and receipts and report on 1930",
        ],
    },
    {
        "id": "investment_scam",
        "title": "Investment & Trading Scams",
        "title_kn": "ಹೂಡಿಕೆ ವಂಚನೆ",
        "title_hi": "निवेश और ट्रेडिंग स्कैम",
        "risk_level": "Critical",
        "what_is_it": "Fake stock advisory WhatsApp/Telegram groups, fraudulent IPO apps, or crypto schemes promising guaranteed high daily returns.",
        "how_it_happens": "Scammers add victims to fake VIP groups showing fabricated profit screenshots and direct them to install fake trading APKs where balances look high until withdrawal is requested.",
        "safe_example": "Example: 'Institutional IPO block trading — guaranteed 30% weekly profit. Transfer to our agent UPI.'",
        "warning_signs": [
            "Guaranteed or risk-free high returns",
            "Requests to transfer investment funds to personal bank accounts",
            "Trading apps downloaded as APK links instead of Play Store/App Store",
        ],
        "what_not_to_do": [
            "Do not trust social-media ads using celebrity or CEO endorsements without verification",
            "Do not send investment money to third-party personal accounts",
        ],
        "how_to_protect": [
            "Check broker/advisor registration on SEBI and RBI Sachet (sachet.rbi.org.in)",
            "Invest only through SEBI-registered brokers and official platforms",
        ],
        "after_victim": [
            "Preserve all bank UTRs, group chat exports, and fake app links",
            "Report immediately on 1930 and cybercrime.gov.in",
        ],
    },
    {
        "id": "digital_arrest",
        "title": "Digital Arrest Scams",
        "title_kn": "ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್ ವಂಚನೆ",
        "title_hi": "डिजिटल अरेस्ट स्कैम",
        "risk_level": "Critical",
        "what_is_it": "Extortion calls where scammers impersonate Police, CBI, ED, Narcotics, or TRAI officials on video calls claiming you are under 'digital arrest'.",
        "how_it_happens": "Caller claims an illegal parcel or SIM card is linked to your Aadhaar, shows a fake police station backdrop over WhatsApp/Skype video, forbids you from telling family, and demands money to 'verify' innocence.",
        "safe_example": "Example: 'Your Aadhaar parcel contains illegal items. Stay on Skype video call for Digital Arrest verification and transfer funds to RBI verification account.'",
        "warning_signs": [
            "Threats of immediate arrest over phone or video call",
            "Fake police uniforms, forged warrants, or demands for secrecy",
            "Requests to transfer money to 'clear' your bank account",
        ],
        "what_not_to_do": [
            "Do NOT stay on the call or isolate yourself from family",
            "Do NOT transfer a single rupee under intimidation",
        ],
        "how_to_protect": [
            "Know the law: Indian Police, CBI, and Courts NEVER conduct arrests or collect bail via video calls",
            "Hang up immediately and call 1930 or visit your local police station",
        ],
        "after_victim": [
            "Call 1930 immediately to freeze transferred funds",
            "Preserve call recordings, fake PDF warrants, and numbers for cybercrime.gov.in",
        ],
    },
    {
        "id": "ai_voice",
        "title": "AI Voice Cloning Scams",
        "title_kn": "AI ಧ್ವನಿ ವಂಚನೆ",
        "title_hi": "AI वॉइस क्लोनिंग स्कैम",
        "risk_level": "High",
        "what_is_it": "Fraudsters use AI voice synthesis cloned from short social media clips to mimic a relative, friend, or boss in an emergency asking for money.",
        "how_it_happens": "You receive a panicked call or voice note sounding like your son/daughter saying they met with an accident or police trouble and need urgent UPI payment.",
        "safe_example": "Example: Unknown number calls with cloned family voice: 'Dad I lost my phone in an accident, send ₹25,000 to this ambulance UPI right now.'",
        "warning_signs": [
            "Urgent emotional crisis combined with immediate payment demand to a stranger's account",
            "Refusal to let you call back on their usual saved phone number",
        ],
        "what_not_to_do": [
            "Do not transfer money based solely on a panicked voice on an unknown number",
        ],
        "how_to_protect": [
            "Hang up and call your family member directly on their real saved number",
            "Agree on a private family verification word for genuine emergencies",
        ],
        "after_victim": [
            "Call 1930 immediately and alert your family",
        ],
    },
    {
        "id": "deepfake_videos",
        "title": "Deepfake Video Scams",
        "title_kn": "ಡೀಪ್‌ಫೇಕ್ ವೀಡಿಯೊ ವಂಚನೆ",
        "title_hi": "डीपफेक वीडियो स्कैम",
        "risk_level": "High",
        "what_is_it": "Synthetically altered videos impersonating executives, celebrities, or acquaintances to endorse fake investments or authorize urgent transfers.",
        "how_it_happens": "Fake video ads show well-known figures promoting 'AI trading bots', or scammers stage brief video calls before blaming poor network.",
        "safe_example": "Example: Sponsored social-media video appearing to show a business leader promising ₹50,000 daily returns on a hidden app.",
        "warning_signs": [
            "Unnatural blinking, lip-sync lag, or blurred edges around the face/neck",
            "Promising guaranteed wealth or urgent secret transfers",
        ],
        "what_not_to_do": [
            "Never assume a video endorsement or short video call proves identity",
        ],
        "how_to_protect": [
            "Verify financial endorsements on official company websites and SEBI registries",
            "Remember: automated detectors only provide indicators — always verify out-of-band",
        ],
        "after_victim": [
            "Report fraudulent ads to the platform and financial losses to 1930",
        ],
    },
    {
        "id": "social_media",
        "title": "Social Media Fraud & Account Hijacking",
        "title_kn": "ಸೋಷಿಯಲ್ ಮೀಡಿಯಾ ವಂಚನೆ",
        "title_hi": "सोशल मीडिया धोखाधड़ी",
        "risk_level": "Medium",
        "what_is_it": "Impersonated friend profiles or hacked accounts messaging contacts for urgent loans, or fake giveaways stealing logins.",
        "how_it_happens": "Attackers clone a friend's profile photo on Instagram/Facebook/WhatsApp and message 'Can you send ₹5,000 on GPay, I'll return by evening.'",
        "safe_example": "Example: 'Hey, my UPI app is stuck, send ₹4,000 to my friend's number urgently, will return in 1 hour.'",
        "warning_signs": [
            "Friend suddenly messaging from a new account/number asking for money",
            "Requests to forward a 6-digit verification code 'sent by mistake'",
        ],
        "what_not_to_do": [
            "Never forward WhatsApp/SMS verification codes to anyone, even friends",
        ],
        "how_to_protect": [
            "Enable Two-Step Verification PIN on WhatsApp and 2FA on all social accounts",
            "Always confirm money requests by calling your friend's real phone number",
        ],
        "after_victim": [
            "Warn your contacts immediately and report the hijacked account to platform support",
        ],
    },
    {
        "id": "online_shopping",
        "title": "Online Shopping & Marketplace Scams",
        "title_kn": "ಆನ್‌ಲೈನ್ ಶಾಪಿಂಗ್ ವಂಚನೆ",
        "title_hi": "ऑनलाइन शॉपिंग स्कैम",
        "risk_level": "Medium",
        "what_is_it": "Fake discount websites or marketplace sellers/buyers who take advance UPI payments and vanish or send empty parcels.",
        "how_it_happens": "Social media ads offer flagship phones or designer clothes at 80% off on prepaid-only websites with no customer support or return policy.",
        "safe_example": "Example: 'Brand new smartphone ₹6,999 Flash Sale — Prepaid UPI only, no Cash on Delivery.'",
        "warning_signs": [
            "Prices far below normal market value",
            "Prepaid-only checkout on newly created websites without verified contact addresses",
        ],
        "what_not_to_do": [
            "Avoid paying via direct UPI to unknown personal handles outside protected marketplace escrow",
        ],
        "how_to_protect": [
            "Inspect unfamiliar store URLs using CyberShield URL Scanner before checkout",
            "Prefer official retailers or Cash on Delivery for unknown sellers",
        ],
        "after_victim": [
            "Report transaction on 1930 and dispute through National Consumer Helpline (1915)",
        ],
    },
    {
        "id": "lottery_scam",
        "title": "Lottery & Prize Scams",
        "title_kn": "ಲಾಟರಿ ಮತ್ತು ಬಹುಮಾನ ವಂಚನೆ",
        "title_hi": "लॉटरी और इनाम स्कैम",
        "risk_level": "Medium",
        "what_is_it": "Messages claiming you won a car, cash prize, or KBC/brand lottery and asking for 'processing fee' or 'GST tax' upfront.",
        "how_it_happens": "Fraudsters send fake winning certificates on WhatsApp and demand repeated small fees (tax, courier, RBI clearance) before releasing a non-existent prize.",
        "safe_example": "Example: 'Congratulations! Your mobile number won ₹25 Lakh. Pay ₹4,500 processing tax to claim.'",
        "warning_signs": [
            "Winning a contest you never entered",
            "Asking winners to pay tax or processing fees before receiving money",
        ],
        "what_not_to_do": [
            "Never pay upfront charges to unlock prizes or gifts",
        ],
        "how_to_protect": [
            "Legitimate prizes never ask you to transfer processing fees to personal accounts",
        ],
        "after_victim": [
            "Block the caller and report payment details to 1930",
        ],
    },
    {
        "id": "loan_app",
        "title": "Illegal Loan App Scams",
        "title_kn": "ನಕಲಿ ಸಾಲದ ಆ್ಯಪ್ ವಂಚನೆ",
        "title_hi": "अवैध लोन ऐप स्कैम",
        "risk_level": "Critical",
        "what_is_it": "Unregulated instant-loan apps that harvest contacts and photo galleries to extort borrowers with exorbitant interest and fake morphed images.",
        "how_it_happens": "Apps shared via links or ads promise '5-minute loan without CIBIL', deposit a tiny amount after deducting huge fees, then threaten to message your phone contacts.",
        "safe_example": "Example: 'Instant ₹10,000 loan in 2 minutes, no documents — download loan-fast.apk.'",
        "warning_signs": [
            "App not listed with a registered RBI-regulated NBFC/Bank",
            "Demands access to Contacts, Call Logs, and Photo Gallery",
        ],
        "what_not_to_do": [
            "Never install loan APKs from WhatsApp or SMS links",
        ],
        "how_to_protect": [
            "Verify lender NBFC status on RBI Sachet (https://sachet.rbi.org.in/) before borrowing",
        ],
        "after_victim": [
            "Do not give in to blackmail; uninstall the app, preserve threats, and report at 1930 & cybercrime.gov.in",
        ],
    },
    {
        "id": "sim_swap",
        "title": "SIM Swap Fraud",
        "title_kn": "ಸಿಮ್ ಸ್ವಾಪ್ ವಂಚನೆ",
        "title_hi": "सिम स्वैप धोखाधड़ी",
        "risk_level": "High",
        "what_is_it": "Attackers trick your mobile carrier or use leaked identity details to transfer your mobile number onto their SIM card, intercepting banking OTPs.",
        "how_it_happens": "After gathering basic identity info via phishing, fraudsters request a replacement SIM or trick you into approving an eSIM/SIM upgrade SMS.",
        "safe_example": "Example: Sudden 'No Service / Emergency Calls Only' on your phone right after suspicious missed calls or SIM-upgrade SMS.",
        "warning_signs": [
            "Sudden unexplained loss of mobile network signal",
            "Unexpected SMS from carrier regarding SIM replacement or eSIM request",
        ],
        "what_not_to_do": [
            "Never share SIM serial numbers or forward carrier SIM-swap confirmation SMS",
        ],
        "how_to_protect": [
            "Set a carrier SIM PIN/porting lock and register email alerts with your bank",
        ],
        "after_victim": [
            "Contact your telecom provider and bank immediately if your SIM suddenly loses signal",
        ],
    },
    {
        "id": "identity_theft",
        "title": "Identity Theft",
        "title_kn": "ಗುರುತು ಕಳ್ಳತನ",
        "title_hi": "पहचान की चोरी (Identity Theft)",
        "risk_level": "High",
        "what_is_it": "Misuse of stolen Aadhaar, PAN, passport, or selfie photos to open fraudulent loans, SIM cards, or bank accounts in your name.",
        "how_it_happens": "Victims submit KYC scans to fake job forms, rental portals, or phishing sites.",
        "safe_example": "Example: Fake HR email requesting front/back Aadhaar, PAN, and cancelled cheque before any interview.",
        "warning_signs": [
            "Unknown loans appearing on your credit report",
            "SMS notifications for accounts or SIMs you did not open",
        ],
        "what_not_to_do": [
            "Do not upload unmasked Aadhaar/PAN documents to unverified websites",
        ],
        "how_to_protect": [
            "Use Masked Aadhaar via UIDAI (uidai.gov.in) and lock Aadhaar biometrics when not needed",
            "Check active mobile numbers registered in your name via DoT TAFCOP (sancharsaathi.gov.in)",
        ],
        "after_victim": [
            "Report unauthorized SIMs on Sanchar Saathi and file a cybercrime complaint",
        ],
    },
    {
        "id": "sextortion",
        "title": "Video Call Extortion (Sextortion)",
        "title_kn": "ವೀಡಿಯೊ ಕರೆ ಬ್ಲ್ಯಾಕ್‌ಮೇಲ್ (ಸೆಕ್ಸ್‌ಟಾರ್ಶನ್)",
        "title_hi": "वीडियो कॉल ब्लैकमेल (सेक्सटॉर्शन)",
        "risk_level": "Critical",
        "what_is_it": "Blackmailers record or morph unsuspecting victims on brief video calls and threaten to share clips with social contacts unless paid.",
        "how_it_happens": "A stranger initiates a friendly video call, plays explicit video, records the victim's face alongside it, and immediately threatens viral exposure or fake police action.",
        "safe_example": "Example: Late-night WhatsApp video call from unknown profile immediately followed by edited recording and extortion demand.",
        "warning_signs": [
            "Unsolicited late-night video calls from strangers",
            "Threats demanding immediate money to delete recordings",
        ],
        "what_not_to_do": [
            "Do NOT pay extortion money — scammers repeatedly demand more even after payment",
        ],
        "how_to_protect": [
            "Set social media friend lists and WhatsApp profile/calls to private/silence unknown callers",
        ],
        "after_victim": [
            "Block the blackmailer immediately, preserve screenshots, and report confidentially at cybercrime.gov.in or 1930 / 112",
        ],
    },
    {
        "id": "fake_support",
        "title": "Fake Customer Support Numbers",
        "title_kn": "ನಕಲಿ ಗ್ರಾಹಕ ಸೇವಾ ಸಂಖ್ಯೆಗಳು",
        "title_hi": "फर्जी कस्टमर केयर नंबर",
        "risk_level": "High",
        "what_is_it": "Fraudsters plant fake toll-free or mobile numbers on search engines, maps, or comments pretending to be bank, airline, or courier support.",
        "how_it_happens": "When you search for 'courier refund customer care' and call a poisoned listing, the scammer asks you to install a remote app or fill a 'refund form'.",
        "safe_example": "Example: Comment under bank post: 'For quick refund call our helpline 98XXXXXXX0 immediately.'",
        "warning_signs": [
            "Personal 10-digit mobile numbers posing as corporate helplines",
            "Support agent sending a UPI collect request or APK to 'process refund'",
        ],
        "what_not_to_do": [
            "Never trust customer-care numbers from social-media comments or unverified blog snippets",
        ],
        "how_to_protect": [
            "Always verify support numbers on the official website or CyberShield Verified Directory",
        ],
        "after_victim": [
            "Report the fake helpline on DoT Chakshu (sancharsaathi.gov.in) and 1930",
        ],
    },
    {
        "id": "remote_access",
        "title": "Remote Access App Scams",
        "title_kn": "ರಿಮೋಟ್ ಆ್ಯಕ್ಸೆಸ್ ಆ್ಯಪ್ ವಂಚನೆ",
        "title_hi": "रिमोट एक्सेस ऐप स्कैम",
        "risk_level": "Critical",
        "what_is_it": "Tricking victims into installing legitimate screen-sharing/remote control apps (AnyDesk, TeamViewer, RustDesk, QuickSupport) so criminals can watch OTPs and drain accounts.",
        "how_it_happens": "Fake bank, telecom, or customer-care agents claim they need your screen code to 'activate refund' or 'fix KYC', then view SMS OTPs live.",
        "safe_example": "Example: 'Install AnyDesk from Play Store and read out the 9-digit session code so we can verify your refund.'",
        "warning_signs": [
            "Any stranger, bank agent, or buyer asking you to share your phone screen",
        ],
        "what_not_to_do": [
            "Never install remote-access software or share 9-digit screen codes with support callers",
        ],
        "how_to_protect": [
            "No legitimate bank or government agency ever needs screen-sharing access to your phone",
        ],
        "after_victim": [
            "Turn off mobile data/Wi-Fi immediately, uninstall the remote app, and call 1930 + your bank",
        ],
    },
    {
        "id": "malware_apk",
        "title": "Malicious APK & File Scams",
        "title_kn": "ಹಾನಿಕಾರಕ APK ಫೈಲ್ ವಂಚನೆ",
        "title_hi": "खतरनाक APK और मैलवेयर स्कैम",
        "risk_level": "Critical",
        "what_is_it": "Malware disguised as Android '.apk' files (RTO e-Challan, wedding invitation, PM Kisan, courier tracker, or bank update) sent over WhatsApp.",
        "how_it_happens": "Once installed, the malicious APK silently requests SMS and Accessibility permissions, forwarding banking OTPs directly to attackers.",
        "safe_example": "Example: 'Traffic Violation Notice — open RTO_eChallan_2026.apk to view fine photo.'",
        "warning_signs": [
            "Files ending in '.apk', '.exe', '.scr', or '.zip' shared over WhatsApp/Telegram",
            "Android warning 'Install unknown apps'",
        ],
        "what_not_to_do": [
            "Never install APK files sent over chat, even from known contacts whose phones may be infected",
        ],
        "how_to_protect": [
            "Keep Google Play Protect enabled and scan files in CyberShield before touching them",
        ],
        "after_victim": [
            "Switch phone to Airplane Mode, uninstall the suspicious app, change banking passwords from another device, and call 1930",
        ],
    },
]

ACADEMY_QUIZ: list[dict] = [
    {
        "id": "q1",
        "question": "A buyer on an online marketplace sends you a QR code and says: 'Scan this and enter your UPI PIN to receive ₹3,000 advance.' What happens if you enter your UPI PIN?",
        "options": [
            "You receive ₹3,000 immediately",
            "Money is DEBITED from your bank account and sent to the scammer",
            "Your bank verifies your account balance safely",
            "The transaction is automatically protected by escrow",
        ],
        "correct_index": 1,
        "explanation": "Entering a UPI PIN or scanning a payment QR code ONLY authorizes money leaving your account — never receiving money.",
    },
    {
        "id": "q2",
        "question": "Someone calls on WhatsApp video wearing a police uniform claiming your Aadhaar is linked to an illegal parcel and you are under 'Digital Arrest'. What should you do?",
        "options": [
            "Stay on the call and transfer a verification deposit as instructed",
            "Share your Aadhaar and bank balance so they clear your name",
            "Hang up immediately — Indian law enforcement never conducts 'Digital Arrests' on video calls — and report to 1930 / cybercrime.gov.in",
            "Install AnyDesk so they can inspect your phone",
        ],
        "correct_index": 2,
        "explanation": "Digital Arrest is 100% a scam. Police and CBI never arrest citizens or demand money over Skype or WhatsApp video calls.",
    },
    {
        "id": "q3",
        "question": "You receive a WhatsApp message with a file named 'RTO_eChallan_Fine.apk'. What is the safest action?",
        "options": [
            "Install it quickly to check the challan photo",
            "Do not install it; delete it and check official challans only on parivahan.gov.in",
            "Forward it to friends so they can open it first",
            "Grant SMS permission so it updates automatically",
        ],
        "correct_index": 1,
        "explanation": "Fake RTO e-Challan and wedding invite APKs are common banking trojans that steal SMS OTPs once installed.",
    },
    {
        "id": "q4",
        "question": "What is India's 24x7 national helpline to call immediately if money is lost in a cyber financial scam?",
        "options": ["1930", "1800-0000", "911", "1001"],
        "correct_index": 0,
        "explanation": "Call 1930 (Cyber Financial Fraud Helpline) immediately and submit full details at https://cybercrime.gov.in/ to maximize chances of freezing funds.",
    },
    {
        "id": "q5",
        "question": "If an automated URL scanner gives a link a Low Risk score (10/100), what does that mean?",
        "options": [
            "It is 100% guaranteed safe forever",
            "No major known threat patterns were found right now, but you should still stay cautious and never share OTPs",
            "You can disable your antivirus and 2FA",
            "The site is officially endorsed by RBI",
        ],
        "correct_index": 1,
        "explanation": "Automated detection evaluates available indicators at scan time and is never a 100% guarantee of safety.",
    },
]
