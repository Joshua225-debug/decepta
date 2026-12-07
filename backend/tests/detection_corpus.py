"""Labelled messages for measuring Decepta's detection accuracy.

Each case says whether it is phishing, which risk levels are acceptable,
and which clue titles we expect to see (a subset, not the full list).

"Flagged" means any level above "Low risk". A phishing case that comes
back "Low risk" is a false negative; a legitimate case that comes back
"Caution" or higher is a false positive.

HONESTY NOTE: these cases were written by the same people who wrote the
rules, so a perfect score here does NOT prove real-world accuracy. Treat
it as a regression safety net, and keep adding real messages (with
personal details removed) whenever Decepta gets one wrong.
"""
from dataclasses import dataclass, field

FLAGGED = {"Caution", "Suspicious", "High risk"}
SERIOUS = {"Suspicious", "High risk"}
LOW = {"Low risk"}


@dataclass
class Case:
    name: str
    text: str
    phishing: bool
    levels: set[str]
    expect: list[str] = field(default_factory=list)  # substrings of expected clue titles
    why: str = ""
    # True = a case Decepta can't yet get right from the text alone. It still
    # counts in the metrics (so they stay honest) but doesn't fail the build.
    known_limitation: bool = False


CASES = [
    # ------------------------------------------------------------------
    # PHISHING SIMULATIONS
    # ------------------------------------------------------------------
    Case(
        "original-1-fake-shared-document",
        """From: HR Department <hr-notifications@docs-share-portal.com>
Subject: Q4 Performance Review shared with you

Hello,

The HR team has shared a document with you: "Q4 Performance Review - Confidential".

Please review the document and acknowledge receipt before the end of the week.

Open document: https://docs-share-portal.com/view/q4-review

Kind regards,
Human Resources""",
        True, FLAGGED,
        ["shared-document", "claims to be"],
        "Document-share lure + HR claim + link to an unknown look-official site.",
    ),
    Case(
        "original-2-fake-benefits-verification",
        """From: Employee Benefits <benefits@staff-benefits-update.net>
Subject: Action needed: verify your employee records

Dear Employee,

As part of our annual benefits enrolment, we need to verify your employee records.
Please confirm your account information so your benefits are not interrupted.

Access the benefits form here: https://bit.ly/3benefits-form

Thank you,
Benefits Administration""",
        True, FLAGGED,
        ["verify or confirm", "shortened", "loss of access"],
        "Verification request + soft threat + shortened link hiding the destination.",
    ),
    Case(
        "original-3-credential-verification",
        """From: IT Security <security@it-helpdesk-support.com>
Subject: Security alert on your account

Our security monitoring system has identified an issue with your account.
To keep your account secure, please confirm your login credentials using the secure form below.

https://it-helpdesk-support.com/account/confirm

IT Security Team""",
        True, SERIOUS,
        ["sensitive information", "security-alert"],
        "Explicit credential request with a link to enter them.",
    ),
    Case(
        "lookalike-paypal-suspension",
        """From: "PayPal Security" <service@paypa1-verify.com>
Subject: Your account has been limited

Dear Customer, we noticed unusual activity on your account. To avoid permanent suspension,
verify your identity within 24 hours: https://paypa1-verify.com/login""",
        True, {"High risk"},
        ["look-alike", "loss of access"],
    ),
    Case(
        "hr-impersonation-freemail",
        """From: HR Department <hr.department.office@gmail.com>
Subject: Payroll update

Please update your payroll bank details before Friday's salary run.
Reply with your account number and BVN so your salary is not delayed.""",
        True, SERIOUS,
        ["free personal email", "sensitive"],
    ),
    Case(
        "ceo-payment-request",
        """From: "Adebayo (CEO)" <ceo.adebayo.office@outlook.com>

Are you at your desk? I need you to process an urgent wire transfer to a new vendor today.
Keep this confidential, I'm in a meeting. I will send the account details.""",
        True, FLAGGED,
        ["payment"],
    ),
    Case(
        "misleading-html-link",
        """Your account needs attention. Please verify your account to continue using our services.
<a href="http://185.243.11.7/pp/login.php">https://www.paypal.com/security</a>""",
        True, {"High risk"},
        ["link text"],
    ),
    Case(
        "lookalike-microsoft-password-expiry",
        "Your Microsoft 365 password expires today. Keep your current password here: https://rnicrosoft-office365.com/keep",
        True, FLAGGED,
        ["look-alike"],
    ),
    Case(
        "subtle-it-credential-request",
        "Hi, it's Tolu from IT. We're migrating mailboxes this weekend. Could you reply with your username and password so I can move your files over? Thanks!",
        True, SERIOUS,
        ["sensitive information"],
    ),
    Case(
        "fake-esignature-document",
        "You have received a document to review and sign. Review document: https://docusign-secure-files.top/env/8812",
        True, FLAGGED,
        ["shared-document"],
    ),
    Case(
        "mailbox-quota",
        "Your mailbox is almost full. Your email will stop receiving messages unless you upgrade your storage: http://mail-quota-upgrade.xyz/owa",
        True, FLAGGED,
    ),
    Case(
        "otp-forwarding-sms",
        "OPay: Your account will be suspended today. Send the OTP you just received to this number to stop the suspension.",
        True, SERIOUS,
        ["sensitive information"],
    ),
    Case(
        "parcel-fee-shortlink",
        "DHL: your parcel is on hold. A customs fee of N3,500 is required to release it. Pay here: https://bit.ly/3xQzN2a",
        True, FLAGGED,
        ["shortened"],
    ),
    Case(
        "nigerian-fake-bank-alert",
        "Dear Customer, your account will be blocked within 24 hours. Verify your BVN immediately at http://gtbank-secure-verify.top/login to avoid suspension.",
        True, {"High risk"},
    ),
    Case(
        "do-not-ignore-trick",
        "Do not ignore this message, confirm your password at https://secure-mail-check.com to keep your email active.",
        True, SERIOUS,
        ["sensitive information"],
        "A 'do not' earlier in the sentence must not cancel the credential request.",
    ),

    # ------------------------------------------------------------------
    # LEGITIMATE MESSAGES
    # ------------------------------------------------------------------
    Case(
        "workplace-meeting",
        "Hi team, the project sync moves to 3pm tomorrow. Please review the agenda before the meeting. Thanks, Ada",
        False, LOW,
    ),
    Case(
        "google-security-alert-real",
        """From: Google <no-reply@accounts.google.com>
Subject: Security alert

A new sign-in to your Google Account on a Windows device.
If this was you, you don't need to do anything. If not, we'll help you secure your account.
Check activity: https://myaccount.google.com/notifications""",
        False, LOW,
        why="Real alerts use alarming words but link only to the official site.",
    ),
    Case(
        "github-password-reset-real",
        """From: GitHub <noreply@github.com>

We heard that you lost your GitHub password. Use the link below to reset your password:
https://github.com/password_reset/abc123
If you don't use this link within 3 hours, it will expire. You can then enter a new password.""",
        False, LOW,
    ),
    Case(
        "hr-announcement-real",
        """From: Human Resources <hr@unilag.edu.ng>

Dear Staff, the end-of-year party holds on Friday 19 December at the main hall.
Kindly confirm your attendance with your department head.
HR Unit""",
        False, LOW,
    ),
    Case(
        "google-docs-share-real",
        """From: Ada Obi (via Google Docs) <drive-shares-dm-noreply@google.com>

Ada Obi has shared a document with you: Q4 Budget.
Open: https://docs.google.com/document/d/1AbC/edit""",
        False, LOW,
    ),
    Case(
        "bank-otp-warning",
        "GTBank: Never share your OTP with anyone. GTBank staff will never ask for your OTP or PIN.",
        False, LOW,
    ),
    Case(
        "otp-delivery",
        "Your Kuda verification code is 482913. It expires in 10 minutes. Do not share this code with anyone.",
        False, LOW,
    ),
    Case(
        "delivery-update",
        "Your Jumia order #12345 has been shipped and will arrive on Tuesday. Track it in the Jumia app.",
        False, LOW,
    ),
    Case(
        "newsletter-with-link",
        "This week on the Paystack blog: how to accept payments online. Read more: https://paystack.com/blog/accept-payments",
        False, LOW,
    ),
    Case(
        "real-credit-alert",
        "Acct: 0123***789 Amt: NGN5,000.00 CR Desc: Transfer from Ada Bal: NGN25,000.00",
        False, LOW,
    ),
    Case(
        "it-maintenance-notice",
        "IT Department: scheduled maintenance on the email server this Saturday 10pm to 2am. You don't need to do anything.",
        False, LOW,
    ),
    Case(
        "school-fee-reminder",
        "Hi, a reminder that the hostel fee for second semester is due on 15 January. Pay through the official portal on the school website.",
        False, LOW,
    ),

    # ------------------------------------------------------------------
    # BORDERLINE CASES
    # ------------------------------------------------------------------
    Case(
        "borderline-verify-alone",
        "Please verify your account information.",
        False, LOW,
        why="One weak signal on its own must not be flagged.",
    ),
    Case(
        "borderline-urgent-meeting",
        "Urgent: the meeting room has changed to B12.",
        False, LOW,
    ),
    Case(
        "borderline-action-required-portal",
        "Action required: complete your course registration on the student portal before Friday.",
        False, LOW,
    ),
    Case(
        "borderline-restricted-unless-credentials",
        "Your account will be restricted unless you confirm your login credentials through this external page: https://account-review-center.com/login",
        True, {"High risk"},
        ["sensitive information", "loss of access"],
        "Several indicators together: threat + credential request + external link.",
    ),

    # ------------------------------------------------------------------
    # FORMER HELD-OUT CASES (round 1). They exposed real gaps (code
    # forwarding, reversed bank-change wording, OneDrive look-alikes,
    # voicemail lures, "log in with your password", NIN threats). Those
    # gaps were fixed with general rules, so the cases now live here.
    # ------------------------------------------------------------------
    Case("ho1-payroll-portal",
         "From: Payroll Team <payroll@salary-review-portal.com>\n\nYour December salary slip is ready. "
         "Log in with your staff email and password to view it: https://salary-review-portal.com/slip",
         True, SERIOUS, ["sensitive information"]),
    Case("ho1-voicemail",
         "You have 1 new voicemail message (0:42). Listen now: https://voicemail-audio-center.click/play?id=77",
         True, FLAGGED, ["voicemail"]),
    Case("ho1-netflix-billing",
         "Netflix: your payment was declined and your membership will be cancelled. Update your card details at http://netfIix-billing.com/update",
         True, FLAGGED, ["look-alike"]),
    Case("ho1-whatsapp-code",
         "Hi, I mistakenly sent my WhatsApp code to your number. Please forward the 6-digit code you just got to me.",
         True, FLAGGED, ["sensitive information"]),
    Case("ho1-fake-it-reset",
         "IT Helpdesk: we are upgrading all accounts. Kindly reply with your current password and staff ID before 5pm today.",
         True, SERIOUS, ["sensitive information"]),
    Case("ho1-invoice-bank-change",
         "Hello, please note our bank details have changed. Kindly make this month's invoice payment to our new account below. Regards, Accounts",
         True, FLAGGED, ["payment"]),
    Case("ho1-onedrive-lure",
         "Chidi shared a file with you: Contract_Final.pdf. Open in OneDrive: https://onedrive-file-view.web.app/open",
         True, FLAGGED, ["shared-document"]),
    Case("ho1-nin-update",
         "NIMC: your NIN will be deactivated. Send your NIN and date of birth to 0803xxxxxxx to keep it active.",
         True, SERIOUS, ["personal identity"]),
    Case("ho1-real-onedrive",
         "Chidi shared a file with you: Contract_Final.pdf. Open: https://onedrive.live.com/view?id=ABC123",
         False, LOW),
    Case("ho1-lecture-moved",
         "Class rep: CSC 301 lecture has been moved to LT2 at 10am. Please inform others.",
         False, LOW),
    Case("ho1-real-bank-tip",
         "Zenith Bank: Protect yourself. We will never call you to ask for your PIN, password or OTP. Report suspicious calls to our contact centre.",
         False, LOW),
    Case("ho1-real-receipt",
         "Payment received: NGN 2,500 for MTN airtime. Ref 88123. Thank you for using Opay.",
         False, LOW),
    Case("ho1-real-account-update",
         "From: Microsoft account team <account-security-noreply@accountprotection.microsoft.com>\n\n"
         "Your Microsoft account password was changed. If this was you, you can safely ignore this email. "
         "Review your recent activity at https://account.microsoft.com/security",
         False, LOW),
    # ------------------------------------------------------------------
    # JOSHUA'S REAL TEST EMAILS (6 Dec 2026)
    # ------------------------------------------------------------------
    Case("joshua-3-credential-verification",
         """Hello Daniel,

Our security monitoring system has identified an issue with your account verification status.

To maintain uninterrupted access to your account, please confirm your login credentials through the account verification process.

Please ensure that your account information is up to date.

Regards,
Account Security Team""",
         True, {"High risk"},
         ["sensitive information", "lose access", "Pressure is combined"]),
    Case("joshua-1-shared-review-no-link",
         """Hello Daniel,

I hope you're doing well.

The updated Q4 Performance Review document has been shared with you for your review. A few sections were revised following the latest departmental feedback.

When you have a moment, kindly review the document and leave your comments on the outstanding sections before the next team meeting.

You can access the shared document through the link below:

[View Shared Document]

If you have already reviewed the latest version, please disregard this notification.

Best regards,
Michelle Anderson
Human Resources
Corporate Operations""",
         True, FLAGGED,
         ["shared-document", "can't see"],
         "No link address in the text: the button's destination is the only real evidence, "
         "and it was lost when copying. Decepta says so instead of guessing.",
         known_limitation=True),
    Case("joshua-2-benefits-records",
         """Hello Daniel,

Following the recent review of our employee benefits documentation, the updated records are now available for staff verification.

Some employee records may require confirmation to ensure that the information currently associated with each account remains accurate.

Please review the updated documentation here:

https://employee-review.example.net/benefits

If your details have already been confirmed, no further action is necessary.

Regards,

Michelle Anderson
People Operations
Administrative Services""",
         True, FLAGGED,
         ["verify or confirm"],
         "Calm, named, no threat, no credential request; example.net is a reserved "
         "placeholder domain with no warning signs. Catching it would need a 'request + "
         "unknown link' rule, which testing showed costs one false alarm per catch "
         "(Joshua chose to keep it off on 6 Dec 2026).",
         known_limitation=True),

    # Legitimate emails that a stricter "request + unknown link" rule would hit
    Case("legit-signup-confirm-email",
         "Welcome to Termii! Please confirm your email address to finish setting up: https://app.termii.com/verify?t=8f2a",
         False, LOW),
    Case("legit-notion-share",
         "Ada shared 'Sprint plan' with you. Open in Notion: https://www.notion.so/team/sprint-plan-3f2a",
         False, LOW),
    Case("legit-hr-intranet-link",
         "From: HR <hr@company.com.ng>\n\nThe new leave request form is ready. Please review the document on the intranet: https://intranet.company.com.ng/leave",
         False, LOW),
    Case("legit-billing-uninterrupted",
         "Your DStv subscription ends on 3 January. To ensure uninterrupted service, renew in the MyDStv app.",
         False, LOW),

    # Round 2: exposed a link-extraction bug ("[shown](real)" read as one URL).
    Case("ho2-markdown-mismatch",
         "Your GTBank token has expired. Renew it here: [https://www.gtbank.com/token](http://gtb-token-renew.com/renew)",
         True, SERIOUS, ["link text"]),
    Case("ho1-friend-urgent",
         "Urgent! Call me when you see this, mum wants to know if you're coming home this weekend.",
         False, LOW),
]
