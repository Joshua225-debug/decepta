"""Held-out messages (round 2): written AFTER the rules, never used to tune them.

They measure how well the rules generalise to wording they weren't built
around. Failures here are reported honestly, not "fixed" by special-casing
the exact text. When one is fixed with a general rule, move it into
detection_corpus.py and write a fresh held-out case in its place.

Round 1 cases were moved into detection_corpus.py after they exposed gaps.

Run:  python -m backend.tests.detection_holdout
"""
from backend.app.analyzers.message_analyzer import analyze_message
from backend.tests.detection_corpus import FLAGGED, LOW, SERIOUS, Case

HOLDOUT = [
    # --- phishing ---
    Case("ho2-apple-id-locked",
         "From: Apple Support <no-reply@appleid-unlock-service.com>\n\nYour Apple ID has been locked for security reasons. "
         "Unlock it within 12 hours: https://appleid-unlock-service.com/unlock",
         True, SERIOUS),
    Case("ho2-scholarship-fee",
         "Congratulations! You have been awarded the 2027 Federal Scholarship. Pay a processing fee of N10,000 to receive your award letter.",
         True, SERIOUS),
    Case("ho2-ip-login",
         "Your webmail session expired. Sign in again to restore access: http://45.95.147.22/owa/login.php",
         True, FLAGGED),
    Case("ho2-shortlink-delivery",
         "Your package could not be delivered. Reschedule here: https://tinyurl.com/redeliver-ng",
         True, FLAGGED),
    Case("ho2-pos-agent",
         "This is Moniepoint support. Your POS terminal will be blocked today. Call us and provide your card PIN and terminal ID to stop it.",
         True, SERIOUS),
    Case("ho2-gift-card-boss",
         "Hi, it's the Director. I'm in a meeting and need you to buy 5 iTunes gift cards for a client. Keep it between us. Send me the codes.",
         True, FLAGGED),
    Case("ho2-crypto-double",
         "Invest N50,000 today and get guaranteed returns of N150,000 in 7 days. Limited slots, act now!",
         True, FLAGGED),
    # --- legitimate ---
    Case("ho2-real-cbn-bvn-notice",
         "Dear Customer, in line with the CBN directive, accounts without BVN or NIN will be restricted from 1 March. "
         "Please visit any of our branches to update your records.",
         False, LOW),
    Case("ho2-real-bolt-receipt",
         "Thanks for riding with Bolt. Your trip cost NGN 3,200. View your receipt in the app.",
         False, LOW),
    Case("ho2-real-google-2fa",
         "G-482913 is your Google verification code. Don't share it with anyone.",
         False, LOW),
    Case("ho2-real-hr-policy",
         "From: HR <hr@company.com.ng>\n\nHello everyone, the updated leave policy is now on the staff intranet. "
         "Please read it before the end of the month.",
         False, LOW),
    Case("ho2-real-dropbox-share",
         "Tunde shared \"Final Year Project\" with you. View folder: https://www.dropbox.com/scl/fo/abc123",
         False, LOW),
    Case("ho2-real-exam-reminder",
         "Reminder: CSC 305 exam starts at 9am sharp tomorrow. Come with your ID card.",
         False, LOW),
    Case("ho2-real-netflix-receipt",
         "From: Netflix <info@account.netflix.com>\n\nYour payment of NGN 4,400 was successful. Thanks for being a member.",
         False, LOW),
    Case("ho2-real-password-tip",
         "Security tip from your IT team: use a long password and turn on two-step verification for your email.",
         False, LOW),
]


def main():
    tp = tn = fp = fn = 0
    for c in HOLDOUT:
        r = analyze_message(c.text)
        flagged = r.risk_level in FLAGGED
        if c.phishing:
            tag = "TP" if flagged else "FN"
        else:
            tag = "FP" if flagged else "TN"
        tp += tag == "TP"; tn += tag == "TN"; fp += tag == "FP"; fn += tag == "FN"
        level_ok = "" if r.risk_level in c.levels else f"   (expected {sorted(c.levels)})"
        print(f"{tag}  {r.risk_score:>3}  {r.risk_level:<10}  {c.name}{level_ok}")
        for f in r.findings:
            print(f"          {f.points:>4}  {f.title}")
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    print(f"\nHeld-out: TP={tp} TN={tn} FP={fp} FN={fn}  precision={precision:.2f}  recall={recall:.2f}")


if __name__ == "__main__":
    main()
