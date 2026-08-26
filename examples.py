"""
Examples demonstrating PhishGuard analysis on legitimate and suspicious URLs.

This script shows how the system categorizes and scores various messages,
demonstrating the explainability of each signal.

Run with:
    python examples.py
"""

from app.services.threat_classifier import classify_message
import json
import sys
import io

# Fix encoding on Windows
if sys.platform == "win32":
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')


def print_result(title: str, message: str) -> None:
    """Analyze a message and pretty-print the result."""
    print(f"\n{'=' * 80}")
    print(f"EXAMPLE: {title}")
    print(f"{'=' * 80}")
    print(f"\nMessage:\n{message}\n")

    result = classify_message(message)

    print(f"Overall Score: {result.overall_score}/100")
    print(f"Overall Level: {result.overall_level}")

    if result.keyword_matches:
        print(f"\nKeyword Matches ({result.keyword_score}/100):")
        for keyword in result.keyword_matches:
            print(f"  - {keyword}")

    if result.url_findings:
        print(f"\nURL Findings ({result.url_findings[0].score}/100 each):")
        for finding in result.url_findings:
            print(f"  - {finding.url}")
            print(f"    Hostname: {finding.hostname}")
            print(f"    Risk Level: {finding.level}")
            if finding.reasons:
                for reason in finding.reasons:
                    print(f"      * {reason}")

    if result.pattern_signals:
        print(f"\nBehavior Patterns ({result.pattern_score}/100):")
        for category, terms in result.pattern_signals.items():
            if terms:
                print(f"  - {category}:")
                for term in terms:
                    print(f"      * {term}")
        print(f"\nPattern Explanation:")
        print(f"  {result.pattern_explanation}")

    if result.ai_finding and not result.ai_finding.error:
        print(f"\nAI Analysis (Claude Haiku):")
        print(f"  Score: {result.ai_finding.score}/100")
        print(f"  Confidence: {result.ai_finding.confidence}")
        print(f"  Summary: {result.ai_finding.summary}")
        if result.ai_finding.red_flags:
            print(f"  Red Flags:")
            for flag in result.ai_finding.red_flags:
                print(f"    - {flag}")

    print(f"\nRecommendations:")
    for i, rec in enumerate(result.recommendations, 1):
        print(f"  {i}. {rec}")


if __name__ == "__main__":
    # Example 1: Completely legitimate message
    print_result(
        "Legitimate Banking Notification",
        "Hi John, your monthly statement for your checking account ending in 1234 "
        "is now available. Log in to your Chase account at chase.com to view it. "
        "If you did not request this notification, contact us at 1-800-935-9935.",
    )

    # Example 2: Legitimate promotional email
    print_result(
        "Legitimate Promotional Email",
        "Get 20% off at Amazon today! Visit amazon.com/deals to shop. "
        "No coupon code needed. Free shipping on orders over $35. Offer ends midnight.",
    )

    # Example 3: Classic phishing attempt - urgency + credential request
    print_result(
        "Classic Phishing - Urgency & Credentials",
        "URGENT: Your PayPal account has been locked due to suspicious activity. "
        "Click here immediately to verify your identity and restore access: "
        "http://paypal-secure-verify.tk/login",
    )

    # Example 4: Phishing with brand impersonation
    print_result(
        "Brand Impersonation via Typosquatting",
        "Your Apple ID requires immediate verification. Visit appleid-verify.com/secure "
        "and enter your credentials to continue using iCloud services.",
    )

    # Example 5: Phishing with IP address
    print_result(
        "Phishing with IP Address",
        "Amazon Account Alert: Unusual login detected. Please verify your account "
        "immediately at http://192.168.1.105/amazon/login using your password and "
        "security code.",
    )

    # Example 6: Complex social engineering - fear + urgency + financial
    print_result(
        "Complex Social Engineering",
        "FINAL WARNING: Your bank account has been flagged for fraud. "
        "Wire transfer suspected. Click to confirm account status immediately: "
        "http://verify-secure-bank.co/login?ref=urgent_alert. "
        "This is your last chance before legal action.",
    )

    # Example 7: Gift card scam
    print_result(
        "Gift Card Scam",
        "Congratulations! You've been selected for a special gift card promotion. "
        "Reply with your iTunes gift card codes to claim a $1000 reward. "
        "Act now - offer expires tonight!",
    )

    # Example 8: Credential + OTP bypass attempt
    print_result(
        "Two-Factor Authentication Bypass",
        "Security Alert: We detected a login from a new device. "
        "Please provide your one-time code (OTP) to verify it's really you. "
        "Reply to this email with your 6-digit code to re-enable access.",
    )

    # Example 9: Legitimate message with URL that has keywords
    print_result(
        "Legitimate URL with Suspicious Keywords",
        "Welcome to SecureBank! Here's your login page: "
        "https://www.securebank.com/login. "
        "Update your password regularly for account security.",
    )

    # Example 10: Sophisticated phishing - long URL, punycode
    print_result(
        "Sophisticated Phishing - Long URL",
        "Your Office 365 account needs immediate attention. "
        "Click here to verify: https://very-long-domain-name-to-hide-true-destination.example.com/office365/login/verify?session=abc123&token=xyz789&redirect=https://outlook.com&user=you@company.com",
    )

    # Example 11: Minimal/vague message
    print_result(
        "Vague Message",
        "Check this out: click here",
    )

    # Example 12: Technical update notification
    print_result(
        "Legitimate Technical Notification",
        "System Update Available: A security update for your macOS is ready to install. "
        "Go to System Preferences > Software Update to install. "
        "Your computer is secure until updated.",
    )

    print(f"\n{'=' * 80}")
    print("END OF EXAMPLES")
    print(f"{'=' * 80}\n")
