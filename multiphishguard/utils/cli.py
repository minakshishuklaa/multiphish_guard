"""
utils/cli.py — Command-line tool to test pipeline without running the API server
Usage:
    python -m utils.cli --body "Your account is suspended" --sender "paypal@evil.tk" --url "http://bit.ly/abc"
    python -m utils.cli --file sample_email.json
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from core.pipeline import PhishingDetectionPipeline
from core.schemas import EmailInput


def print_result(result):
    verdict_emoji = "🚨" if result.verdict == "phishing" else "✅"
    print(f"\n{'='*60}")
    print(f"{verdict_emoji}  VERDICT: {result.verdict.upper()}")
    print(f"   Confidence: {result.confidence:.2%}")
    print(f"   Explanation: {result.explanation}")
    print(f"   From cache: {result.from_cache}")

    if result.agent_breakdown:
        print("\n   Agent breakdown:")
        for a in result.agent_breakdown:
            bar = "█" * int(a.score * 20)
            print(f"     {a.agent:<20} {a.score:.2f} [{bar:<20}] {a.verdict}")

    if result.scoring:
        s = result.scoring
        print(f"\n   Weighted score: {s.final_score:.4f}")
        print(f"   LLM triggered: {s.llm_needed} ({s.llm_trigger_reason or 'n/a'})")
    print(f"{'='*60}\n")


def main():
    parser = argparse.ArgumentParser(description="MultiPhishGuard CLI")
    parser.add_argument("--body", help="Email body text")
    parser.add_argument("--subject", default="", help="Email subject")
    parser.add_argument("--sender", default="", help="Sender email")
    parser.add_argument("--reply-to", default="", help="Reply-to email")
    parser.add_argument("--url", action="append", default=[], help="URL (repeatable)")
    parser.add_argument("--spf", default="", help="SPF header value")
    parser.add_argument("--dkim", default="", help="DKIM header value")
    parser.add_argument("--file", help="Path to JSON file with EmailInput fields")
    args = parser.parse_args()

    if args.file:
        with open(args.file) as f:
            data = json.load(f)
        email = EmailInput(**data)
    elif args.body:
        email = EmailInput(
            subject=args.subject,
            body=args.body,
            sender=args.sender,
            reply_to=args.reply_to,
            urls=args.url,
            headers={"spf": args.spf, "dkim": args.dkim},
        )
    else:
        parser.print_help()
        sys.exit(1)

    print(f"\n🔍 Analyzing email from: {email.sender or 'unknown'}")
    pipeline = PhishingDetectionPipeline()
    result = pipeline.run(email)
    print_result(result)


if __name__ == "__main__":
    main()
