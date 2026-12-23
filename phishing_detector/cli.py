"""Command line interface.

    python3 -m phishing_detector.cli https://example.com
    python3 -m phishing_detector.cli --json --stdin < urls.txt
"""

from __future__ import annotations

import argparse
import json
import sys

from .scoring import score


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="phishing-check",
        description="Score URLs for phishing signals. Heuristics only: no network calls, no reputation lists.",
    )
    parser.add_argument("urls", nargs="*", help="URLs to check (quote them)")
    parser.add_argument("--stdin", action="store_true", help="read one URL per line from stdin")
    parser.add_argument("--json", action="store_true", help="print JSON instead of text")
    parser.add_argument(
        "--min-score",
        type=int,
        default=0,
        help="only report URLs at or above this score (exit 1 if none match)",
    )
    args = parser.parse_args(argv)

    urls = list(args.urls)
    if args.stdin:
        urls.extend(line.strip() for line in sys.stdin if line.strip())

    if not urls:
        parser.error("give at least one URL, or use --stdin")

    verdicts = [score(url) for url in urls]
    reported = [verdict for verdict in verdicts if verdict.score >= args.min_score]

    if args.json:
        print(json.dumps([verdict.as_dict() for verdict in reported], indent=2))
    else:
        for verdict in reported:
            print(verdict.explain())
            print()

    if not reported:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
