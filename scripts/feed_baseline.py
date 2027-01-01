"""Validate a single feed and write a baseline proposal for review outside the checkout."""

import argparse
import json
from pathlib import Path

from feed_health import baseline
from weekly_feeds import FEEDS, ROOT, validate


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("feed", choices=FEEDS)
    parser.add_argument("--velociraptor", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    path = args.output.resolve()
    if path.is_relative_to(ROOT) or path.exists():
        parser.error("Choose a new proposal file outside the checkout")
    feed = FEEDS[args.feed]
    proposal = baseline(ROOT, args.feed, feed)
    validate(ROOT, args.feed, feed, str(args.velociraptor.resolve()))
    if proposal != baseline(ROOT, args.feed, feed):
        raise ValueError(f"{args.feed} changed during validation")
    with path.open("x", encoding="utf-8") as stream:
        json.dump(proposal, stream, sort_keys=True, indent=2)
        stream.write("\n")


if __name__ == "__main__":
    main()
