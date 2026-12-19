#!/usr/bin/env python3
"""Convert raw behavior-events jsonl (or a log dir) into session feature jsonl."""

import argparse
import json
import os
import sys

from behavior_features import sessions_from_events, read_events


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", nargs="+", required=True,
                    help="behavior-events jsonl files or log directory")
    ap.add_argument("--out", required=True, help="output session feature jsonl")
    ap.add_argument("--window", type=int, default=60, help="idle window seconds")
    args = ap.parse_args()

    events = read_events(args.events)
    rows = sessions_from_events(events, args.window)
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    print(f"events={len(events)} sessions={len(rows)} -> {args.out}")


if __name__ == "__main__":
    main()
