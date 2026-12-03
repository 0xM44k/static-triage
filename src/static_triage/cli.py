"""Static triage command."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from static_triage.analyze import analyze_path
from static_triage.config import load_config
from static_triage.errors import DefenseLabError


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="static-triage")
    parser.add_argument("sample", nargs="?")
    parser.add_argument("--batch")
    parser.add_argument("--handoff")
    parser.add_argument("--limit", type=int, default=200)
    parser.add_argument("--config")
    parser.add_argument("--out")
    parser.add_argument("--fail-on-alert", action="store_true")
    args = parser.parse_args(argv)
    if not args.sample and not args.batch and not args.handoff:
        parser.error("provide a sample file, --batch directory, or --handoff file")
    try:
        config = load_config(args.config)
        if args.handoff:
            from static_triage.handoff import triage_handoff

            report = triage_handoff(args.handoff, config)
        elif args.batch:
            from static_triage.batch import scan_directory

            report = scan_directory(args.batch, config, limit=args.limit)
        else:
            report = analyze_path(args.sample, config)
            report["tool"] = "static-triage"
    except DefenseLabError as exc:
        sys.stderr.write(str(exc) + "\n")
        return 2
    report["tool"] = report.get("tool", "static-triage")
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    sys.stdout.write(text)
    if args.fail_on_alert and report["alert_count"]:
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
