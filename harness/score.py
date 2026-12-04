#!/usr/bin/env python3
"""Read Suricata's eve.json and report the signature IDs that alerted.

With --expect SID: exit 0 only if that SID (and only snare SIDs) alerted.
With --expect-none: exit 0 only if no alert fired (the benign check).
"""
from __future__ import annotations

import argparse
import json
import sys


def alert_sids(eve_path):
    sids = []
    try:
        with open(eve_path) as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                evt = json.loads(line)
                if evt.get("event_type") == "alert":
                    a = evt["alert"]
                    sids.append((a.get("signature_id"), a.get("signature", "")))
    except FileNotFoundError:
        pass
    return sids


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--eve", required=True)
    ap.add_argument("--expect", type=int)
    ap.add_argument("--expect-none", action="store_true")
    args = ap.parse_args()

    fired = alert_sids(args.eve)
    for sid, sig in fired:
        print(f"  ALERT sid={sid}  {sig}")

    if args.expect_none:
        if fired:
            print(f"[score] FAIL: {len(fired)} alert(s) on benign traffic", file=sys.stderr)
            return 1
        print("[score] no alerts on benign traffic (good)", file=sys.stderr)
        return 0

    if args.expect is not None:
        ids = {sid for sid, _ in fired}
        if args.expect in ids and ids <= set(range(9000001, 9000100)):
            print(f"[score] OK: sid {args.expect} alerted", file=sys.stderr)
            return 0
        print(f"[score] FAIL: expected sid {args.expect}, got {sorted(ids)}", file=sys.stderr)
        return 1
    return 0 if fired else 1


if __name__ == "__main__":
    sys.exit(main())
