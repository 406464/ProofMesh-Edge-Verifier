#!/usr/bin/env python3
# @author 署名：406464 — 大肥鱼 @ DeepSeek Harness
"""Read a pmev-shadow journal once. No tokens, request IDs or source in output."""

import argparse
import json
import re
import sqlite3
import sys
from contextlib import closing
from pathlib import Path


def audit(state, expected, minimum):
    """Compare the entire isolated journal with independent per-lane counts."""
    path = (state / "shadow.db").resolve(strict=True)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        lost, = db.execute("SELECT count FROM lost WHERE id=1").fetchone() or (None,)
        if not isinstance(lost, int) or lost < 0:
            raise ValueError("invalid lost counter")
        # Only enqueued/replayed acknowledgements can cover an accepted request.
        # Explicitly count NULL (pending) and unknown results as gaps.
        submissions = {
            lane: (total, unique, gaps)
            for lane, total, unique, gaps in db.execute("""
                SELECT s.lane, count(*), count(DISTINCT s.request_id),
                    sum(CASE WHEN j.request_id IS NOT NULL
                        AND s.primary_status BETWEEN 200 AND 202
                        AND s.candidate_status BETWEEN 200 AND 202
                        AND s.primary_code IN ('enqueued', 'replayed')
                        AND s.candidate_code IN ('enqueued', 'replayed')
                        AND ((s.class='match' AND s.kind='acknowledged')
                          OR (s.class='expected' AND s.kind='enqueued_or_replayed'))
                        THEN 0 ELSE 1 END)
                FROM submissions AS s LEFT JOIN jobs AS j
                    ON j.lane=s.lane AND j.request_id=s.request_id
                GROUP BY s.lane
            """)
        }
        # Equal infrastructure failures are not evidence of a proof verdict.
        jobs = {
            lane: (total, conclusive)
            for lane, total, conclusive in db.execute("""
                SELECT lane, count(*), sum(CASE WHEN followed=1
                    AND class='match' AND kind='verdict'
                    AND primary_verdict IN ('passed', 'rejected')
                    AND primary_verdict=candidate_verdict THEN 1 ELSE 0 END)
                FROM jobs GROUP BY lane
            """)
        }
    unexpected = len((submissions.keys() | jobs.keys()) - expected.keys())
    ok = not (lost or unexpected)
    counts = {}
    decisions = 0
    for lane, (wanted_requests, wanted_jobs) in expected.items():
        total, unique, gaps = submissions.get(lane, (0, 0, 0))
        recorded, conclusive = jobs.get(lane, (0, 0))
        decisions += conclusive
        matched = (total == wanted_requests and not gaps
                   and unique == recorded == conclusive == wanted_jobs)
        ok &= matched
        counts[lane] = dict(submissions=total, unique=unique, submission_gaps=gaps,
                            jobs=recorded, decisions=conclusive, complete=matched)
    return dict(lanes=counts, lost=lost, unexpected_lanes=unexpected,
                decisions=decisions, complete=ok and decisions >= minimum)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("state", type=Path, help="dedicated PM_SHADOW_STATE directory")
    parser.add_argument("--minimum", type=int, default=3000)
    parser.add_argument("--lane", metavar="NAME=SUBMISSIONS,UNIQUE_JOBS",
                        action="append", required=True, help="counts from the Host")
    args = parser.parse_args()
    if args.minimum < 1:
        parser.error("minimum must be positive")
    expected = {}
    for spec in args.lane:
        m = re.fullmatch(r"([A-Z0-9_]{1,32})=([1-9]\d{0,9}),([1-9]\d{0,9})", spec)
        if not m or m[1] in expected or int(m[2]) < int(m[3]):
            parser.error("invalid, duplicate, or inconsistent lane counts")
        expected[m[1]] = (int(m[2]), int(m[3]))
    try:
        result = audit(args.state, expected, args.minimum)
    except (OSError, sqlite3.Error, ValueError):
        print("cannot read a valid shadow journal", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0 if result["complete"] else 1


if __name__ == "__main__":
    sys.exit(main())
