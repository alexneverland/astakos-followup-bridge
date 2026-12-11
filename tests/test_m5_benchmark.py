"""Replay a synthetic corpus through the real beta.4 curator parser, store and M5."""

from collections import Counter
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tests.test_m5_candidates import SyntheticProfile
from astakos_memory.curator import AstakosCurator

FIXTURES = Path(__file__).parent / "fixtures" / "m5_curator_benchmark.json"


def replay():
    fixtures = json.loads(FIXTURES.read_text(encoding="utf-8"))
    results = []
    with patch("socket.socket.connect", side_effect=AssertionError("network disabled")):
        for item in fixtures:
            with tempfile.TemporaryDirectory() as temporary:
                profile = SyntheticProfile(temporary)
                try:
                    profile.enable()
                    results.append(_case(profile, item))
                finally:
                    profile.memory.close()
    return results


def _apply(profile, op, user_text):
    curator = AstakosCurator(profile.memory, llm_fn=lambda *_: json.dumps({"ops": [op]}, ensure_ascii=False))
    result = curator.curate_turn(
        user_text, "The user reports the stated situation.", ctx=profile.memory_scope, now=profile.now,
    )
    return result.get("results", [{}])[0] if result.get("results") else {"status": result["status"]}


def _case(profile, item):
    op = dict(item["op"])
    name = item["id"]
    prior = item.get("prior")
    if prior:
        original = _apply(profile, prior, prior["content"])
        if original.get("status") != "added":
            raise AssertionError((name, original))
        original_id = original["id"]
        profile.tick()
        op["replaces_id"] = original_id
        profile.advance(1)
    else:
        original_id = None
    outcome = _apply(profile, op, item["user_message"])
    profile.tick()
    fid = outcome.get("id")
    lookup = {row["source_fact_id"]: row for row in profile.cases()}
    tracked = lookup.get(fid) or (lookup.get(original_id) if original_id else None)
    if tracked and tracked["source_fact_id"] != fid and op["action"] == "UPDATE":
        raise AssertionError((name, "revision was not attached to its case", outcome))
    case = tracked or {}
    return {
        "id": name, "language": item["lang"], "expected": item["truth"],
        "curator_operation": outcome.get("status"),
        "decision": case.get("decision", "no_fact"), "reason": case.get("reason", "no_fact"),
    }


def summarize(rows):
    pending = [row for row in rows if row["expected"] == "pending"]
    recognized = {"proposed", "enrolled", "accepted"}
    return {
        "cases": len(rows),
        "languages": dict(Counter(row["language"] for row in rows)),
        "ground_truth_pending": len(pending),
        "curator_writes": sum(row["curator_operation"] in {"added", "updated"} for row in rows),
        "recognized_pending": sum(row["decision"] in recognized for row in pending),
        "automatically_enrolled": sum(row["decision"] == "enrolled" for row in pending),
        "proposed_or_needs_clarification": sum(row["decision"] == "proposed" for row in pending),
        "missed_missing_representation": sum(row["reason"] in
                                           {"unsupported_structure", "missing_pending_status"} for row in pending),
        "false_positives": [row["id"] for row in rows if row["expected"] != "pending" and row["decision"] in recognized],
        "false_negatives": [row["id"] for row in pending if row["decision"] not in recognized],
        "outcomes": rows,
    }


class CuratorCompatibilityBenchmark(unittest.TestCase):
    def test_curator_schema_replay(self):
        report = summarize(replay())
        self.assertGreaterEqual(report["cases"], 40)
        self.assertEqual(report["curator_writes"], report["cases"])
        self.assertEqual(set(report["languages"]), {"el", "en", "greeklish"})
        self.assertEqual(report["false_positives"], [])
        self.assertGreater(report["automatically_enrolled"], 0)
        self.assertGreater(report["proposed_or_needs_clarification"], 0)
        self.assertGreater(report["missed_missing_representation"], 0)


if __name__ == "__main__":
    print(json.dumps(summarize(replay()), indent=2, ensure_ascii=True))
