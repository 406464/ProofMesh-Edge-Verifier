"""Offline tests. No credentials, storage, or running verifier needed."""
import contextlib
import hmac
import io
import json
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import run


CODE = Path(__file__).with_name("Consecutive.lean").read_text(encoding="utf8")
KEY = b"fixture only"
KID = "pilot"


def signed(request, *, canonical=True, **changes):
    body = dict(request, worker_id="worker-a", epoch=1, attempt=1,
                lease_id="lease-0123456789abcdef", outcome="passed",
                failure_class=None, trusted=True, detail=None)
    body.update(changes)
    payload = json.dumps(body, sort_keys=True, ensure_ascii=False,
                         separators=(",", ":") if canonical else None)
    mac = hmac.digest(KEY, b"pm-verifier-v1\n" + payload.encode(), "sha256").hex()
    return {"state": "completed", "request": request, "attempts": 1,
            "signed": {"payload": payload, "mac": mac, "kid": KID}}


class PilotTests(unittest.TestCase):
    def setUp(self):
        self.plan = run.packets(CODE, "first", "lean436")
        self.req = self.plan[run.ROOT]["request"]

    def test_closure_includes_only_required_declarations(self):
        self.assertEqual([len(j["signatures"]) for j in self.plan.values()], [1, 1, 2, 4])
        self.assertNotIn("tripleStep", self.plan["pairEven"]["source"])
        self.assertIn("theorem pairStep", self.plan["pairEven"]["source"])
        self.assertEqual(self.plan[run.ROOT]["source"], CODE)
        self.assertEqual(len({j["request"]["request_id"] for j in self.plan.values()}), 4)
        for job in self.plan.values():
            self.assertEqual(job["request"]["content_sha256"], run.sha(job["source"]))
            self.assertFalse(job["allow_sorry"])

    def test_preview_is_offline(self):
        output = io.StringIO()
        with patch("sys.argv", ["run.py"]), patch.object(run, "Center") as center:
            with contextlib.redirect_stdout(output):
                run.main()
            center.assert_not_called()
        lines = list(map(json.loads, output.getvalue().splitlines()))
        self.assertEqual([row["state"] for row in lines], ["planned"] * 4)
        self.assertEqual(lines[-1]["goal"], run.ROOT)

    def test_modified_statement_or_layout_is_rejected(self):
        for source in (CODE.replace("6 ∣", "1 ∣"), CODE + "theorem extra : True := trivial\n",
                       CODE.replace("\n    rw [pairStep", "\naxiom extra : False\n    rw [pairStep")):
            self.assertNotEqual(source, CODE)
            with self.assertRaises(run.PilotError):
                run.packets(source, "first", "lean436")
        with self.assertRaises(run.PilotError):
            run.packets(CODE, "not a run", "lean436")

    def test_no_root_after_a_failed_dependency(self):
        center = Mock()
        center.run_goal.side_effect = [{}, {}, run.PilotError("no proof")]
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(run.PilotError):
            run.run(self.plan, center)
        self.assertEqual(center.run_goal.call_count, 3)
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(run.PilotError, "dependency"):
            run.run({run.ROOT: self.plan[run.ROOT]}, center)
        self.assertEqual(center.run_goal.call_count, 3)

    def test_only_unaffected_branch_reuses_the_first_id(self):
        edited = CODE.replace("Nat.mul_comm (n + 1) (n + 2), Nat.add_mul",
                              "Nat.mul_add, Nat.mul_comm (n + 1) n, Nat.mul_comm (n + 1) 2")
        previous = run.packets(edited, "first", "lean436")
        next_run = run.packets(edited, "next", "lean436")
        center = Mock(key=KEY, kid=KID)
        center.post.side_effect = [signed(j["request"]) for j in self.plan.values()]
        result = run.reuse_unchanged(next_run, previous, center)
        self.assertEqual([g for g in result if result[g] == self.plan[g]], ["tripleStep"])
        for goal in ("pairStep", "pairEven", run.ROOT):
            self.assertEqual(result[goal], next_run[goal])
            self.assertNotEqual(self.plan[goal]["source"], result[goal]["source"])
        center.post.side_effect = [signed(self.plan["pairStep"]["request"], trusted=False)]
        with self.assertRaises(run.PilotError):
            run.reuse_unchanged(self.plan, self.plan, center)

    def test_signature_request_key_and_canonical_encoding(self):
        view = signed(self.req, detail="通过")
        self.assertEqual(run.verify(view, self.req, KEY, KID)["attempts"], 1)
        for status, key, kid in (
            (view, b"other", KID), (view, KEY, "other"),
            (dict(view, draft_result={}), KEY, KID),
            (dict(view, request={}), KEY, KID),
            (dict(view, attempts=2), KEY, KID),
            (dict(view, signed=None), KEY, KID),
            (signed(self.req, canonical=False), KEY, KID),
        ):
            with self.assertRaises(run.PilotError):
                run.verify(status, self.req, key, kid)

    def test_signed_but_unacceptable_results(self):
        for fields in ({"content_sha256": "0" * 64}, {"request_id": "another"},
                       {"outcome": "failed", "failure_class": "proof_rejected"},
                       {"trusted": False}, {"attempt": True}, {"epoch": 0},
                       {"work_version": True}, {"lease_id": "lease-0000000000000000"},
                       {"detail": "字" * 1366}, {"worker_id": ".."}, {"extra": 1}):
            with self.subTest(fields=list(fields)), self.assertRaises(run.PilotError):
                run.verify(signed(self.req, **fields), self.req, KEY, KID)

    def test_replay_and_bad_ack(self):
        center = Mock(key=KEY, kid=KID)
        ack = {"request_id": self.req["request_id"], "status": "replayed"}
        center.post.side_effect = [ack, signed(self.req)]
        self.assertEqual(run.Center.run_goal(center, self.plan[run.ROOT], 2)["enqueue"], "replayed")
        center.post.side_effect = [dict(ack, request_id="different")]
        with self.assertRaisesRegex(run.PilotError, "enqueue"):
            run.Center.run_goal(center, self.plan[run.ROOT], 2)

    def test_public_or_wildcard_listener_is_rejected(self):
        for host in ("0.0.0.0", "8.8.8.8", "[::]"):
            with self.assertRaisesRegex(run.PilotError, "private"):
                run.Center({"PM_VERIFY_BIND": host + ":8791"})


if __name__ == "__main__":
    unittest.main()
