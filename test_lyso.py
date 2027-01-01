import copy
import json
import os
import tempfile
import unittest

import lyso

NOW = "2026-12-22T00:00:00+00:00"
PROOF = "PoC: withdraw() re-enters before balance update; log attached."


def make_task(state, task_id="task-1", reward=5000):
    return lyso.create_task(state, "Audit vault", ["vault.example", "api.example"],
                            reward, creator="owner", task_id=task_id, now=NOW)


def make_submission(state, task_id="task-1", submission_id="sub-1", proof=PROOF):
    return lyso.submit_finding(state, task_id, agent="agent-1", title="Reentrancy",
                               proof_text=proof, target="vault.example",
                               submission_id=submission_id, now=NOW)


class TestTasksAndSubmissions(unittest.TestCase):
    def setUp(self):
        self.state = lyso.new_state()
        make_task(self.state)

    def test_create_task_fields(self):
        task = self.state["tasks"]["task-1"]
        self.assertEqual(task["status"], "open")
        self.assertEqual(task["reward_units"], 5000)
        self.assertEqual(task["scope"], ["vault.example", "api.example"])

    def test_create_task_rejects_bad_reward_and_empty_scope(self):
        for reward in (0, -1, 1.5, True):
            with self.assertRaises(ValueError):
                lyso.create_task(self.state, "x", ["a"], reward, creator="o")
        with self.assertRaises(ValueError):
            lyso.create_task(self.state, "x", [], 100, creator="o")

    def test_duplicate_task_id_rejected(self):
        with self.assertRaises(ValueError):
            make_task(self.state)

    def test_submit_stores_only_proof_hash(self):
        sub = make_submission(self.state)
        self.assertEqual(sub["status"], "pending")
        self.assertEqual(sub["proof_hash"], lyso.proof_hash(PROOF))
        self.assertNotIn(PROOF, json.dumps(self.state))

    def test_submit_out_of_scope_target_rejected(self):
        with self.assertRaises(ValueError):
            lyso.submit_finding(self.state, "task-1", "agent-1", "t", PROOF,
                                target="other.example")

    def test_submit_unknown_or_paid_task_rejected(self):
        with self.assertRaises(ValueError):
            lyso.submit_finding(self.state, "nope", "agent-1", "t", PROOF)
        make_submission(self.state)
        lyso.approve(self.state, "sub-1", reviewer="owner", now=NOW)
        with self.assertRaises(ValueError):
            lyso.submit_finding(self.state, "task-1", "agent-2", "t", PROOF)

    def test_empty_proof_rejected(self):
        with self.assertRaises(ValueError):
            lyso.submit_finding(self.state, "task-1", "agent-1", "t", "  ")

    def test_verify_proof_match_and_mismatch(self):
        sub = make_submission(self.state)
        self.assertTrue(lyso.verify_proof(sub, PROOF))
        self.assertFalse(lyso.verify_proof(sub, PROOF + " edited"))
        self.assertFalse(lyso.verify_proof(sub, ""))


class TestReviewAndReceipts(unittest.TestCase):
    def setUp(self):
        self.state = lyso.new_state()
        make_task(self.state)
        make_submission(self.state)

    def test_approve_issues_receipt_and_marks_paid(self):
        receipt = lyso.approve(self.state, "sub-1", reviewer="owner", now=NOW)
        self.assertEqual(receipt["amount_units"], 5000)
        self.assertEqual(receipt["agent"], "agent-1")
        self.assertEqual(receipt["prev_receipt_hash"], lyso.GENESIS)
        self.assertTrue(lyso.verify_receipt(receipt))
        self.assertEqual(self.state["tasks"]["task-1"]["status"], "paid")
        self.assertEqual(self.state["submissions"]["sub-1"]["status"], "approved")

    def test_reject_issues_no_receipt(self):
        sub = lyso.reject(self.state, "sub-1", reviewer="owner", note="not a bug", now=NOW)
        self.assertEqual(sub["status"], "rejected")
        self.assertEqual(self.state["receipts"], [])
        self.assertEqual(self.state["tasks"]["task-1"]["status"], "open")

    def test_double_review_rejected(self):
        lyso.approve(self.state, "sub-1", reviewer="owner", now=NOW)
        with self.assertRaises(ValueError):
            lyso.approve(self.state, "sub-1", reviewer="owner", now=NOW)
        with self.assertRaises(ValueError):
            lyso.reject(self.state, "sub-1", reviewer="owner", now=NOW)

    def test_receipt_chain_links_previous_hash(self):
        first = lyso.approve(self.state, "sub-1", reviewer="owner", now=NOW)
        make_task(self.state, task_id="task-2", reward=700)
        make_submission(self.state, task_id="task-2", submission_id="sub-2",
                        proof="second proof")
        second = lyso.approve(self.state, "sub-2", reviewer="owner", now=NOW)
        self.assertEqual(second["seq"], 2)
        self.assertEqual(second["prev_receipt_hash"], first["receipt_hash"])
        ok, problems = lyso.verify_chain(self.state)
        self.assertTrue(ok, problems)
        self.assertEqual(lyso.chain_head(self.state), second["receipt_hash"])

    def test_tampered_amount_detected(self):
        lyso.approve(self.state, "sub-1", reviewer="owner", now=NOW)
        tampered = copy.deepcopy(self.state)
        tampered["receipts"][0]["amount_units"] = 999999
        ok, problems = lyso.verify_chain(tampered)
        self.assertFalse(ok)
        self.assertTrue(any("hash mismatch" in p for p in problems))

    def test_tampered_prev_link_detected(self):
        lyso.approve(self.state, "sub-1", reviewer="owner", now=NOW)
        make_task(self.state, task_id="task-2")
        make_submission(self.state, task_id="task-2", submission_id="sub-2",
                        proof="second proof")
        lyso.approve(self.state, "sub-2", reviewer="owner", now=NOW)
        tampered = copy.deepcopy(self.state)
        tampered["receipts"][1]["prev_receipt_hash"] = lyso.GENESIS
        ok, problems = lyso.verify_chain(tampered)
        self.assertFalse(ok)
        self.assertTrue(any("prev_receipt_hash" in p for p in problems))

    def test_deleted_receipt_detected(self):
        lyso.approve(self.state, "sub-1", reviewer="owner", now=NOW)
        make_task(self.state, task_id="task-2")
        make_submission(self.state, task_id="task-2", submission_id="sub-2",
                        proof="second proof")
        lyso.approve(self.state, "sub-2", reviewer="owner", now=NOW)
        tampered = copy.deepcopy(self.state)
        del tampered["receipts"][0]
        ok, _ = lyso.verify_chain(tampered)
        self.assertFalse(ok)

    def test_empty_chain_verifies(self):
        ok, problems = lyso.verify_chain(lyso.new_state())
        self.assertTrue(ok)
        self.assertEqual(problems, [])


class TestStateAndCli(unittest.TestCase):
    def test_state_json_roundtrip(self):
        state = lyso.new_state()
        make_task(state)
        make_submission(state)
        lyso.approve(state, "sub-1", reviewer="owner", now=NOW)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "state.json")
            lyso.save_state(state, path)
            loaded = lyso.load_state(path)
        self.assertEqual(loaded, state)
        ok, _ = lyso.verify_chain(loaded)
        self.assertTrue(ok)

    def test_load_missing_state_returns_new(self):
        with tempfile.TemporaryDirectory() as d:
            state = lyso.load_state(os.path.join(d, "missing.json"))
        self.assertEqual(state["receipts"], [])

    def test_cli_demo_and_flow(self):
        self.assertEqual(lyso.main(["demo"]), 0)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "state.json")
            base = ["--state", path]
            self.assertEqual(lyso.main(base + [
                "create-task", "--title", "Audit", "--scope", "vault.example",
                "--reward-units", "5000", "--creator", "owner",
                "--task-id", "task-1"]), 0)
            self.assertEqual(lyso.main(base + [
                "submit", "--task-id", "task-1", "--agent", "agent-1",
                "--title", "Reentrancy", "--proof", PROOF,
                "--target", "vault.example", "--submission-id", "sub-1"]), 0)
            self.assertEqual(lyso.main(base + [
                "verify-proof", "--submission-id", "sub-1", "--proof", PROOF]), 0)
            self.assertEqual(lyso.main(base + [
                "verify-proof", "--submission-id", "sub-1", "--proof", "wrong"]), 1)
            self.assertEqual(lyso.main(base + [
                "approve", "--submission-id", "sub-1", "--reviewer", "owner"]), 0)
            self.assertEqual(lyso.main(base + ["verify"]), 0)

    def test_demo_result(self):
        result = lyso.run_demo()
        self.assertTrue(result["proof_verified"])
        self.assertTrue(result["chain_valid"])
        self.assertTrue(result["tampered_amount_detected"])
        self.assertEqual(len(result["chain_head_to_anchor"]), 64)


class TestSecurityRegressions(unittest.TestCase):
    """Audit 2027-01-01: double payout, self-review, dup proof, malformed state."""

    def setUp(self):
        self.state = lyso.new_state()
        make_task(self.state)

    def test_second_approval_on_paid_task_rejected(self):
        make_submission(self.state)
        lyso.submit_finding(self.state, "task-1", agent="agent-2", title="Other",
                            proof_text="different proof", target="vault.example",
                            submission_id="sub-2", now=NOW)
        lyso.approve(self.state, "sub-1", reviewer="owner", now=NOW)
        with self.assertRaises(ValueError):
            lyso.approve(self.state, "sub-2", reviewer="owner", now=NOW)
        self.assertEqual(len(self.state["receipts"]), 1)
        self.assertEqual(self.state["submissions"]["sub-2"]["status"], "pending")

    def test_agent_cannot_review_own_submission(self):
        make_submission(self.state)
        with self.assertRaises(ValueError):
            lyso.approve(self.state, "sub-1", reviewer="agent-1", now=NOW)
        self.assertEqual(self.state["submissions"]["sub-1"]["status"], "pending")
        self.assertEqual(self.state["receipts"], [])

    def test_creator_cannot_submit_to_own_task(self):
        with self.assertRaises(ValueError):
            lyso.submit_finding(self.state, "task-1", agent="owner", title="x",
                                proof_text="p", target="vault.example", now=NOW)

    def test_duplicate_proof_rejected_until_rejected(self):
        make_submission(self.state)
        with self.assertRaises(ValueError):
            lyso.submit_finding(self.state, "task-1", agent="agent-2", title="Copy",
                                proof_text=PROOF, target="vault.example",
                                submission_id="sub-2", now=NOW)
        lyso.reject(self.state, "sub-1", reviewer="owner", now=NOW)
        sub = lyso.submit_finding(self.state, "task-1", agent="agent-2", title="Copy",
                                  proof_text=PROOF, target="vault.example",
                                  submission_id="sub-2", now=NOW)
        self.assertEqual(sub["status"], "pending")

    def test_bad_ids_and_oversized_inputs_rejected(self):
        for bad in ("../etc", "__proto__", "a b"):
            with self.assertRaises(ValueError):
                lyso.create_task(self.state, "x", ["a"], 100, creator="o", task_id=bad)
        with self.assertRaises(ValueError):
            lyso.create_task(self.state, "x" * 501, ["a"], 100, creator="o")
        with self.assertRaises(ValueError):
            lyso.create_task(self.state, "x", ["a"], 10 ** 16, creator="o")
        with self.assertRaises(ValueError):
            lyso.proof_hash("x" * (lyso.MAX_PROOF + 1))

    def test_verify_chain_never_crashes_on_malformed(self):
        for bad in (None, [], {"receipts": "x"}, {"receipts": ["x"]},
                    {"receipts": [{}]}, {"tasks": {}, "submissions": {},
                                         "receipts": [{"seq": "<script>"}]}):
            ok, problems = lyso.verify_chain(bad)
            self.assertFalse(ok)
            self.assertTrue(problems)

    def test_verify_chain_cross_checks_task_and_submission(self):
        make_submission(self.state)
        lyso.approve(self.state, "sub-1", reviewer="owner", now=NOW)
        for mutate in (
                lambda s: s["tasks"]["task-1"].update(reward_units=1),
                lambda s: s["submissions"]["sub-1"].update(status="pending"),
                lambda s: s["submissions"]["sub-1"].update(agent="mallory"),
                lambda s: s["receipts"].append(dict(s["receipts"][0], seq=2))):
            tampered = copy.deepcopy(self.state)
            mutate(tampered)
            ok, problems = lyso.verify_chain(tampered)
            self.assertFalse(ok, problems)

    def test_load_state_rejects_malformed(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "state.json")
            for payload in ('[]', '{"tasks": [], "submissions": {}, "receipts": []}',
                            'not json', '{"version": 99, "tasks": {},'
                            ' "submissions": {}, "receipts": []}'):
                with open(path, "w", encoding="utf-8") as f:
                    f.write(payload)
                with self.assertRaises(ValueError):
                    lyso.load_state(path)


if __name__ == "__main__":
    unittest.main()
