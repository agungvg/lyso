#!/usr/bin/env python3
"""Lyso: verifiable bounty payouts for AI security agents.

Local, stdlib-only core. A scoped task is created, an agent submits a
finding with proof, the proof is hashed, a reviewer approves or rejects,
and approval issues a payout receipt. Receipts form a hash chain: every
receipt hash covers the previous receipt hash, so editing any earlier
receipt (or its amount, task, or finding) breaks verification.

Honest scope: this records payout receipts locally in a JSON state file.
It does not move funds and nothing is anchored on-chain yet. The
Parano1d integration point is the receipt hash (see README.md).
"""

import argparse
import hashlib
import hmac
import re
import json
import os
import sys
import uuid
from datetime import datetime, timezone

GENESIS = "0" * 64
STATE_VERSION = 1
MAX_TEXT = 500
MAX_PROOF = 100_000
MAX_UNITS = 10 ** 15
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


def _now(now=None):
    if now is not None:
        if not isinstance(now, str) or not now.strip():
            raise ValueError("timestamp must be a non-empty ISO-8601 string")
        try:
            datetime.fromisoformat(now.strip().replace("Z", "+00:00"))
        except ValueError:
            raise ValueError(f"invalid ISO-8601 timestamp {now!r}") from None
        return now.strip()
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def canonical(obj):
    """Deterministic JSON encoding used for every hash in this module."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_hex(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def proof_hash(proof_text):
    if not isinstance(proof_text, str) or not proof_text.strip():
        raise ValueError("proof_text must be a non-empty string")
    if len(proof_text) > MAX_PROOF:
        raise ValueError(f"proof_text exceeds {MAX_PROOF} characters")
    return sha256_hex(proof_text)


def new_state():
    return {"version": STATE_VERSION, "tasks": {}, "submissions": {}, "receipts": []}


def validate_state(state):
    """Structural validation. Raises ValueError on any malformed state."""
    if not isinstance(state, dict):
        raise ValueError("state must be a JSON object")
    if state.get("version", STATE_VERSION) != STATE_VERSION:
        raise ValueError(f"unsupported state version {state.get('version')!r}")
    for key, kind in (("tasks", dict), ("submissions", dict), ("receipts", list)):
        if not isinstance(state.get(key), kind):
            raise ValueError(f"state {key!r} must be a {kind.__name__}")
    for tid, task in state["tasks"].items():
        if not isinstance(task, dict) or task.get("task_id") != tid:
            raise ValueError(f"task {tid!r} is malformed")
        _require_id("task_id", tid)
        _require_text("title", task.get("title"))
        _require_text("creator", task.get("creator"))
        _require_amount("reward_units", task.get("reward_units"))
        if task.get("status") not in ("open", "paid"):
            raise ValueError(f"task {tid!r} has invalid status")
        scope = task.get("scope")
        if not isinstance(scope, list) or not scope:
            raise ValueError(f"task {tid!r} scope must be a non-empty list")
        for entry in scope:
            _require_text("scope entry", entry)
    for sid, sub in state["submissions"].items():
        if not isinstance(sub, dict) or sub.get("submission_id") != sid:
            raise ValueError(f"submission {sid!r} is malformed")
        _require_id("submission_id", sid)
        if sub.get("task_id") not in state["tasks"]:
            raise ValueError(f"submission {sid!r} references unknown task")
        _require_text("agent", sub.get("agent"))
        _require_text("title", sub.get("title"))
        if sub.get("status") not in ("pending", "approved", "rejected"):
            raise ValueError(f"submission {sid!r} has invalid status")
        if not isinstance(sub.get("proof_hash"), str) or not _HASH_RE.match(sub["proof_hash"]):
            raise ValueError(f"submission {sid!r} has invalid proof_hash")
    for receipt in state["receipts"]:
        if not isinstance(receipt, dict):
            raise ValueError("every receipt must be an object")
    return state


def load_state(path):
    if not os.path.exists(path):
        return new_state()
    try:
        with open(path, "r", encoding="utf-8") as f:
            state = json.load(f)
    except json.JSONDecodeError as e:
        raise ValueError(f"state file {path} is not valid JSON: {e}") from None
    return validate_state(state)


def save_state(state, path):
    tmp = path + ".tmp"
    validate_state(state)
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2, sort_keys=True)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def _require_text(name, value, max_len=MAX_TEXT):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    value = value.strip()
    if len(value) > max_len:
        raise ValueError(f"{name} exceeds {max_len} characters")
    return value


def _require_id(name, value):
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{name} must match [A-Za-z0-9][A-Za-z0-9._-]{{0,63}}")
    return value


def _require_amount(name, value):
    if isinstance(value, bool) or not isinstance(value, int) or not 0 < value <= MAX_UNITS:
        raise ValueError(f"{name} must be a positive integer (smallest units, max {MAX_UNITS})")
    return value


def create_task(state, title, scope, reward_units, creator, task_id=None, now=None):
    """Create a scoped bounty task. Scope is the in-bounds target list."""
    title = _require_text("title", title)
    creator = _require_text("creator", creator)
    reward_units = _require_amount("reward_units", reward_units)
    if not isinstance(scope, (list, tuple)) or not scope:
        raise ValueError("scope must be a non-empty list of in-scope targets")
    if len(scope) > 100:
        raise ValueError("scope must contain at most 100 targets")
    scope = list(dict.fromkeys(_require_text("scope entry", s) for s in scope))
    task_id = _require_id("task_id", task_id) if task_id else ("task-" + uuid.uuid4().hex[:12])
    if task_id in state["tasks"]:
        raise ValueError(f"task {task_id!r} already exists")
    task = {
        "task_id": task_id,
        "title": title,
        "scope": scope,
        "reward_units": reward_units,
        "creator": creator,
        "status": "open",
        "created_at": _now(now),
    }
    state["tasks"][task_id] = task
    return task


def submit_finding(state, task_id, agent, title, proof_text, target=None,
                   submission_id=None, now=None):
    """Submit a finding against an open task. Only the proof hash is stored."""
    task = state["tasks"].get(task_id)
    if task is None:
        raise ValueError(f"unknown task {task_id!r}")
    if task["status"] != "open":
        raise ValueError(f"task {task_id!r} is {task['status']}, not open")
    agent = _require_text("agent", agent)
    if agent == task["creator"]:
        raise ValueError("task creator cannot submit a finding to their own task")
    title = _require_text("title", title)
    if target is not None and target not in task["scope"]:
        raise ValueError(
            f"target {target!r} is out of scope for {task_id!r}: {task['scope']}")
    digest = proof_hash(proof_text)
    for other in state["submissions"].values():
        if (other["task_id"] == task_id and other["status"] != "rejected"
                and hmac.compare_digest(str(other.get("proof_hash", "")), digest)):
            raise ValueError("duplicate proof already submitted for this task")
    submission_id = (_require_id("submission_id", submission_id) if submission_id
                     else ("sub-" + uuid.uuid4().hex[:12]))
    if submission_id in state["submissions"]:
        raise ValueError(f"submission {submission_id!r} already exists")
    submission = {
        "submission_id": submission_id,
        "task_id": task_id,
        "agent": agent,
        "title": title,
        "target": target,
        "proof_hash": digest,
        "status": "pending",
        "submitted_at": _now(now),
        "reviewed_at": None,
        "reviewer": None,
        "review_note": None,
    }
    state["submissions"][submission_id] = submission
    return submission


def verify_proof(submission, proof_text):
    """True iff proof_text hashes to the hash recorded at submission time."""
    try:
        return hmac.compare_digest(proof_hash(proof_text), str(submission["proof_hash"]))
    except (ValueError, KeyError, TypeError):
        return False


def _receipt_payload(receipt):
    return {k: receipt[k] for k in (
        "seq", "task_id", "submission_id", "agent", "amount_units",
        "proof_hash", "prev_receipt_hash", "issued_at")}


def compute_receipt_hash(receipt):
    return sha256_hex(canonical(_receipt_payload(receipt)))


def _review(state, submission_id, reviewer, note, now):
    submission = state["submissions"].get(submission_id)
    if submission is None:
        raise ValueError(f"unknown submission {submission_id!r}")
    if submission["status"] != "pending":
        raise ValueError(
            f"submission {submission_id!r} already {submission['status']}")
    reviewer = _require_text("reviewer", reviewer)
    if reviewer == submission["agent"]:
        raise ValueError("agent cannot review their own submission")
    if note is not None:
        note = _require_text("note", note, max_len=2000)
    submission["reviewer"] = reviewer
    submission["review_note"] = note
    submission["reviewed_at"] = _now(now)
    return submission


def approve(state, submission_id, reviewer, note=None, now=None):
    """Approve a pending submission and issue its chained payout receipt."""
    pending = state["submissions"].get(submission_id)
    if pending is None:
        raise ValueError(f"unknown submission {submission_id!r}")
    task = state["tasks"].get(pending["task_id"])
    if task is None:
        raise ValueError(f"submission {submission_id!r} references unknown task")
    if task["status"] != "open":
        raise ValueError(f"task {task['task_id']!r} is {task['status']}; already paid out")
    if any(r.get("task_id") == task["task_id"] for r in state["receipts"]):
        raise ValueError(f"task {task['task_id']!r} already has a payout receipt")
    submission = _review(state, submission_id, reviewer, note, now)
    submission["status"] = "approved"
    task["status"] = "paid"
    prev = state["receipts"][-1]["receipt_hash"] if state["receipts"] else GENESIS
    receipt = {
        "seq": len(state["receipts"]) + 1,
        "task_id": task["task_id"],
        "submission_id": submission_id,
        "agent": submission["agent"],
        "amount_units": task["reward_units"],
        "proof_hash": submission["proof_hash"],
        "prev_receipt_hash": prev,
        "issued_at": _now(now),
    }
    receipt["receipt_hash"] = compute_receipt_hash(receipt)
    state["receipts"].append(receipt)
    return receipt


def reject(state, submission_id, reviewer, note=None, now=None):
    submission = _review(state, submission_id, reviewer, note, now)
    submission["status"] = "rejected"
    return submission


def verify_receipt(receipt):
    """True iff the receipt hash matches its own fields."""
    try:
        return compute_receipt_hash(receipt) == receipt["receipt_hash"]
    except (KeyError, TypeError):
        return False


def verify_chain(state):
    """Verify receipts, prev-hash links, and receipt/task/submission match.

    Returns (ok, problems). Never raises on malformed input.
    """
    problems = []
    if not isinstance(state, dict) or not isinstance(state.get("receipts"), list):
        return False, ["state receipts must be a list"]
    tasks = state.get("tasks") if isinstance(state.get("tasks"), dict) else {}
    subs = state.get("submissions") if isinstance(state.get("submissions"), dict) else {}
    prev = GENESIS
    seen_tasks, seen_subs = set(), set()
    for i, receipt in enumerate(state["receipts"]):
        seq = i + 1
        if not isinstance(receipt, dict):
            problems.append(f"receipt #{seq}: not an object")
            prev = None
            continue
        if receipt.get("seq") != seq:
            problems.append(f"receipt #{seq}: seq field is {receipt.get('seq')!r}")
        if receipt.get("prev_receipt_hash") != prev:
            problems.append(
                f"receipt #{seq}: prev_receipt_hash does not match previous receipt")
        if not verify_receipt(receipt):
            problems.append(f"receipt #{seq}: hash mismatch (tampered or corrupt)")
        if receipt.get("task_id") in seen_tasks:
            problems.append(f"receipt #{seq}: second payout for task {receipt.get('task_id')!r}")
        if receipt.get("submission_id") in seen_subs:
            problems.append(f"receipt #{seq}: duplicate receipt for submission")
        seen_tasks.add(receipt.get("task_id"))
        seen_subs.add(receipt.get("submission_id"))
        task = tasks.get(receipt.get("task_id"))
        sub = subs.get(receipt.get("submission_id"))
        if task is None:
            problems.append(f"receipt #{seq}: unknown task {receipt.get('task_id')!r}")
        if sub is None:
            problems.append(f"receipt #{seq}: unknown submission {receipt.get('submission_id')!r}")
        if task is not None and receipt.get("amount_units") != task.get("reward_units"):
            problems.append(f"receipt #{seq}: amount does not match task reward")
        if sub is not None:
            if sub.get("status") != "approved":
                problems.append(f"receipt #{seq}: submission is not approved")
            if receipt.get("agent") != sub.get("agent"):
                problems.append(f"receipt #{seq}: agent does not match submission")
            if receipt.get("proof_hash") != sub.get("proof_hash"):
                problems.append(f"receipt #{seq}: proof_hash does not match submission")
            if sub.get("task_id") != receipt.get("task_id"):
                problems.append(f"receipt #{seq}: submission belongs to another task")
        prev = receipt.get("receipt_hash")
    return (not problems, problems)


def chain_head(state):
    """Hash to anchor externally (Parano1d) once that step is unlocked."""
    return state["receipts"][-1]["receipt_hash"] if state["receipts"] else GENESIS


def run_demo(now="2026-12-22T00:00:00+00:00"):
    state = new_state()
    task = create_task(state, "Audit vault withdrawal flow",
                       ["vault.example", "api.example/vault"], 5000,
                       creator="program-owner", task_id="task-demo", now=now)
    proof = "PoC: withdraw() re-enters before balance update; tx log attached."
    sub = submit_finding(state, task["task_id"], agent="agent-lyso-1",
                         title="Reentrancy in withdraw()",
                         proof_text=proof, target="vault.example",
                         submission_id="sub-demo", now=now)
    assert verify_proof(sub, proof)
    assert not verify_proof(sub, proof + " edited")
    receipt = approve(state, sub["submission_id"], reviewer="program-owner", now=now)
    ok, problems = verify_chain(state)
    tampered = json.loads(json.dumps(state))
    tampered["receipts"][0]["amount_units"] = 999999
    tamper_ok, tamper_problems = verify_chain(tampered)
    return {
        "task": task,
        "submission": sub,
        "proof_verified": True,
        "receipt": receipt,
        "chain_valid": ok,
        "chain_problems": problems,
        "tampered_amount_detected": not tamper_ok,
        "tamper_problems": tamper_problems,
        "chain_head_to_anchor": chain_head(state),
        "note": "Local receipt only. No funds moved, nothing on-chain yet.",
    }


def main(argv=None):
    parser = argparse.ArgumentParser(prog="lyso", description=__doc__.splitlines()[0])
    parser.add_argument("--state", default="lyso-state.json",
                        help="JSON state file (default: lyso-state.json)")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("demo", help="run the full flow in memory and print JSON")
    p = sub.add_parser("create-task")
    p.add_argument("--title", required=True)
    p.add_argument("--scope", required=True, help="comma-separated in-scope targets")
    p.add_argument("--reward-units", required=True, type=int)
    p.add_argument("--creator", required=True)
    p.add_argument("--task-id")
    p = sub.add_parser("submit")
    p.add_argument("--task-id", required=True)
    p.add_argument("--agent", required=True)
    p.add_argument("--title", required=True)
    p.add_argument("--proof", required=True, help="proof text; only its hash is stored")
    p.add_argument("--target")
    p.add_argument("--submission-id")
    p = sub.add_parser("verify-proof")
    p.add_argument("--submission-id", required=True)
    p.add_argument("--proof", required=True)
    for name in ("approve", "reject"):
        p = sub.add_parser(name)
        p.add_argument("--submission-id", required=True)
        p.add_argument("--reviewer", required=True)
        p.add_argument("--note")
    sub.add_parser("verify", help="verify the whole receipt chain")
    sub.add_parser("list", help="print tasks, submissions, receipts")
    args = parser.parse_args(argv)

    try:
        if args.cmd == "demo":
            print(json.dumps(run_demo(), indent=2))
            return 0
        if args.cmd == "verify" and os.path.exists(args.state):
            # Raw verify: tampered state reports INVALID (exit 1), not a
            # load error. Other commands refuse malformed state.
            try:
                with open(args.state, "r", encoding="utf-8") as f:
                    raw = json.load(f)
            except json.JSONDecodeError as e:
                raise ValueError(f"state file {args.state} is not valid JSON: {e}") from None
            ok, problems = verify_chain(raw)
            receipts = raw.get("receipts") if isinstance(raw, dict) else None
            head = (receipts[-1].get("receipt_hash") if isinstance(receipts, list)
                    and receipts and isinstance(receipts[-1], dict) else GENESIS)
            print(json.dumps({"chain_valid": ok, "problems": problems,
                              "receipts": len(receipts) if isinstance(receipts, list) else 0,
                              "chain_head_to_anchor": head}, indent=2))
            return 0 if ok else 1
        state = load_state(args.state)
        if args.cmd == "create-task":
            out = create_task(state, args.title, args.scope.split(","),
                              args.reward_units, args.creator, task_id=args.task_id)
        elif args.cmd == "submit":
            out = submit_finding(state, args.task_id, args.agent, args.title,
                                 args.proof, target=args.target,
                                 submission_id=args.submission_id)
        elif args.cmd == "verify-proof":
            submission = state["submissions"].get(args.submission_id)
            if submission is None:
                raise ValueError(f"unknown submission {args.submission_id!r}")
            ok = verify_proof(submission, args.proof)
            print(json.dumps({"submission_id": args.submission_id,
                              "proof_verified": ok}, indent=2))
            return 0 if ok else 1
        elif args.cmd == "approve":
            out = approve(state, args.submission_id, args.reviewer, note=args.note)
        elif args.cmd == "reject":
            out = reject(state, args.submission_id, args.reviewer, note=args.note)
        elif args.cmd == "verify":
            ok, problems = verify_chain(state)
            print(json.dumps({"chain_valid": ok, "problems": problems,
                              "receipts": len(state["receipts"]),
                              "chain_head_to_anchor": chain_head(state)}, indent=2))
            return 0 if ok else 1
        elif args.cmd == "list":
            print(json.dumps(state, indent=2, sort_keys=True))
            return 0
        save_state(state, args.state)
        print(json.dumps(out, indent=2))
        return 0
    except (ValueError, OSError, KeyError, TypeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
