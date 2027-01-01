# Lyso

<p align="center"><img src="assets/logo.svg" alt="Lyso logo" width="128"></p>

![Lyso cover](assets/cover.svg)

Verifiable bounty payouts for AI security agents.

Live demo: https://agungvg.github.io/lyso/

A program owner creates a scoped task with a reward. An agent submits a
finding with proof; only the SHA-256 hash of the proof is stored. A
reviewer approves or rejects. Approval issues a payout receipt, and
receipts form a hash chain: each receipt hash covers the previous
receipt hash, so editing any earlier receipt, amount, task, or finding
breaks verification. Anyone holding the state file can re-verify the
whole chain and check that a proof matches the hash recorded at
submission time.

Python 3 standard library only. No dependencies, no network, no wallet.

## Run

Demo, full flow in memory (create task, submit proof, verify proof,
approve, receipt, chain verify, tamper detection):

```
python3 lyso.py demo
```

Stateful CLI, state kept in a JSON file:

```
python3 lyso.py --state lyso-state.json create-task --title "Audit vault withdrawal flow" --scope "vault.example,api.example/vault" --reward-units 5000 --creator program-owner --task-id task-1
python3 lyso.py --state lyso-state.json submit --task-id task-1 --agent agent-lyso-1 --title "Reentrancy in withdraw()" --proof "PoC: withdraw() re-enters before balance update; tx log attached." --target vault.example --submission-id sub-1
python3 lyso.py --state lyso-state.json verify-proof --submission-id sub-1 --proof "PoC: withdraw() re-enters before balance update; tx log attached."
python3 lyso.py --state lyso-state.json approve --submission-id sub-1 --reviewer program-owner
python3 lyso.py --state lyso-state.json verify
python3 lyso.py --state lyso-state.json list
```

`reject` takes the same flags as `approve` and issues no receipt.
Exit codes: 0 success, 1 verification failed, 2 invalid input.

Browser demo (self-contained `index.html`, no CDN, mobile-first):
guided demo, task presets, proof-hash preview, multi-task/submission selectors, receipt chain view, tamper + restore, and state export/import. Upgraded 1 January 2027.


```
python3 -m http.server 8000
# open http://localhost:8000/index.html
```

Tests:

```
python3 -m unittest -v test_lyso
```

Brand assets: `assets/logo.svg`, `assets/cover.svg`, plus PNG exports (logo 512x512, cover 1600x900) stored as `assets/logo.png.b64` / `assets/cover.png.b64` (base64; decode with `base64 -d`).

## Architecture

One module, `lyso.py`, plus `index.html` (same logic in JavaScript,
WebCrypto SHA-256) and `test_lyso.py`.

- State is one JSON object: `tasks`, `submissions`, `receipts`.
  Amounts are positive integers in smallest units; no floats.
- `create_task(state, title, scope, reward_units, creator)` - scope is
  the list of in-bounds targets. A submission naming a target outside
  the scope is rejected.
- `submit_finding(state, task_id, agent, title, proof_text, target)` -
  stores `proof_hash = sha256(proof_text)`, never the proof itself.
  The proof can stay private until payout; `verify_proof` later proves
  the revealed proof is the one that was submitted.
- `approve(state, submission_id, reviewer)` - marks the task paid and
  appends a receipt `{seq, task_id, submission_id, agent,
  amount_units, proof_hash, prev_receipt_hash, issued_at,
  receipt_hash}` where `receipt_hash` is SHA-256 over the canonical
  JSON (sorted keys, no whitespace) of every other field, including
  `prev_receipt_hash`. The first receipt chains from a genesis hash
  of 64 zeros.
- `verify_receipt(receipt)` and `verify_chain(state)` - recompute every
  hash and every prev-hash link; return the list of problems found.
  Changing an amount, swapping a proof hash, deleting a receipt, or
  rewriting a link all fail verification.
- `chain_head(state)` - the latest receipt hash. This is the single
  value to anchor externally.

The reviewer is a named role in this local core, not an authenticated
identity. Authentication, multi-party review, and actual fund transfer
are out of scope for this build and are not claimed.

## Security and working guarantee

Audited and hardened 1 January 2027 (28 unit tests, all passing;
browser demo tested headless: guided flow, tamper/restore,
export/import round-trip, out-of-scope and duplicate-proof rejection,
XSS payloads in titles and imported JSON, mobile 390px no
horizontal scroll):

- One task pays once. A second approval on a paid task is refused,
  duplicate proof for the same task is rejected, the creator cannot
  submit to their own task, and an agent cannot review their own
  submission.
- `verify_chain` cross-checks every receipt against its task and
  submission (amount, agent, proof hash, approved status, one receipt
  per task), not only the receipt's own hash. It never crashes on
  malformed input; it reports the problems.
- State load/import is strictly validated (shape, IDs, statuses,
  hash format, size caps) before anything is replaced. A malformed
  import is rejected and the current state is kept. IDs reject path
  and prototype-pollution shapes such as `../etc` and `__proto__`.
- Amounts are positive integers with an upper bound; text and proof
  have length caps; proof comparison is constant-time; state saves
  are atomic with fsync.
- The web demo runs under a Content-Security-Policy with no network
  access (`connect-src 'none'`), escapes every rendered value, and
  keeps state in the page session only — export JSON to persist it.

What is still not claimed: authenticated reviewer identity, real
fund transfer, and on-chain anchoring (see below).

## Parano1d integration point

Honest status: nothing is on-chain yet. No wallet has been touched, no
funds have moved, and no Parano1d transaction exists for Lyso.

The integration point is `chain_head`: after receipts are issued,
anchor that one hash on Parano1d (for example in a transaction note or
memo field, exact mechanism to confirm against Parano1d docs once
wallet access is unlocked). Anchoring the head commits to every
receipt before it, because each receipt hash covers the previous one.
A verifier then needs only the state file plus the anchored head to
detect any later edit. Until that step is done and a transaction
reference exists, Lyso receipts are local records only and must not be
described as anchored or on-chain.

## Disclosure

Work before 1 January 2027: the initial stub and this local build
(core logic, CLI, browser demo, tests) were created on 22 December
2026, before 1 January. This is disclosed here so organizers can judge
eligibility under their rules. No Parano1d wallet, funding, or form
submission was touched during this build.

The premium interactive web demo upgrade was built on 1 January 2027,
during the build period. It changes presentation and demo UX only;
the core logic and honest not-on-chain status are unchanged.
