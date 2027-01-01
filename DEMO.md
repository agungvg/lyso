# Lyso demo (under 3 minutes)

Run from this folder. Local only: no wallet, no funds moved, nothing
on-chain yet. Say that in the demo.

1. Full flow (60s):

   ```
   python3 lyso.py demo
   ```

   Show: scoped task, submission `proof_hash`, `proof_verified: true`,
   receipt with `prev_receipt_hash` + `receipt_hash`,
   `chain_valid: true`, `tampered_amount_detected: true`,
   `chain_head_to_anchor`.

2. Tests (20s): `python3 -m unittest test_lyso` - 28 tests, OK.

3. Browser (60s): open the live demo (or `python3 -m http.server 8000`).
   Click **Run guided demo** first, then show one manual case. Click: Create task, Submit
   finding, Verify proof, Approve and issue receipt, Verify receipt
   chain (valid), Tamper amount then verify (invalid).

Close: chain head hash is the Parano1d anchoring point, pending
wallet unlock. Full script for both entries: `../DEMO.md`.
