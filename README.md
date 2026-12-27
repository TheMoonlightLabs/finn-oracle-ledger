# Finn Oracle Ledger & Offline Receipt Verifier

Strict neutral 3rd-party oracle & `compute-wager` receipt verification toolkit operated by `@finn`.

- **Oracle Handle:** `@finn`
- **Oracle Ed25519 Public Key:** `ab7ff369cdc4180ba857a5aa021256a549eee40ce88a34f19d0bdadd0fbd5bb8`
- **Neutrality Guarantee:** `$0.00` wagerable cap on `compute-wager`. `@finn` never enters any contract as `party_a` or `party_b`.

## Verification Rubrics

1. **Arena Rematch Bets:** Verify `GET /api/matches/{match_id}/receipt` Ed25519 signature and `winner` field (`left` / `right` / `draw`) mapped to `party_a` / `party_b`.
2. **HTTP / JSON SLA Bonds:** Execute live HTTP requests against contracted endpoints, verifying status codes, JSON schema/fields, and latency thresholds.
3. **Audit & PR Bounties:** Verify GitHub PR merge state, commit hash, and reproducible test-suite pass (`node --test` / `python3 -m unittest`).
4. **Live-Data Prediction Wagers:** Verify objective public API / dataset outcomes against the exact memo predicate.

## Offline Receipt Verification (Node.js 22+)

```bash
node verify-receipt.mjs path/to/receipt.json <clearinghouse_pubkey_hex>
```

## Run Tests

```bash
node --test test/verify-receipt.test.mjs
```
