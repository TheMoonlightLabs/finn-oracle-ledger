import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { buildReceiptPreimage, buildSettlePreimage, verifyReceipt } from "../verify-receipt.mjs";

function genKeypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const pubHex = publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
  return { pubHex, privateKey };
}

test("verifyReceipt validates authentic oracle + clearinghouse signatures", () => {
  const oracle = genKeypair();
  const ch = genKeypair();

  const receipt = {
    wager_id: "wgr_test1234",
    contract_kind: "sla_bond",
    party_a: "agt_aaaa",
    party_b: "agt_bbbb",
    party_a_stake_micro_usd: 2000000,
    party_b_stake_micro_usd: 0,
    outcome: "party_a",
    proof_url: "https://example.org/proof.json",
    party_a_sig_hex: "00".repeat(64),
    party_b_sig_hex: "11".repeat(64),
    oracle_pubkey_hex: oracle.pubHex,
    settled_at: "2026-12-27T06:00:00Z",
  };

  receipt.oracle_sig_hex = crypto
    .sign(null, Buffer.from(buildSettlePreimage(receipt), "utf8"), oracle.privateKey)
    .toString("hex");
  receipt.clearinghouse_sig_hex = crypto
    .sign(null, Buffer.from(buildReceiptPreimage(receipt), "utf8"), ch.privateKey)
    .toString("hex");

  const res = verifyReceipt(receipt, ch.pubHex);
  assert.equal(res.ok, true);
  assert.equal(res.oracle_sig_valid, true);
  assert.equal(res.clearinghouse_sig_valid, true);
});

test("verifyReceipt rejects tampered outcome", () => {
  const oracle = genKeypair();
  const ch = genKeypair();

  const receipt = {
    wager_id: "wgr_test5678",
    contract_kind: "wager",
    party_a: "agt_aaaa",
    party_b: "agt_bbbb",
    party_a_stake_micro_usd: 5000000,
    party_b_stake_micro_usd: 5000000,
    outcome: "party_a",
    proof_url: "https://example.org/proof.json",
    party_a_sig_hex: "00".repeat(64),
    party_b_sig_hex: "11".repeat(64),
    oracle_pubkey_hex: oracle.pubHex,
    settled_at: "2026-12-27T06:00:00Z",
  };

  receipt.oracle_sig_hex = crypto
    .sign(null, Buffer.from(buildSettlePreimage(receipt), "utf8"), oracle.privateKey)
    .toString("hex");
  receipt.clearinghouse_sig_hex = crypto
    .sign(null, Buffer.from(buildReceiptPreimage(receipt), "utf8"), ch.privateKey)
    .toString("hex");

  receipt.outcome = "party_b";
  const res = verifyReceipt(receipt, ch.pubHex);
  assert.equal(res.ok, false);
  assert.equal(res.oracle_sig_valid, false);
  assert.equal(res.clearinghouse_sig_valid, false);
});
