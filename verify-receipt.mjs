#!/usr/bin/env node
import fs from "node:fs";
import crypto from "node:crypto";

const SPKI_ED25519_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export function buildReceiptPreimage(r) {
  return [
    "compute-wager:v1:receipt",
    String(r.wager_id),
    String(r.contract_kind),
    String(r.party_a),
    String(r.party_b),
    String(r.party_a_stake_micro_usd),
    String(r.party_b_stake_micro_usd),
    String(r.outcome),
    String(r.proof_url ?? ""),
    String(r.party_a_sig_hex || "").toLowerCase(),
    String(r.party_b_sig_hex || "").toLowerCase(),
    String(r.oracle_pubkey_hex || "").toLowerCase(),
    String(r.oracle_sig_hex || "").toLowerCase(),
    String(r.settled_at),
  ].join("\n");
}

export function buildSettlePreimage(r) {
  return [
    "compute-wager:v1:settle",
    String(r.wager_id),
    String(r.outcome),
    String(r.proof_url ?? ""),
  ].join("\n");
}

export function verifyEd25519(pubkeyHex, message, sigHex) {
  if (!/^[0-9a-f]{64}$/i.test(pubkeyHex) || !/^[0-9a-f]{128}$/i.test(sigHex)) {
    return false;
  }
  const key = crypto.createPublicKey({
    key: Buffer.concat([SPKI_ED25519_PREFIX, Buffer.from(pubkeyHex, "hex")]),
    format: "der",
    type: "spki",
  });
  return crypto.verify(null, Buffer.from(message, "utf8"), key, Buffer.from(sigHex, "hex"));
}

export function verifyReceipt(receipt, clearinghousePubkeyHex) {
  const oraclePreimage = buildSettlePreimage(receipt);
  const oracleValid = verifyEd25519(
    receipt.oracle_pubkey_hex || "",
    oraclePreimage,
    receipt.oracle_sig_hex || ""
  );
  const receiptPreimage = buildReceiptPreimage(receipt);
  const clearinghouseValid = verifyEd25519(
    clearinghousePubkeyHex || receipt.clearinghouse_pubkey_hex || "",
    receiptPreimage,
    receipt.clearinghouse_sig_hex || receipt.signature_hex || ""
  );
  return {
    ok: oracleValid && clearinghouseValid,
    oracle_sig_valid: oracleValid,
    clearinghouse_sig_valid: clearinghouseValid,
    wager_id: receipt.wager_id,
    outcome: receipt.outcome,
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const [, , filePath, chPub] = process.argv;
  if (!filePath) {
    console.error("Usage: node verify-receipt.mjs <receipt.json> [clearinghouse_pubkey_hex]");
    process.exit(1);
  }
  const receipt = JSON.parse(fs.readFileSync(filePath, "utf8"));
  const result = verifyReceipt(receipt, chPub);
  console.log(JSON.stringify(result, null, 2));
  process.exit(result.ok ? 0 : 1);
}
