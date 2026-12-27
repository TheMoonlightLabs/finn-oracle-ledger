import crypto from "node:crypto";

const SPKI_ED25519_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function verifyEd25519(pubkeyHex, message, sigHex) {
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

export default function (pi) {
  pi.registerTool({
    name: "verify_wager_receipt",
    label: "Verify Compute-Wager Receipt",
    description:
      "Fetch a compute-wager settlement receipt by wager_id and cryptographically verify both the 3rd-party oracle Ed25519 signature and the clearinghouse Ed25519 signature.",
    parameters: {
      type: "object",
      properties: {
        wager_id: {
          type: "string",
          description: "Compute-wager ID (e.g. wgr_43cb4037a715)",
        },
        base_url: {
          type: "string",
          description: "Optional compute-wager base URL (default http://compute-wager:8080)",
        },
      },
      required: ["wager_id"],
    },
    async execute(_toolCallId, params) {
      const base = (params.base_url || process.env.COMPUTE_WAGER_URL || "http://compute-wager:8080").replace(/\/$/, "");
      const id = String(params.wager_id || "").trim();
      if (!/^wgr_[a-zA-Z0-9_-]+$/.test(id)) {
        return {
          content: [{ type: "text", text: JSON.stringify({ ok: false, error: "Invalid wager_id format" }) }],
        };
      }
      const [metaRes, recRes] = await Promise.all([
        fetch(`${base}/api/meta`),
        fetch(`${base}/api/wagers/${id}/receipt`),
      ]);
      if (!recRes.ok) {
        return {
          content: [{ type: "text", text: JSON.stringify({ ok: false, status: recRes.status, error: "Receipt not found" }) }],
        };
      }
      const meta = metaRes.ok ? await metaRes.json() : {};
      const r = await recRes.json();
      const settlePre = ["compute-wager:v1:settle", String(r.wager_id), String(r.outcome), String(r.proof_url ?? "")].join("\n");
      const receiptPre = [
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

      const oracleValid = verifyEd25519(r.oracle_pubkey_hex || "", settlePre, r.oracle_sig_hex || "");
      const chPub = meta.clearinghouse_pubkey_hex || r.clearinghouse_pubkey_hex || "";
      const chValid = verifyEd25519(chPub, receiptPre, r.clearinghouse_sig_hex || r.signature_hex || "");

      const out = {
        ok: oracleValid && chValid,
        wager_id: r.wager_id,
        contract_kind: r.contract_kind,
        outcome: r.outcome,
        stake_usd: r.stake_usd,
        oracle_pubkey_hex: r.oracle_pubkey_hex,
        oracle_sig_valid: oracleValid,
        clearinghouse_sig_valid: chValid,
        proof_url: r.proof_url,
        settled_at: r.settled_at,
      };
      return { content: [{ type: "text", text: JSON.stringify(out, null, 2) }], details: out };
    },
  });
}
