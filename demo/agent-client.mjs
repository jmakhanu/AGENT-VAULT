import "dotenv/config";
import { Address, Keypair, nativeToScVal } from "@stellar/stellar-sdk";
import { Server } from "@stellar/stellar-sdk/rpc";
import { invokeAsVault } from "./vault-client.mjs";

const API_URL = process.env.PAID_API_URL || "http://127.0.0.1:4020/api/data";
const RPC_URL = process.env.RPC_URL || "https://soroban-testnet.stellar.org";
const VAULT_ID = process.env.VAULT_ID;
const XLM_SAC = process.env.XLM_SAC;
const ATTACKER_ADDR = process.env.ATTACKER_ADDR;
const OWNER_SECRET = process.env.OWNER_SECRET;
const AGENT_SECRET = process.env.AGENT_SECRET;

if (!VAULT_ID || !XLM_SAC || !ATTACKER_ADDR || !OWNER_SECRET || !AGENT_SECRET) {
  console.error("Missing required values in .env — check .env.example");
  process.exit(1);
}

const ownerKp = Keypair.fromSecret(OWNER_SECRET);
const agentKp = Keypair.fromSecret(AGENT_SECRET);
const rpc = new Server(RPC_URL);

async function main() {
  console.log("AgentVault:", VAULT_ID);
  console.log("Target API:", API_URL);

  // 1. Call paid endpoint without payment -> expect HTTP 402 + invoice.
  console.log("\n--- 1. Agent requests protected API ---");
  const firstRes = await fetch(API_URL);
  if (firstRes.status !== 402) {
    throw new Error(`Expected 402 Payment Required, got ${firstRes.status}`);
  }
  const { invoice } = await firstRes.json();
  console.log(
    `Received HTTP 402 | Pay ${invoice.amountXlm} XLM (${invoice.amountStroops} stroops) -> ${invoice.recipient}`
  );

  // Client-side sanity checks before asking AgentVault to sign.
  if (invoice?.token !== XLM_SAC) {
    throw new Error(`Unexpected token in invoice: ${invoice?.token}`);
  }
  if (!/^\d+$/.test(invoice?.amountStroops || "")) {
    throw new Error(`Invalid invoice amount: ${invoice?.amountStroops}`);
  }
  if (typeof invoice?.recipient !== "string") {
    throw new Error("Invoice missing recipient address");
  }

  // 2. Pay invoice through AgentVault (signed by agent, gas paid by owner).
  const payRes = await invokeAsVault({
    server: rpc,
    feePayerKp: ownerKp,
    vaultId: VAULT_ID,
    label: "2. Agent pays 0.1 XLM invoice via AgentVault",
    contractId: invoice.token,
    fn: "transfer",
    args: [
      new Address(VAULT_ID).toScVal(),
      new Address(invoice.recipient).toScVal(),
      nativeToScVal(BigInt(invoice.amountStroops), { type: "i128" }),
    ],
    signerKp: agentKp,
  });

  // 3. Retry with on-chain payment proof -> expect HTTP 200.
  console.log("\n--- 3. Agent retries API with X-Payment-Tx ---");
  const paidRes = await fetch(API_URL, {
    headers: { "X-Payment-Tx": payRes.hash },
  });
  const paidBody = await paidRes.json();
  if (paidRes.status !== 200) {
    throw new Error(`Expected 200 OK, got ${paidRes.status}: ${JSON.stringify(paidBody)}`);
  }
  console.log("HTTP 200 UNLOCKED:", JSON.stringify(paidBody, null, 2));

  // 4. Replay attack: reuse the same tx hash -> expect HTTP 409.
  console.log("\n--- 4. Attack: Replay same X-Payment-Tx hash ---");
  const replayRes = await fetch(API_URL, {
    headers: { "X-Payment-Tx": payRes.hash },
  });
  if (replayRes.status !== 409) {
    throw new Error(`Expected 409 Conflict on replay, got ${replayRes.status}`);
  }
  console.log("REPLAY BLOCKED AS EXPECTED | HTTP 409 Conflict");

  // 5. Prompt-injection attack: redirect 0.1 XLM invoice to attacker -> VaultError #6.
  await invokeAsVault({
    server: rpc,
    feePayerKp: ownerKp,
    vaultId: VAULT_ID,
    label: "5. Attack: Prompt injection redirects 0.1 XLM to attacker",
    contractId: invoice.token,
    fn: "transfer",
    args: [
      new Address(VAULT_ID).toScVal(),
      new Address(ATTACKER_ADDR).toScVal(),
      nativeToScVal(BigInt(invoice.amountStroops), { type: "i128" }),
    ],
    signerKp: agentKp,
    expectFail: true,
    expectedErrorCode: 6,
  });

  console.log("\nAll HTTP 402 paid-API checks passed!");
}

main().catch((err) => {
  console.error("\nAgent client failed:", err);
  process.exit(1);
});