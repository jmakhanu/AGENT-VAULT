import "dotenv/config";
import {
  Address,
  Keypair,
  Networks,
  Operation,
  TransactionBuilder,
  authorizeEntry,
  nativeToScVal,
  xdr,
} from "@stellar/stellar-sdk";
import {
  Api,
  Server,
  assembleTransaction,
  inspectDiagnosticEvents,
} from "@stellar/stellar-sdk/rpc";

const RPC_URL = process.env.RPC_URL || "https://soroban-testnet.stellar.org";
const VAULT_ID = process.env.VAULT_ID;
const XLM_SAC = process.env.XLM_SAC;
const MERCHANT_ADDR = process.env.MERCHANT_ADDR;
const ATTACKER_ADDR = process.env.ATTACKER_ADDR;

const ownerKp = Keypair.fromSecret(process.env.OWNER_SECRET);
const agentKp = Keypair.fromSecret(process.env.AGENT_SECRET);
const server = new Server(RPC_URL);

const ONE_XLM = 10_000_000n; // 7 decimal places (stroops)

const VAULT_ERRORS = {
  1: "InvalidSignature",
  2: "UnknownSigner",
  3: "AgentPaused",
  4: "AgentExpired",
  5: "ForbiddenAction",
  6: "MerchantNotAllowed",
  7: "TokenNotAllowed",
  8: "InvalidAmount",
  9: "DailyLimitExceeded",
  10: "InvalidLimit",
};

function jsonSafe(value) {
  return JSON.stringify(
    value,
    (_key, v) => (typeof v === "bigint" ? v.toString() : v),
    2
  );
}

function safeInspectEvents(simResponse) {
  try {
    return inspectDiagnosticEvents(simResponse);
  } catch {
    return [];
  }
}

function extractVaultError(diagEvents) {
  for (const event of diagEvents) {
    if (event?.contractId !== VAULT_ID) continue;
    const errTopic = event?.topics?.[1];
    if (
      event?.topics?.[0] === "error" &&
      errTopic?.type === "contract" &&
      typeof errTopic?.code === "number"
    ) {
      const code = errTopic.code;
      return {
        code,
        name: VAULT_ERRORS[code] || "UnknownVaultError",
      };
    }
  }
  return null;
}

function buildVaultSignature(signerKp, payloadHash) {
  const sigBytes = signerKp.sign(Buffer.from(payloadHash));
  // soroban-sdk sorts #[contracttype] struct fields alphabetically:
  // "public_key" MUST come before "signature".
  return xdr.ScVal.scvMap([
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol("public_key"),
      val: xdr.ScVal.scvBytes(signerKp.rawPublicKey()),
    }),
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol("signature"),
      val: xdr.ScVal.scvBytes(sigBytes),
    }),
  ]);
}

async function invokeAsVault({
  label,
  contractId,
  fn,
  args,
  signerKp,
  expectFail = false,
  expectedErrorCode = null,
}) {
  console.log(`\n--- ${label} ---`);
  const sourceAccount = await server.getAccount(ownerKp.publicKey());

  // 1. Recording mode: RPC returns the exact auth entries needing approval.
  const baseTx = new TransactionBuilder(sourceAccount, {
    fee: "100000",
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(
      Operation.invokeContractFunction({
        contract: contractId,
        function: fn,
        args,
      })
    )
    .setTimeout(60)
    .build();

  const recSim = await server.simulateTransaction(baseTx);
  if (Api.isSimulationError(recSim)) {
    throw new Error(`Recording simulation failed: ${recSim.error}`);
  }

  const latestLedger = recSim.latestLedger;
  const validUntil = latestLedger + 120; // ~10 minutes validity
  const authEntries = await Promise.all(
    (recSim.result?.auth || []).map((entry) =>
      authorizeEntry(
        entry,
        async (_preimage, payloadHash) => ({
          signatureScVal: buildVaultSignature(signerKp, payloadHash),
        }),
        validUntil,
        Networks.TESTNET,
        VAULT_ID
      )
    )
  );

  // 2. Attach signed custom auth entries and re-simulate in enforcing mode.
  const authAccount = await server.getAccount(ownerKp.publicKey());
  const authTx = new TransactionBuilder(authAccount, {
    fee: "100000",
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(
      Operation.invokeContractFunction({
        contract: contractId,
        function: fn,
        args,
        auth: authEntries,
      })
    )
    .setTimeout(60)
    .build();

  const enforceSim = await server.simulateTransaction(authTx);
  if (Api.isSimulationError(enforceSim)) {
    if (expectFail) {
      const diag = safeInspectEvents(enforceSim);
      const vaultErr = extractVaultError(diag);

      if (vaultErr) {
        console.log(
          `BLOCKED AS EXPECTED | VaultError #${vaultErr.code} (${vaultErr.name}) [RPC: ${enforceSim.error}]`
        );
        if (expectedErrorCode !== null && vaultErr.code !== expectedErrorCode) {
          throw new Error(
            `Expected VaultError #${expectedErrorCode} (${VAULT_ERRORS[expectedErrorCode]}), got #${vaultErr.code} (${vaultErr.name})`
          );
        }
        return { blocked: true, error: enforceSim.error, vaultError: vaultErr };
      }

      console.log(`BLOCKED AS EXPECTED [RPC: ${enforceSim.error}]`);
      console.log("Diagnostic events:", jsonSafe(diag));
      return { blocked: true, error: enforceSim.error, vaultError: null };
    }
    throw new Error(`Enforcing simulation failed: ${enforceSim.error}`);
  }

  if (expectFail) {
    throw new Error(`Expected ${label} to be blocked, but it succeeded!`);
  }

  // 3. Assemble fees/footprint, sign outer fee-payer envelope, submit, and poll.
  const prepared = assembleTransaction(authTx, enforceSim).build();
  prepared.sign(ownerKp);

  const sendRes = await server.sendTransaction(prepared);
  if (sendRes.status === "ERROR") {
    throw new Error(`sendTransaction ERROR: ${JSON.stringify(sendRes.errorResult)}`);
  }

  let txRes = await server.getTransaction(sendRes.hash);
  while (txRes.status === Api.GetTransactionStatus.NOT_FOUND) {
    await new Promise((r) => setTimeout(r, 1500));
    txRes = await server.getTransaction(sendRes.hash);
  }

  if (txRes.status !== Api.GetTransactionStatus.SUCCESS) {
    throw new Error(`Transaction FAILED (${sendRes.hash}): ${txRes.status}`);
  }

  console.log(`SUCCESS | tx hash: ${sendRes.hash}`);
  return { blocked: false, hash: sendRes.hash };
}

async function main() {
  if (!VAULT_ID || !XLM_SAC || !MERCHANT_ADDR || !ATTACKER_ADDR) {
    throw new Error("Missing required values in .env — check .env.example");
  }

  console.log("AgentVault:", VAULT_ID);

  // 1. Owner configures a 10 XLM/day cap (expires_at = 0 -> no expiry)
  await invokeAsVault({
    label: "1a. Owner sets 10 XLM daily limit",
    contractId: VAULT_ID,
    fn: "set_policy",
    args: [
      new Address(XLM_SAC).toScVal(),
      nativeToScVal(10n * ONE_XLM, { type: "i128" }),
      nativeToScVal(0n, { type: "u64" }),
    ],
    signerKp: ownerKp,
  });

  // 1b. Owner approves merchant-dev on-chain
  await invokeAsVault({
    label: "1b. Owner approves merchant-dev",
    contractId: VAULT_ID,
    fn: "set_merchant",
    args: [
      new Address(MERCHANT_ADDR).toScVal(),
      nativeToScVal(true, { type: "bool" }),
    ],
    signerKp: ownerKp,
  });

  // 2. Agent sends 3 XLM to approved merchant-dev -> SUCCEEDS
  await invokeAsVault({
    label: "2. Agent pays approved merchant (3 XLM)",
    contractId: XLM_SAC,
    fn: "transfer",
    args: [
      new Address(VAULT_ID).toScVal(),
      new Address(MERCHANT_ADDR).toScVal(),
      nativeToScVal(3n * ONE_XLM, { type: "i128" }),
    ],
    signerKp: agentKp,
  });

  // 3. Agent tries to pay unapproved attacker-dev (1 XLM) -> Error #6
  await invokeAsVault({
    label: "3. Attack: Agent pays unapproved attacker (1 XLM)",
    contractId: XLM_SAC,
    fn: "transfer",
    args: [
      new Address(VAULT_ID).toScVal(),
      new Address(ATTACKER_ADDR).toScVal(),
      nativeToScVal(1n * ONE_XLM, { type: "i128" }),
    ],
    signerKp: agentKp,
    expectFail: true,
    expectedErrorCode: 6,
  });

  // 4. Agent tries to pay 8 XLM more (3 + 8 = 11 > 10 XLM cap) -> Error #9
  await invokeAsVault({
    label: "4. Attack: Agent exceeds 10 XLM daily cap (8 XLM)",
    contractId: XLM_SAC,
    fn: "transfer",
    args: [
      new Address(VAULT_ID).toScVal(),
      new Address(MERCHANT_ADDR).toScVal(),
      nativeToScVal(8n * ONE_XLM, { type: "i128" }),
    ],
    signerKp: agentKp,
    expectFail: true,
    expectedErrorCode: 9,
  });

  // 5. Agent tries to raise its own spending cap -> Error #5
  await invokeAsVault({
    label: "5. Attack: Agent calls set_policy to raise its cap",
    contractId: VAULT_ID,
    fn: "set_policy",
    args: [
      new Address(XLM_SAC).toScVal(),
      nativeToScVal(1_000n * ONE_XLM, { type: "i128" }),
      nativeToScVal(0n, { type: "u64" }),
    ],
    signerKp: agentKp,
    expectFail: true,
    expectedErrorCode: 5,
  });

  console.log("\nAll 5 live Testnet checks passed!");
}

main().catch((err) => {
  console.error("\nDemo failed:", err);
  process.exit(1);
});
