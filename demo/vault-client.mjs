import {
  Networks,
  Operation,
  TransactionBuilder,
  authorizeEntry,
  xdr,
} from "@stellar/stellar-sdk";
import {
  Api,
  assembleTransaction,
  inspectDiagnosticEvents,
} from "@stellar/stellar-sdk/rpc";

export const ONE_XLM = 10_000_000n; // 7 decimals (stroops)

export const VAULT_ERRORS = {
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

export function buildVaultSignature(signerKp, payloadHash) {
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

export function safeInspectEvents(simResponse) {
  try {
    return inspectDiagnosticEvents(simResponse);
  } catch {
    return [];
  }
}

export function extractVaultError(diagEvents, vaultId) {
  for (const event of diagEvents) {
    if (event?.contractId !== vaultId) continue;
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

export async function invokeAsVault({
  server,
  feePayerKp,
  vaultId,
  label,
  contractId,
  fn,
  args,
  signerKp,
  expectFail = false,
  expectedErrorCode = null,
}) {
  console.log(`\n--- ${label} ---`);

  // 1. Recording mode: discover which auth entries the call needs.
  const recAccount = await server.getAccount(feePayerKp.publicKey());
  const baseTx = new TransactionBuilder(recAccount, {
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

  const validUntil = recSim.latestLedger + 120;
  const authEntries = await Promise.all(
    (recSim.result?.auth || []).map((entry) =>
      authorizeEntry(
        entry,
        async (_preimage, payloadHash) => ({
          signatureScVal: buildVaultSignature(signerKp, payloadHash),
        }),
        validUntil,
        Networks.TESTNET,
        vaultId
      )
    )
  );

  // 2. Fetch a fresh account before building authTx (build() mutates sequence).
  const authAccount = await server.getAccount(feePayerKp.publicKey());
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
      const vaultErr = extractVaultError(diag, vaultId);
      if (vaultErr) {
        console.log(
          `BLOCKED AS EXPECTED | VaultError #${vaultErr.code} (${vaultErr.name})`
        );
        if (expectedErrorCode !== null && vaultErr.code !== expectedErrorCode) {
          throw new Error(
            `Expected VaultError #${expectedErrorCode} (${VAULT_ERRORS[expectedErrorCode]}), got #${vaultErr.code} (${vaultErr.name})`
          );
        }
        return { blocked: true, error: enforceSim.error, vaultError: vaultErr };
      }
      if (expectedErrorCode !== null) {
        throw new Error(
          `Blocked, but could not decode expected VaultError #${expectedErrorCode}: ${enforceSim.error}`
        );
      }
      console.log(`BLOCKED AS EXPECTED | RPC: ${enforceSim.error}`);
      return { blocked: true, error: enforceSim.error, vaultError: null };
    }
    throw new Error(`Enforcing simulation failed: ${enforceSim.error}`);
  }

  if (expectFail) {
    throw new Error(`Expected "${label}" to be blocked, but it succeeded!`);
  }

  // 3. Assemble footprint/fees (sync standalone export in v17.5.0), sign, and send.
  const prepared = assembleTransaction(authTx, enforceSim).build();
  prepared.sign(feePayerKp);

  const sendRes = await server.sendTransaction(prepared);
  if (sendRes.status === "ERROR") {
    throw new Error(
      `sendTransaction ERROR: ${JSON.stringify(sendRes.errorResult)}`
    );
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