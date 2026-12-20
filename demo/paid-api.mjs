import "dotenv/config";
import http from "node:http";
import {
  Api,
  Server,
  inspectDiagnosticEvents,
} from "@stellar/stellar-sdk/rpc";

const PORT = Number(process.env.PAID_API_PORT || 4020);
const HOST = "127.0.0.1";
const RPC_URL = process.env.RPC_URL || "https://soroban-testnet.stellar.org";
const XLM_SAC = process.env.XLM_SAC;
const MERCHANT_ADDR = process.env.MERCHANT_ADDR;
const PRICE_STROOPS = 1_000_000n; // 0.1 XLM

if (!XLM_SAC || !MERCHANT_ADDR) {
  console.error("Missing XLM_SAC or MERCHANT_ADDR in .env");
  process.exit(1);
}

const rpc = new Server(RPC_URL);
const usedTxHashes = new Set();

function sendJson(res, status, body) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(body, null, 2));
}

function parseStroops(data) {
  if (typeof data === "bigint") return data;
  if (typeof data === "number" && Number.isInteger(data) && data >= 0) {
    return BigInt(data);
  }
  if (typeof data === "string" && /^\d+$/.test(data)) {
    return BigInt(data);
  }
  return null;
}

function findMatchingTransfer(tx) {
  const events = inspectDiagnosticEvents(tx);
  for (const event of events) {
    if (event?.type !== "contract") continue;
    if (event?.inSuccessfulContractCall !== true) continue;
    if (event?.contractId !== XLM_SAC) continue;
    if (!Array.isArray(event?.topics) || event.topics.length < 3) continue;
    if (event.topics[0] !== "transfer") continue;
    if (event.topics[2] !== MERCHANT_ADDR) continue;

    const amount = parseStroops(event.data);
    if (amount !== null && amount >= PRICE_STROOPS) {
      return {
        from: event.topics[1],
        to: event.topics[2],
        amountStroops: amount.toString(),
      };
    }
  }
  return null;
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url || "/", `http://${HOST}:${PORT}`);

    if (req.method === "GET" && url.pathname === "/health") {
      return sendJson(res, 200, { ok: true });
    }

    if (req.method !== "GET" || url.pathname !== "/api/data") {
      return sendJson(res, 404, { error: "Not found" });
    }

    const rawHeader = req.headers["x-payment-tx"];
    const headerVal = Array.isArray(rawHeader) ? rawHeader[0] : rawHeader;

    if (!headerVal) {
      console.log("[402] Unpaid request — sending XLM invoice");
      return sendJson(res, 402, {
        error: "Payment Required",
        invoice: {
          network: "testnet",
          token: XLM_SAC,
          recipient: MERCHANT_ADDR,
          amountStroops: PRICE_STROOPS.toString(),
          amountXlm: "0.1",
        },
      });
    }

    const txHash = headerVal.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(txHash)) {
      return sendJson(res, 400, { error: "Invalid X-Payment-Tx hash format" });
    }

    if (usedTxHashes.has(txHash)) {
      console.log(`[409] Replay blocked for tx ${txHash.slice(0, 12)}...`);
      return sendJson(res, 409, {
        error: "Payment tx hash already redeemed (replay blocked)",
      });
    }

    const tx = await rpc.getTransaction(txHash);
    if (tx.status !== Api.GetTransactionStatus.SUCCESS) {
      return sendJson(res, 402, {
        error: `Transaction not confirmed (${tx.status})`,
      });
    }

    const transfer = findMatchingTransfer(tx);
    if (!transfer) {
      return sendJson(res, 402, {
        error: "No matching XLM transfer event to merchant found",
      });
    }

    // Re-check after await to prevent concurrent double-spend races.
    if (usedTxHashes.has(txHash)) {
      return sendJson(res, 409, {
        error: "Payment tx hash already redeemed (replay blocked)",
      });
    }
    usedTxHashes.add(txHash);

    console.log(
      `[200] Verified ${transfer.amountStroops} stroops from ${transfer.from} (ledger ${tx.ledger})`
    );

    return sendJson(res, 200, {
      message: "Paid data unlocked via AgentVault",
      payment: {
        txHash,
        ledger: tx.ledger,
        from: transfer.from,
        to: transfer.to,
        amountStroops: transfer.amountStroops,
      },
      data: {
        signal: "ALL_CLEAR",
        generatedAt: new Date().toISOString(),
      },
    });
  } catch (err) {
    console.error("Server error:", err);
    if (!res.headersSent) {
      sendJson(res, 502, { error: "RPC verification failed", detail: err.message });
    }
  }
});

server.listen(PORT, HOST, () => {
  console.log(`Paid API listening on http://${HOST}:${PORT}/api/data`);
  console.log(`Price: 0.1 XLM (${PRICE_STROOPS} stroops) -> ${MERCHANT_ADDR}`);
});