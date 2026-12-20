# AgentVault — On-Chain Spending Guard for AI Agents on Stellar

**AgentVault** is a custom Soroban smart-account wallet written in Rust (`no_std`, Protocol 30) that lets an AI agent pay approved services autonomously while enforcing hard limits directly inside Stellar's native `__check_auth` hook.

Built by **Idriss Makhanu** for **Stellar Hacks: Full Orbit** (December 14–29, 2026).

## Verified Testnet Deployment

- **Network:** Stellar Testnet (Protocol 30)
- **AgentVault Contract ID:** `CAPOBLPEWCEZTAH3POYBDB5F3UJM5MY437ESACURHT5ZCWPQS2ZDC5LR`
- **Explorer:** https://stellar.expert/explorer/testnet/contract/CAPOBLPEWCEZTAH3POYBDB5F3UJM5MY437ESACURHT5ZCWPQS2ZDC5LR
- **Native XLM SAC:** `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`

### Verified Live Demo Run

| Step | Result | Details / Tx Hash |
| :--- | :--- | :--- |
| 1a. Owner sets 10 XLM daily limit (`set_policy`) | SUCCESS | `876d64dd1afbc2732f93b76b9ec32e1f029f54629845382deac1838ddfa72577` |
| 1b. Owner approves `merchant-dev` (`set_merchant`) | SUCCESS | `f76db827105c164d2305719eb3f103a997cf7d98de95cbc9cac72b2bb31d1204` |
| 2. Agent pays approved merchant 3 XLM (`transfer`) | SUCCESS | `b10d5aeed77bc2376fd7725982cad2aa075f636c385fbcac6eb1ec22b1ed1461` |
| 3. Attack: Agent pays unapproved attacker (1 XLM) | BLOCKED | `VaultError #6 (MerchantNotAllowed)` |
| 4. Attack: Agent exceeds 10 XLM daily cap (8 XLM) | BLOCKED | `VaultError #9 (DailyLimitExceeded)` |
| 5. Attack: Agent calls `set_policy` to raise cap | BLOCKED | `VaultError #5 (ForbiddenAction)` |
### Verified HTTP 402 Paid-API Flow

| Step | Result | Details |
| :--- | :--- | :--- |
| 1. Unpaid `GET /api/data` | `HTTP 402` | Invoice for `0.1 XLM` (`1000000` stroops) |
| 2. Agent pays via `AgentVault` | `SUCCESS` | `864358bab160fbe20375a4e7bcdc4068817ccfe4f1912f9d078fb2e4f3ed7cc5` (ledger `6353226`) |
| 3. Retry with `X-Payment-Tx` | `HTTP 200` | Merchant verifies SEP-41 `transfer` event via RPC and unlocks data |
| 4. Replay attack (same tx hash) | `HTTP 409` | Blocked by replay protection |
| 5. Prompt-injection redirect (`0.1 XLM` → attacker) | `BLOCKED` | `VaultError #6 (MerchantNotAllowed)` |

## Architecture

Every transaction spending from `AgentVault` passes through Soroban's native `__check_auth` hook before a single stroop can move:

```text
                    +-----------------------------+
                    |   Stellar Tx + Auth Entry   |
                    |   (fee-payer: owner-dev)    |
                    +--------------+--------------+
                                   |
                                   v
                    +-----------------------------+
                    |  AgentVault::__check_auth() |
                    |  Soroban Protocol 30 (Wasm) |
                    +--------------+--------------+
                                   |
                   1. ed25519_verify (forged -> trap)
                                   |
            +----------------------+----------------------+
            |                      |                      |
            v                      v                      v
     [Owner pubkey]          [Unknown key]         [Agent pubkey]
            |                      |                      |
            v                      v                      v
   +-----------------+   +------------------+   +---------------------+
   |     ALLOWED     |   |     REJECTED     |   |   Policy Firewall   |
   | set_policy      |   |  VaultError #2   |   |---------------------|
   | set_merchant    |   |  UnknownSigner   |   | • Contract transfer |
   | set_paused      |   +------------------+   |   & from=vault (#5) |
   | set_agent       |                          | • Token policy (#7) |
   +-----------------+                          | • Not paused   (#3) |
                                                | • Not expired  (#4) |
                                                | • Merchant OK  (#6) |
                                                | • Amount > 0   (#8) |
                                                | • UTC daily cap     |
                                                |   checked_add  (#9) |
                                                +----------+----------+
                                                           |
                                              +------------+------------+
                                              |                         |
                                              v                         v
                                        [Rule fails]              [Checks pass]
                                      VaultError #3-#9         Update SpendWindow
                                      Atomic rollback          Authorize transfer
```

*Note: If a single transaction batches multiple transfers, `SpendWindow` updates inside the auth-context loop so split transfers cannot bypass `daily_limit`, and any failure rolls back the entire call atomically.*
## Why This Exists

Giving an AI agent a normal wallet private key means a prompt injection, retry loop, or code bug can drain the entire balance. AgentVault separates the **Owner** key from the **Agent** key and enforces every rule on-chain:

- **Role separation:** Only the Owner can call `set_policy`, `set_merchant`, `set_paused`, or `set_agent` (key rotation).
- **Per-token daily spending cap:** Tracks spending per UTC ledger day (`timestamp / 86_400`) with `checked_add`, resetting automatically every 24 hours with zero cron jobs.
- **On-chain merchant allowlist:** Parses `transfer(from, to, amount)` inside `__check_auth` and blocks unapproved recipients.
- **Action firewall:** Blocks `approve`, `transfer_from`, zero/negative amounts, unconfigured tokens, wrong `from` addresses, and non-contract auth contexts (such as contract deployments).
- **Batch-split & rollback safety:** Updates `SpendWindow` inside the auth-context loop so splitting a large payment across one batch still trips the cap, while failed transactions roll back atomically.
- **Emergency pause & session expiry:** Instant per-token freeze (`set_paused`) and optional `expires_at` timestamp.

### Custom `VaultError` Codes

| Code | Name | Trigger |
| :---: | :--- | :--- |
| `1` | `InvalidSignature` | Reserved |
| `2` | `UnknownSigner` | Public key matches neither Owner nor Agent |
| `3` | `AgentPaused` | Token policy is paused by Owner |
| `4` | `AgentExpired` | Current ledger timestamp exceeds `expires_at` |
| `5` | `ForbiddenAction` | Non-`transfer` call, wrong arg shape/`from`, or non-contract context |
| `6` | `MerchantNotAllowed` | Recipient `to` is not on the Owner's allowlist |
| `7` | `TokenNotAllowed` | Token contract has no configured policy |
| `8` | `InvalidAmount` | Zero, negative, or non-`i128` amount |
| `9` | `DailyLimitExceeded` | Spend would exceed `daily_limit` (or overflow `i128`) |
| `10` | `InvalidLimit` | Attempted to set `daily_limit <= 0` |

## Current Status (Honest Scope)

**Finished and verified:**
- Custom Rust/Soroban `AgentVault` contract (`contracts/agent-vault/src/lib.rs`)
- 9 passing unit tests (`contracts/agent-vault/src/test.rs`) covering allowed spends, blocked merchants, `approve`/self-upgrade rejection, batched overspend rollback, UTC day resets, pause/expiry, negative amounts, wrong tokens, unknown signers, and forged Ed25519 signatures
- Live Stellar Testnet deployment (`CAPOBLPEWCEZTAH3POYBDB5F3UJM5MY437ESACURHT5ZCWPQS2ZDC5LR`)
- End-to-end Node.js demo (`demo/run-demo.mjs`) using `@stellar/stellar-sdk` `17.5.0` that signs custom `SorobanAuthorizationEntry` payloads via `authorizeEntry`, executes allowed payments, and decodes exact `VaultError` codes (`#5`, `#6`, `#9`) from structured `inspectDiagnosticEvents` output
- Local HTTP `402 Payment Required` paid-API demo (`demo/paid-api.mjs` + `demo/agent-client.mjs` using shared `demo/vault-client.mjs`) verifying SEP-41 `transfer` events on Testnet RPC, blocking tx replay (`409`), and stopping prompt-injection redirects (`VaultError #6`)

**Not yet built / limitations:**
- Testnet only (not audited for Mainnet funds).
- Replay protection in `demo/paid-api.mjs` uses an in-memory `Set` (resets on restart; production should persist redeemed hashes and bind payments to fresh invoice nonces/expiries).
- No web dashboard yet (CLI/HTTP demo only).

## How to Run

### Prerequisites
- Rust (`1.84+`) with `wasm32v1-none` target (`rustup target add wasm32v1-none`)
- Stellar CLI `30.1.0+`
- Node.js (ES modules)

### 1. Run the Rust Unit Tests (no network or keys needed)
```bash
cargo test -p agent-vault
```

### 4. Run the HTTP 402 Paid-API Demo

Open two terminals in the repo root (uses the same `.env` as `npm run demo`; `paid-api.mjs` only reads public `XLM_SAC` and `MERCHANT_ADDR`):

```bash
# Terminal 1 — merchant server ([http://127.0.0.1:4020/api/data](http://127.0.0.1:4020/api/data), 0.1 XLM)
npm run api
```

```bash
# Terminal 2 — AI agent client
npm run agent
```

## License

Released under the [MIT License](LICENSE).