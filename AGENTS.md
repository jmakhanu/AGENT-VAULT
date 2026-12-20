# Agent Instructions — AgentVault

This repo holds **AgentVault**, a custom Soroban smart-account wallet (Rust, Protocol 30) plus a live Stellar Testnet Node.js demo.

## Layout

- `Cargo.toml` — Rust workspace root; contract crates inherit `soroban-sdk` from here
- `contracts/agent-vault/src/lib.rs` — `#![no_std]` smart account implementing `__check_auth`
- `contracts/agent-vault/src/test.rs` — 9 host-side unit tests (`ed25519-dalek = "2"` dev-dependency)
- `demo/run-demo.mjs` — End-to-end Testnet demo (`npm run demo`, ES module)
- `demo/vault-client.mjs` — Shared Testnet signing and `VaultError` decoding helper (`invokeAsVault`)
- `demo/paid-api.mjs` — Local HTTP `402` merchant server verifying SEP-41 `transfer` events via RPC (`npm run api`)
- `demo/agent-client.mjs` — AI agent client running `402` → pay → `200` → replay `409` → prompt-injection `#6` (`npm run agent`)
- `.env.example` — Environment template (never commit or read real secrets from `.env`)

## Commands

- **Build Wasm:** `stellar contract build` (outputs `target/wasm32v1-none/release/agent_vault.wasm`). Do **not** substitute `cargo build --target wasm32v1-none`; `stellar contract build` applies the flags and metadata Soroban expects. Requires Rust 1.84+ and `wasm32v1-none` target.
- **Unit tests:** `cargo test -p agent-vault` (runs locally with no network or keys).
- **Live Testnet demo:** `npm run demo` (each run spends 3 XLM from the 10 XLM UTC daily cap on the deployed Testnet vault).
- **HTTP `402` demo:** `npm run api` in one terminal, `npm run agent` in another (spends `0.1 XLM` per run).

## Contract & SDK Gotchas

- **Alphabetical `Signature` struct encoding:** `soroban-sdk` serializes `#[contracttype]` maps alphabetically, so `public_key` must appear before `signature` in `ScVal.scvMap`.
- **Batch-split safety:** Keep `SpendWindow` updates inside the auth-context loop in `__check_auth` so batched transfers cannot bypass `daily_limit` (failures roll back atomically).
- **`@stellar/stellar-sdk` `17.5.0` APIs:**
  - `SorobanAuthorizationEntry` uses plain properties (`credentials`, `rootInvocation`), not legacy `.credentials()` methods; use `authorizeEntry(...)` (async, returns `{ signatureScVal }`).
  - `assembleTransaction(tx, sim)` is a standalone synchronous export from `@stellar/stellar-sdk/rpc`, not a method on `Server`.
  - `inspectDiagnosticEvents` returns structured error topics (`topics[0] === "error"`, `topics[1].type === "contract"`, numeric `code`); filter by `event.contractId === VAULT_ID` to avoid confusing `sceAuth` (`code: 6`) with `VaultError`.
  - `TransactionBuilder.build()` mutates the passed `Account` sequence number in place; fetch a fresh `server.getAccount()` before building `authTx` after recording simulation to prevent `tx_bad_seq`.

## Security Rules

- Never print, log, stage, or commit `.env` or any 56-character Stellar secret key (`S...`).
- Keep `VaultError` codes (`1`–`10`) in `demo/run-demo.mjs` (`VAULT_ERRORS`) in sync with `contracts/agent-vault/src/lib.rs`.
