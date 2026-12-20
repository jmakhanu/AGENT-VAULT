#![no_std]

use soroban_sdk::{
    auth::{Context, ContractContext, CustomAccountInterface},
    contract, contracterror, contractimpl, contracttype,
    crypto::Hash,
    panic_with_error, symbol_short, Address, BytesN, Env, Symbol, TryFromVal, Vec,
};

const DAY_IN_SECONDS: u64 = 86_400;
const DAY_IN_LEDGERS: u32 = 17_280;
const BUMP_THRESHOLD: u32 = 7 * DAY_IN_LEDGERS;
const BUMP_AMOUNT: u32 = 30 * DAY_IN_LEDGERS;
const TRANSFER_FN: Symbol = symbol_short!("transfer");
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum VaultError {
    InvalidSignature = 1,
    UnknownSigner = 2,
    AgentPaused = 3,
    AgentExpired = 4,
    ForbiddenAction = 5,
    MerchantNotAllowed = 6,
    TokenNotAllowed = 7,
    InvalidAmount = 8,
    DailyLimitExceeded = 9,
    InvalidLimit = 10,
}

#[contracttype]
#[derive(Clone)]
pub struct Signature {
    pub public_key: BytesN<32>,
    pub signature: BytesN<64>,
}

#[contracttype]
#[derive(Clone)]
pub struct AgentPolicy {
    pub daily_limit: i128,
    pub expires_at: u64,
    pub paused: bool,
}

#[contracttype]
#[derive(Clone)]
pub struct SpendWindow {
    pub day: u64,
    pub spent: i128,
}

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Owner,
    Agent,
    Policy(Address),
    Spend(Address),
    AllowedMerchant(Address),
}

#[contract]
pub struct AgentVault;

#[contractimpl]
impl AgentVault {
    pub fn __constructor(env: Env, owner: BytesN<32>, agent: BytesN<32>) {
        env.storage().instance().set(&DataKey::Owner, &owner);
        env.storage().instance().set(&DataKey::Agent, &agent);
        env.storage()
            .instance()
            .extend_ttl(BUMP_THRESHOLD, BUMP_AMOUNT);
    }

    pub fn set_policy(env: Env, token: Address, daily_limit: i128, expires_at: u64) {
        env.current_contract_address().require_auth();
        if daily_limit <= 0 {
            panic_with_error!(&env, VaultError::InvalidLimit);
        }

        let key = DataKey::Policy(token);
        let policy = AgentPolicy {
            daily_limit,
            expires_at,
            paused: false,
        };
        env.storage().persistent().set(&key, &policy);
        env.storage()
            .persistent()
            .extend_ttl(&key, BUMP_THRESHOLD, BUMP_AMOUNT);
        env.storage()
            .instance()
            .extend_ttl(BUMP_THRESHOLD, BUMP_AMOUNT);
    }

    pub fn set_merchant(env: Env, merchant: Address, allowed: bool) {
        env.current_contract_address().require_auth();
        let key = DataKey::AllowedMerchant(merchant);
        if allowed {
            env.storage().persistent().set(&key, &true);
            env.storage()
                .persistent()
                .extend_ttl(&key, BUMP_THRESHOLD, BUMP_AMOUNT);
        } else {
            env.storage().persistent().remove(&key);
        }
        env.storage()
            .instance()
            .extend_ttl(BUMP_THRESHOLD, BUMP_AMOUNT);
    }

    pub fn set_paused(env: Env, token: Address, paused: bool) {
        env.current_contract_address().require_auth();
        let key = DataKey::Policy(token);
        let mut policy: AgentPolicy = env
            .storage()
            .persistent()
            .get(&key)
            .unwrap_or_else(|| panic_with_error!(&env, VaultError::TokenNotAllowed));
        policy.paused = paused;
        env.storage().persistent().set(&key, &policy);
        env.storage()
            .persistent()
            .extend_ttl(&key, BUMP_THRESHOLD, BUMP_AMOUNT);
        env.storage()
            .instance()
            .extend_ttl(BUMP_THRESHOLD, BUMP_AMOUNT);
    }

    pub fn set_agent(env: Env, new_agent: BytesN<32>) {
        env.current_contract_address().require_auth();
        env.storage().instance().set(&DataKey::Agent, &new_agent);
        env.storage()
            .instance()
            .extend_ttl(BUMP_THRESHOLD, BUMP_AMOUNT);
    }

    pub fn get_policy(env: Env, token: Address) -> Option<AgentPolicy> {
        env.storage().persistent().get(&DataKey::Policy(token))
    }

    pub fn get_spent_today(env: Env, token: Address) -> i128 {
        let today = env.ledger().timestamp() / DAY_IN_SECONDS;
        match env.storage().persistent().get::<DataKey, SpendWindow>(&DataKey::Spend(token)) {
            Some(window) if window.day == today => window.spent,
            _ => 0,
        }
    }

    pub fn is_merchant_allowed(env: Env, merchant: Address) -> bool {
        env.storage()
            .persistent()
            .get(&DataKey::AllowedMerchant(merchant))
            .unwrap_or(false)
    }

    pub fn get_owner(env: Env) -> Option<BytesN<32>> {
        env.storage().instance().get(&DataKey::Owner)
    }

    pub fn get_agent(env: Env) -> Option<BytesN<32>> {
        env.storage().instance().get(&DataKey::Agent)
    }
}

#[contractimpl]
impl CustomAccountInterface for AgentVault {
    type Signature = Signature;
    type Error = VaultError;

    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signature: Self::Signature,
        auth_contexts: Vec<Context>,
    ) -> Result<(), Self::Error> {
        let owner: BytesN<32> = env
            .storage()
            .instance()
            .get(&DataKey::Owner)
            .ok_or(VaultError::UnknownSigner)?;
        let is_owner = signature.public_key == owner;

        if !is_owner {
            let agent: BytesN<32> = env
                .storage()
                .instance()
                .get(&DataKey::Agent)
                .ok_or(VaultError::UnknownSigner)?;
            if signature.public_key != agent {
                return Err(VaultError::UnknownSigner);
            }
        }

        env.crypto().ed25519_verify(
            &signature.public_key,
            &signature_payload.into(),
            &signature.signature,
        );

        if is_owner {
            return Ok(());
        }

        let now = env.ledger().timestamp();
        for ctx in auth_contexts.iter() {
            match ctx {
                Context::Contract(contract_ctx) => {
                    authorize_agent_context(&env, contract_ctx, now)?;
                }
                _ => return Err(VaultError::ForbiddenAction),
            }
        }

        Ok(())
    }
}

fn authorize_agent_context(
    env: &Env,
    ctx: ContractContext,
    now: u64,
) -> Result<(), VaultError> {
    if ctx.fn_name != TRANSFER_FN {
        return Err(VaultError::ForbiddenAction);
    }
    if ctx.args.len() != 3 {
        return Err(VaultError::ForbiddenAction);
    }

    let from_val = ctx.args.get(0).ok_or(VaultError::ForbiddenAction)?;
    let to_val = ctx.args.get(1).ok_or(VaultError::ForbiddenAction)?;
    let amount_val = ctx.args.get(2).ok_or(VaultError::ForbiddenAction)?;

    let from =
        Address::try_from_val(env, &from_val).map_err(|_| VaultError::ForbiddenAction)?;
    let to = Address::try_from_val(env, &to_val).map_err(|_| VaultError::ForbiddenAction)?;
    let amount =
        i128::try_from_val(env, &amount_val).map_err(|_| VaultError::InvalidAmount)?;

    if from != env.current_contract_address() {
        return Err(VaultError::ForbiddenAction);
    }
    if amount <= 0 {
        return Err(VaultError::InvalidAmount);
    }

    let merchant_key = DataKey::AllowedMerchant(to);
    let allowed: bool = env
        .storage()
        .persistent()
        .get(&merchant_key)
        .unwrap_or(false);
    if !allowed {
        return Err(VaultError::MerchantNotAllowed);
    }

    let token = ctx.contract;
    let policy_key = DataKey::Policy(token.clone());
    let policy: AgentPolicy = env
        .storage()
        .persistent()
        .get(&policy_key)
        .ok_or(VaultError::TokenNotAllowed)?;

    if policy.paused {
        return Err(VaultError::AgentPaused);
    }
    if policy.expires_at != 0 && now > policy.expires_at {
        return Err(VaultError::AgentExpired);
    }

    let today = now / DAY_IN_SECONDS;
    let spend_key = DataKey::Spend(token);
    let mut window: SpendWindow = env
        .storage()
        .persistent()
        .get(&spend_key)
        .unwrap_or(SpendWindow {
            day: today,
            spent: 0,
        });

    if window.day != today {
        window.day = today;
        window.spent = 0;
    }

    let new_spent = window
        .spent
        .checked_add(amount)
        .ok_or(VaultError::DailyLimitExceeded)?;

    if new_spent > policy.daily_limit {
        return Err(VaultError::DailyLimitExceeded);
    }

    window.spent = new_spent;
    env.storage().persistent().set(&spend_key, &window);
    env.storage()
        .persistent()
        .extend_ttl(&spend_key, BUMP_THRESHOLD, BUMP_AMOUNT);
    env.storage()
        .persistent()
        .extend_ttl(&policy_key, BUMP_THRESHOLD, BUMP_AMOUNT);
    env.storage()
        .persistent()
        .extend_ttl(&merchant_key, BUMP_THRESHOLD, BUMP_AMOUNT);

    Ok(())
}

#[cfg(test)]
mod test;