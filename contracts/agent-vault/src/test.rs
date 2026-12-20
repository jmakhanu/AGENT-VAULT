#![cfg(test)]

use super::*;
use ed25519_dalek::{Signer, SigningKey};
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    vec, IntoVal, Val,
};

const START_TIME: u64 = 10 * DAY_IN_SECONDS;
const DAILY_CAP: i128 = 1_000_000_000; // 100 tokens (7 decimals)

struct Keypair {
    sk: SigningKey,
    pk: BytesN<32>,
}

struct Fixture {
    env: Env,
    vault_id: Address,
    owner: Keypair,
    agent: Keypair,
    token: Address,
    merchant: Address,
    attacker: Address,
    payload: BytesN<32>,
}

fn key_from_seed(env: &Env, seed: u8) -> Keypair {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let pk = BytesN::from_array(env, &sk.verifying_key().to_bytes());
    Keypair { sk, pk }
}

fn sign(env: &Env, kp: &Keypair, payload: &BytesN<32>) -> Signature {
    let sig_bytes = kp.sk.sign(&payload.to_array()).to_bytes();
    Signature {
        public_key: kp.pk.clone(),
        signature: BytesN::from_array(env, &sig_bytes),
    }
}

fn transfer_ctx(
    env: &Env,
    token: &Address,
    from: &Address,
    to: &Address,
    amount: i128,
) -> Context {
    let args: Vec<Val> = vec![
        env,
        from.into_val(env),
        to.into_val(env),
        amount.into_val(env),
    ];
    Context::Contract(ContractContext {
        contract: token.clone(),
        fn_name: TRANSFER_FN,
        args,
    })
}

fn setup() -> Fixture {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|li| {
        li.timestamp = START_TIME;
    });

    let owner = key_from_seed(&env, 1);
    let agent = key_from_seed(&env, 2);

    let vault_id = env.register(AgentVault, (&owner.pk, &agent.pk));
    let client = AgentVaultClient::new(&env, &vault_id);

    let token = Address::generate(&env);
    let merchant = Address::generate(&env);
    let attacker = Address::generate(&env);

    client.set_policy(&token, &DAILY_CAP, &(START_TIME + 2 * DAY_IN_SECONDS));
    client.set_merchant(&merchant, &true);

    let payload = BytesN::from_array(&env, &[9u8; 32]);

    Fixture {
        env,
        vault_id,
        owner,
        agent,
        token,
        merchant,
        attacker,
        payload,
    }
}

#[test]
fn owner_can_do_any_action() {
    let f = setup();
    let sig = sign(&f.env, &f.owner, &f.payload);
    let contexts = vec![
        &f.env,
        Context::Contract(ContractContext {
            contract: f.vault_id.clone(),
            fn_name: Symbol::new(&f.env, "set_policy"),
            args: vec![&f.env],
        }),
    ];

    let res = f.env.try_invoke_contract_check_auth::<VaultError>(
        &f.vault_id,
        &f.payload,
        sig.into_val(&f.env),
        &contexts,
    );
    assert_eq!(res, Ok(()));
}

#[test]
fn agent_can_pay_allowed_merchant_within_limit() {
    let f = setup();
    let client = AgentVaultClient::new(&f.env, &f.vault_id);
    let sig = sign(&f.env, &f.agent, &f.payload);
    let contexts = vec![
        &f.env,
        transfer_ctx(&f.env, &f.token, &f.vault_id, &f.merchant, 400_000_000),
    ];

    let res = f.env.try_invoke_contract_check_auth::<VaultError>(
        &f.vault_id,
        &f.payload,
        sig.into_val(&f.env),
        &contexts,
    );
    assert_eq!(res, Ok(()));
    assert_eq!(client.get_spent_today(&f.token), 400_000_000);
}

#[test]
fn agent_blocked_from_unapproved_merchant() {
    let f = setup();
    let client = AgentVaultClient::new(&f.env, &f.vault_id);
    let sig = sign(&f.env, &f.agent, &f.payload);
    let contexts = vec![
        &f.env,
        transfer_ctx(&f.env, &f.token, &f.vault_id, &f.attacker, 100_000_000),
    ];

    let res = f.env.try_invoke_contract_check_auth::<VaultError>(
        &f.vault_id,
        &f.payload,
        sig.into_val(&f.env),
        &contexts,
    );
    assert_eq!(res, Err(Ok(VaultError::MerchantNotAllowed)));
    assert_eq!(client.get_spent_today(&f.token), 0);
}

#[test]
fn agent_blocked_from_non_transfer_and_self_upgrade() {
    let f = setup();
    let sig = sign(&f.env, &f.agent, &f.payload);

    let approve_ctx = vec![
        &f.env,
        Context::Contract(ContractContext {
            contract: f.token.clone(),
            fn_name: symbol_short!("approve"),
            args: vec![&f.env],
        }),
    ];
    let res = f.env.try_invoke_contract_check_auth::<VaultError>(
        &f.vault_id,
        &f.payload,
        sig.clone().into_val(&f.env),
        &approve_ctx,
    );
    assert_eq!(res, Err(Ok(VaultError::ForbiddenAction)));

    let upgrade_ctx = vec![
        &f.env,
        Context::Contract(ContractContext {
            contract: f.vault_id.clone(),
            fn_name: Symbol::new(&f.env, "set_policy"),
            args: vec![&f.env],
        }),
    ];
    let res = f.env.try_invoke_contract_check_auth::<VaultError>(
        &f.vault_id,
        &f.payload,
        sig.into_val(&f.env),
        &upgrade_ctx,
    );
    assert_eq!(res, Err(Ok(VaultError::ForbiddenAction)));
}

#[test]
fn agent_blocked_from_overspending_and_batch_splits() {
    let f = setup();
    let client = AgentVaultClient::new(&f.env, &f.vault_id);
    let sig = sign(&f.env, &f.agent, &f.payload);

    // Two 60-token transfers in one batch exceed the 100-token daily cap.
    let batch = vec![
        &f.env,
        transfer_ctx(&f.env, &f.token, &f.vault_id, &f.merchant, 600_000_000),
        transfer_ctx(&f.env, &f.token, &f.vault_id, &f.merchant, 600_000_000),
    ];
    let res = f.env.try_invoke_contract_check_auth::<VaultError>(
        &f.vault_id,
        &f.payload,
        sig.clone().into_val(&f.env),
        &batch,
    );
    assert_eq!(res, Err(Ok(VaultError::DailyLimitExceeded)));
    assert_eq!(client.get_spent_today(&f.token), 0);

    // Sequential spend: 60 succeeds, next 40.0000001 fails.
    let first = vec![
        &f.env,
        transfer_ctx(&f.env, &f.token, &f.vault_id, &f.merchant, 600_000_000),
    ];
    assert_eq!(
        f.env.try_invoke_contract_check_auth::<VaultError>(
            &f.vault_id,
            &f.payload,
            sig.clone().into_val(&f.env),
            &first,
        ),
        Ok(())
    );

    let second = vec![
        &f.env,
        transfer_ctx(&f.env, &f.token, &f.vault_id, &f.merchant, 400_000_001),
    ];
    assert_eq!(
        f.env.try_invoke_contract_check_auth::<VaultError>(
            &f.vault_id,
            &f.payload,
            sig.into_val(&f.env),
            &second,
        ),
        Err(Ok(VaultError::DailyLimitExceeded))
    );
    assert_eq!(client.get_spent_today(&f.token), 600_000_000);
}

#[test]
fn daily_limit_resets_next_utc_day() {
    let f = setup();
    let client = AgentVaultClient::new(&f.env, &f.vault_id);
    let sig = sign(&f.env, &f.agent, &f.payload);
    let full = vec![
        &f.env,
        transfer_ctx(&f.env, &f.token, &f.vault_id, &f.merchant, DAILY_CAP),
    ];

    assert_eq!(
        f.env.try_invoke_contract_check_auth::<VaultError>(
            &f.vault_id,
            &f.payload,
            sig.clone().into_val(&f.env),
            &full,
        ),
        Ok(())
    );
    assert_eq!(client.get_spent_today(&f.token), DAILY_CAP);

    f.env.ledger().with_mut(|li| {
        li.timestamp += DAY_IN_SECONDS;
    });
    assert_eq!(client.get_spent_today(&f.token), 0);

    assert_eq!(
        f.env.try_invoke_contract_check_auth::<VaultError>(
            &f.vault_id,
            &f.payload,
            sig.into_val(&f.env),
            &full,
        ),
        Ok(())
    );
}

#[test]
fn agent_blocked_when_paused_or_expired() {
    let f = setup();
    let client = AgentVaultClient::new(&f.env, &f.vault_id);
    let sig = sign(&f.env, &f.agent, &f.payload);
    let pay = vec![
        &f.env,
        transfer_ctx(&f.env, &f.token, &f.vault_id, &f.merchant, 100_000_000),
    ];

    client.set_paused(&f.token, &true);
    assert_eq!(
        f.env.try_invoke_contract_check_auth::<VaultError>(
            &f.vault_id,
            &f.payload,
            sig.clone().into_val(&f.env),
            &pay,
        ),
        Err(Ok(VaultError::AgentPaused))
    );

    client.set_paused(&f.token, &false);
    f.env.ledger().with_mut(|li| {
        li.timestamp += 3 * DAY_IN_SECONDS;
    });
    assert_eq!(
        f.env.try_invoke_contract_check_auth::<VaultError>(
            &f.vault_id,
            &f.payload,
            sig.into_val(&f.env),
            &pay,
        ),
        Err(Ok(VaultError::AgentExpired))
    );
}

#[test]
fn agent_blocked_from_negative_amount_and_wrong_token() {
    let f = setup();
    let sig = sign(&f.env, &f.agent, &f.payload);

    let neg = vec![
        &f.env,
        transfer_ctx(&f.env, &f.token, &f.vault_id, &f.merchant, -5),
    ];
    assert_eq!(
        f.env.try_invoke_contract_check_auth::<VaultError>(
            &f.vault_id,
            &f.payload,
            sig.clone().into_val(&f.env),
            &neg,
        ),
        Err(Ok(VaultError::InvalidAmount))
    );

    let fake_token = Address::generate(&f.env);
    let wrong = vec![
        &f.env,
        transfer_ctx(&f.env, &fake_token, &f.vault_id, &f.merchant, 100),
    ];
    assert_eq!(
        f.env.try_invoke_contract_check_auth::<VaultError>(
            &f.vault_id,
            &f.payload,
            sig.into_val(&f.env),
            &wrong,
        ),
        Err(Ok(VaultError::TokenNotAllowed))
    );
}

#[test]
fn unknown_and_forged_signers_rejected() {
    let f = setup();
    let pay = vec![
        &f.env,
        transfer_ctx(&f.env, &f.token, &f.vault_id, &f.merchant, 100),
    ];

    let stranger = key_from_seed(&f.env, 99);
    let stranger_sig = sign(&f.env, &stranger, &f.payload);
    assert_eq!(
        f.env.try_invoke_contract_check_auth::<VaultError>(
            &f.vault_id,
            &f.payload,
            stranger_sig.into_val(&f.env),
            &pay,
        ),
        Err(Ok(VaultError::UnknownSigner))
    );

    let mut bad_bytes = sign(&f.env, &f.agent, &f.payload).signature.to_array();
    bad_bytes[0] ^= 0xff;
    let forged = Signature {
        public_key: f.agent.pk.clone(),
        signature: BytesN::from_array(&f.env, &bad_bytes),
    };
    let res = f.env.try_invoke_contract_check_auth::<VaultError>(
        &f.vault_id,
        &f.payload,
        forged.into_val(&f.env),
        &pay,
    );
    assert!(matches!(res, Err(Err(_))));
}